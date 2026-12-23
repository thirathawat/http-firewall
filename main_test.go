package main

import (
	"bufio"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	testTimeout = 10 * time.Second
	runFirewall = "HTTP_FIREWALL_TEST_MAIN" // Environment variable that makes the test binary run as the firewall.
)

// TestMain lets the test binary run as the firewall, so that tests can start and
// signal a real process.
func TestMain(m *testing.M) {
	if os.Getenv(runFirewall) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

func firewallCommand(arguments ...string) *exec.Cmd {
	command := exec.Command(os.Args[0], arguments...)
	command.Env = append(os.Environ(), runFirewall+"=1")
	return command
}

type process struct {
	*exec.Cmd
	url string
	log *bufio.Reader
}

// startProcess runs the firewall on a free port and waits until it accepts clients.
func startProcess(t *testing.T, arguments ...string) *process {
	t.Helper()
	command := firewallCommand(append([]string{"-listen", "127.0.0.1:0"}, arguments...)...)
	stderr, err := command.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState != nil {
			return
		}
		if err := command.Process.Kill(); err != nil {
			t.Error(err)
		}
		if err := command.Wait(); command.ProcessState == nil {
			t.Error(err)
		}
	})
	log := bufio.NewReader(stderr)
	line, err := log.ReadString('\n')
	if err != nil {
		t.Fatalf("firewall stopped before it was ready: %v", err)
	}
	_, address, ok := strings.Cut(strings.TrimSpace(line), "address=")
	if !ok {
		t.Fatalf("first log line = %q, want the address", line)
	}
	return &process{Cmd: command, url: "http://" + address, log: log}
}

func startOrigin(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	origin := httptest.NewServer(handler)
	t.Cleanup(origin.Close)
	return origin.URL
}

func TestFinishesRequestsOnSignal(t *testing.T) {
	for _, signal := range []os.Signal{syscall.SIGTERM, os.Interrupt} {
		t.Run(signal.String(), func(t *testing.T) {
			t.Parallel()
			arrived, finish := make(chan struct{}), make(chan struct{})
			origin := startOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
				close(arrived)
				<-finish
				if _, err := io.WriteString(w, "done"); err != nil {
					t.Error(err)
				}
			})
			p := startProcess(t, "-origin", origin)

			type result struct {
				body string
				err  error
			}
			results := make(chan result, 1)
			go func() {
				client := http.Client{Timeout: testTimeout}
				resp, err := client.Get(p.url)
				if err != nil {
					results <- result{err: err}
					return
				}
				body, err := io.ReadAll(resp.Body)
				results <- result{string(body), errors.Join(err, resp.Body.Close())}
			}()
			select {
			case <-arrived:
			case got := <-results:
				t.Fatalf("response = %+v before the request reached the origin", got)
			}
			if err := p.Process.Signal(signal); err != nil {
				t.Fatal(err)
			}
			line, err := p.log.ReadString('\n')
			if !strings.Contains(line, "stop") || err != nil {
				t.Errorf("log line after the signal = %q, %v, want one about stopping", line, err)
			}
			close(finish)
			if got := <-results; got.body != "done" || got.err != nil {
				t.Errorf("response = %q, %v, want done", got.body, got.err)
			}
			if err := p.Wait(); err != nil {
				t.Errorf("exit = %v, want success", err)
			}
		})
	}
}

func TestDropsSlowRequestsAfterSignal(t *testing.T) {
	t.Parallel()
	arrived := make(chan struct{})
	origin := startOrigin(t, func(_ http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-r.Context().Done()
	})
	p := startProcess(t, "-origin", origin)
	getErr := make(chan error, 1)
	go func() {
		client := http.Client{Timeout: 2 * testTimeout}
		_, err := client.Get(p.url)
		getErr <- err
	}()
	select {
	case <-arrived:
	case err := <-getErr:
		t.Fatalf("request ended with %v before it reached the origin", err)
	}

	if err := p.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-getErr; !errors.Is(err, io.EOF) {
		t.Errorf("request that never finishes = %v, want a closed connection", err)
	}
	if err := p.Wait(); err != nil {
		t.Errorf("exit = %v, want success", err)
	}
}

func TestLimitsHeaderSize(t *testing.T) {
	t.Parallel()
	p := startProcess(t, "-origin", startOrigin(t, func(http.ResponseWriter, *http.Request) {}))
	for _, tt := range []struct{ size, wantStatus int }{
		{30 << 10, http.StatusOK},
		{40 << 10, http.StatusRequestHeaderFieldsTooLarge},
	} {
		req, err := http.NewRequest(http.MethodGet, p.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Large", strings.Repeat("a", tt.size))
		client := http.Client{Timeout: testTimeout}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Error(err)
		}
		if resp.StatusCode != tt.wantStatus {
			t.Errorf("status with %d bytes of headers = %d, want %d", tt.size, resp.StatusCode, tt.wantStatus)
		}
	}
}

func TestLogHasNoUnsolicitedContent(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var origin sync.WaitGroup
	origin.Go(func() {
		conn, err := listener.Accept()
		if err != nil {
			return // The test ended early.
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
			t.Error(err)
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
			t.Error(err)
		}
		time.Sleep(100 * time.Millisecond) // Until the connection is idle.
		if _, err := io.WriteString(conn, "s3cret"); err != nil {
			t.Error(err)
		}
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() {
		listener.Close()
		origin.Wait()
	})
	p := startProcess(t, "-origin", "http://"+listener.Addr().String())
	client := http.Client{Timeout: testTimeout}
	resp, err := client.Get(p.url)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Error(err)
	}
	time.Sleep(300 * time.Millisecond) // Until the firewall has read the extra data.
	if err := p.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if log, err := io.ReadAll(p.log); strings.Contains(string(log), "s3cret") || err != nil {
		t.Errorf("log = %q, %v, want one without the data", log, err)
	}
}

func TestReportsUsedAddress(t *testing.T) {
	origin := startOrigin(t, func(http.ResponseWriter, *http.Request) {})
	first := startProcess(t, "-origin", origin)

	output, err := firewallCommand("-origin", origin, "-listen", strings.TrimPrefix(first.url, "http://")).CombinedOutput()

	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(output), "address already in use") {
		t.Errorf("second firewall on the same address = %v, output %q, want exit status 1 and the reason", err, output)
	}
}

func TestParseOptions(t *testing.T) {
	opts, err := parseOptions([]string{"-origin", "http://127.0.0.1:3000/"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got := opts.origin.Host; got != "127.0.0.1:3000" {
		t.Errorf("origin host = %q, want 127.0.0.1:3000", got)
	}
	if opts.listen != "127.0.0.1:8080" {
		t.Errorf("listen = %q, want 127.0.0.1:8080", opts.listen)
	}
}

func TestParseOptionsRefusesInvalid(t *testing.T) {
	for _, arguments := range [][]string{
		{},
		{"-origin", ""},
		{"-origin", "127.0.0.1:3000"},
		{"-origin", "localhost:3000"},
		{"-origin", "ftp://localhost"},
		{"-origin", "http://"},
		{"-origin", "http://:3000"},
		{"-origin", "http://localhost/app"},
		{"-origin", "http://localhost?a=b"},
		{"-origin", "http://localhost?"},
		{"-origin", "http://localhost#a"},
		{"-origin", "http://user:secret@localhost"},
		{"-origin", "http://localhost", "extra"},
		{"-origin", "http://localhost", "-unknown"},
	} {
		_, err := parseOptions(arguments, io.Discard)
		if err == nil {
			t.Errorf("parseOptions(%q) succeeded, want an error", arguments)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("parseOptions(%q) = %q, which shows the password", arguments, err)
		}
	}
}

func TestHelpPrintsUsage(t *testing.T) {
	var output strings.Builder
	_, err := parseOptions([]string{"-h"}, &output)
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(output.String(), "-origin") {
		t.Errorf("parseOptions(-h) = %v, output %q, want the usage", err, output.String())
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAppliesConfig(t *testing.T) {
	config := writeConfig(t, `{"rules": [{"id": "secret-door", "pattern": "open sesame", "score": 5}]}`)
	for _, tt := range []struct {
		name       string
		arguments  []string
		wantStatus int
		wantLog    string
	}{
		{"block", nil, http.StatusForbidden, `msg="block request"`},
		{"log only", []string{"-log-only"}, http.StatusOK, `msg="would block request"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			origin := startOrigin(t, func(http.ResponseWriter, *http.Request) {})
			p := startProcess(t, append(tt.arguments, "-origin", origin, "-config", config)...)
			client := http.Client{Timeout: testTimeout}

			resp, err := client.Get(p.url + "/?q=Open+Sesame")
			if err != nil {
				t.Fatal(err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Error(err)
			}

			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if line, err := p.log.ReadString('\n'); !strings.Contains(line, tt.wantLog) || !strings.Contains(line, "rules=secret-door") || err != nil {
				t.Errorf("log line = %q, %v, want %s and the rule", line, err, tt.wantLog)
			}
		})
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	if _, err := loadPolicy("examples/config.json"); err != nil {
		t.Error(err)
	}
}

func TestStopsOnInvalidConfig(t *testing.T) {
	for _, tt := range []struct{ name, path, wantError string }{
		{"mistyped field", writeConfig(t, `{"treshold": 5}`), "treshold"},
		{"missing file", filepath.Join(t.TempDir(), "none.json"), "none.json"},
	} {
		output, err := firewallCommand("-origin", "http://127.0.0.1", "-listen", "127.0.0.1:0", "-config", tt.path).CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(output), tt.wantError) {
			t.Errorf("%s: exit = %v, output %q, want exit status 1 and %q", tt.name, err, output, tt.wantError)
		}
	}
}
