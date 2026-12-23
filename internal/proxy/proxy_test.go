package proxy

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thirathawat/http-firewall/internal/policy"
)

const (
	testTimeout = 10 * time.Second
	getRequest  = "GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n"
)

// newProxy returns a proxy for the application at originURL. It has the default
// policy, and logs nothing.
func newProxy(t *testing.T, originURL string) *Proxy {
	t.Helper()
	return newConfiguredProxy(t, originURL, `{}`, Block, io.Discard)
}

// newConfiguredProxy returns a proxy with a policy from config, which writes its log to log.
func newConfiguredProxy(t *testing.T, originURL, config string, mode Mode, log io.Writer) *Proxy {
	t.Helper()
	origin, err := url.Parse(originURL)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Parse([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	return New(origin, rules, mode, slog.New(slog.NewTextHandler(log, nil)))
}

func startServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

// startProxy returns the address of a proxy in front of origin.
func startProxy(t *testing.T, origin http.Handler) string {
	t.Helper()
	return serve(t, newProxy(t, startServer(t, origin).URL))
}

// serve starts a server for p and returns its address.
func serve(t *testing.T, p *Proxy) string {
	t.Helper()
	return startServer(t, p).Listener.Addr().String()
}

// startRawOrigin returns the URL of an application that answers each request with exactly response.
func startRawOrigin(t *testing.T, response string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connections sync.WaitGroup
	connections.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Go(func() {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				send(t, conn, response)
			})
		}
	})
	t.Cleanup(func() {
		listener.Close()
		connections.Wait()
	})
	return "http://" + listener.Addr().String()
}

// dial connects to addr. The connection fails after the test timeout instead of blocking.
func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	return conn
}

// send writes text to a connection or a response.
func send(t *testing.T, w io.Writer, text string) {
	t.Helper()
	if _, err := io.WriteString(w, text); err != nil {
		t.Errorf("send %.80q: %v", text, err)
	}
}

// exchange sends a request exactly as written, and returns the response with its whole body.
func exchange(t *testing.T, addr, request string) (resp *http.Response, body string) {
	t.Helper()
	conn := dial(t, addr)
	send(t, conn, request)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(content)
}

func TestForwardsRequestAndResponse(t *testing.T) {
	const target = "/a%2Fb//c?q=100%&x=1;y=2"
	addr := startProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		got := []string{r.Method, r.RequestURI, r.Host, r.Header.Get("X-Custom"), string(body)}
		want := []string{"PUT", target, "shop.example", "kept", "hello"}
		if !slices.Equal(got, want) {
			t.Errorf("origin received %q, want %q", got, want)
		}
		if got := r.Header.Values("Accept-Encoding"); got != nil {
			t.Errorf("origin received Accept-Encoding %q, which the client didn't send", got)
		}
		w.Header().Set("X-Origin", "yes")
		w.WriteHeader(http.StatusTeapot)
		send(t, w, "short and stout")
	}))

	resp, body := exchange(t, addr, "PUT "+target+" HTTP/1.1\r\nHost: shop.example\r\nX-Custom: kept\r\nContent-Length: 5\r\n\r\nhello")

	if resp.StatusCode != http.StatusTeapot || resp.Header.Get("X-Origin") != "yes" || body != "short and stout" {
		t.Errorf("response = %d, X-Origin %q, body %q, want 418, yes, short and stout", resp.StatusCode, resp.Header.Get("X-Origin"), body)
	}
}

func TestKeepsPathEncoding(t *testing.T) {
	addr := startProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { send(t, w, r.RequestURI) }))
	for _, tt := range []struct{ target, want string }{
		{"/a%2Fb/c|d", "/a%2Fb/c%7Cd"},
		{`/x/%2e%2e%2fadmin"`, "/x/%2e%2e%2fadmin%22"},
		{"/%41[1];v=1/~a:b@c!$&'()*+,=", "/%41[1];v=1/~a:b@c!$&'()*+,="},
		{"/caf\xc3\xa9%2F", "/caf%C3%A9%2F"},
	} {
		if _, got := exchange(t, addr, "GET "+tt.target+" HTTP/1.1\r\nHost: shop.example\r\n\r\n"); got != tt.want {
			t.Errorf("target %q reached the origin as %q, want %q", tt.target, got, tt.want)
		}
	}
}

func TestDoesNotGuessContentType(t *testing.T) {
	origin := startRawOrigin(t, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 6\r\n\r\n<html>")
	conn := dial(t, serve(t, newProxy(t, origin)))
	send(t, conn, "GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")

	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(response), "<html>") || strings.Contains(string(response), "Content-Type:") {
		t.Errorf("response = %q, want the body without a Content-Type field", response)
	}
}

func TestReplacesForwardingFields(t *testing.T) {
	received := make(chan http.Header, 1)
	addr := startProxy(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { received <- r.Header }))

	resp, _ := exchange(t, addr, "GET / HTTP/1.1\r\nHost: shop.example\r\nForwarded: for=6.6.6.6\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: https\r\n"+
		"X_Forwarded_For: 6.6.6.6\r\nX-Forwarded_Host: evil.example\r\nx_forwarded-proto: https\r\n\r\n")

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	header := <-received
	for name := range header {
		if strings.Contains(name, "_") {
			t.Errorf("origin received %s, which some applications read like the field with hyphens", name)
		}
	}
	for name, want := range map[string]string{
		"Forwarded":         "",
		"X-Forwarded-For":   "127.0.0.1",
		"X-Forwarded-Host":  "shop.example",
		"X-Forwarded-Proto": "http",
	} {
		if got := strings.Join(header.Values(name), ", "); got != want {
			t.Errorf("origin received %s: %q, want %q", name, got, want)
		}
	}
}

func TestStreamsResponse(t *testing.T) {
	finish := make(chan struct{})
	addr := startProxy(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		send(t, w, "data: first\n\n")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		<-finish
	}))
	defer close(finish)

	conn := dial(t, addr)
	send(t, conn, getRequest)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if line != "data: first\n" || err != nil {
		t.Errorf("first line while the origin is still sending = %q, %v, want %q", line, err, "data: first\n")
	}
}

func TestReusesOriginConnections(t *testing.T) {
	const clients = 3 // More than a transport keeps by default.
	var connections sync.Map
	var arrivals sync.WaitGroup
	addr := startProxy(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		connections.Store(r.RemoteAddr, true)
		arrivals.Done()
		arrivals.Wait()
	}))
	for range 2 {
		arrivals.Add(clients)
		var responses sync.WaitGroup
		for range clients {
			responses.Go(func() { exchange(t, addr, getRequest) })
		}
		responses.Wait()
	}

	count := 0
	for range connections.Range {
		count++
	}
	if count != clients {
		t.Errorf("origin connections for 2 rounds of %d simultaneous requests = %d, want %d", clients, count, clients)
	}
}

func TestForwardsWebSocket(t *testing.T) {
	addr := startProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Upgrade"); got != "websocket" {
			t.Errorf("origin received Upgrade: %q, want websocket", got)
		}
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "websocket")
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		message, err := buffered.ReadString('\n')
		if err != nil {
			t.Error(err)
		}
		send(t, conn, "echo "+message)
	}))

	conn := dial(t, addr)
	send(t, conn, "GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	send(t, conn, "hello\n")
	if got, err := reader.ReadString('\n'); got != "echo hello\n" || err != nil {
		t.Errorf("message = %q, %v, want %q", got, err, "echo hello\n")
	}
}

func TestDropsWhatCannotBeInspected(t *testing.T) {
	received := make(chan *http.Request, 1)
	addr := startProxy(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		received <- r
	}))
	for _, tt := range []struct{ name, request string }{
		{"h2c upgrade", "GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n"},
		{"unprintable upgrade", "GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade\r\nUpgrade: a\xff\r\n\r\n"},
		{"h2c after WebSocket", "GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade\r\nUpgrade: websocket, h2c\r\n\r\n"},
		{"h2c in a second field", "GET / HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n\r\n"},
		{"trailer", "POST / HTTP/1.1\r\nHost: shop.example\r\nTransfer-Encoding: chunked\r\nTrailer: X-Hidden\r\n\r\n1\r\na\r\n0\r\nX-Hidden: attack\r\n\r\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, _ := exchange(t, addr, tt.request)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			r := <-received
			if got := r.Header["Upgrade"]; got != nil {
				t.Errorf("origin received Upgrade: %q, want none", got)
			}
			if len(r.Trailer) > 0 {
				t.Errorf("origin received trailers %v, want none", r.Trailer)
			}
		})
	}
}

func TestRefusesTargetsWithoutPath(t *testing.T) {
	origin := httptest.NewUnstartedServer(nil)
	// The handler isn't enough to notice a request, because a Go server refuses some targets itself.
	origin.Config.ConnState = func(net.Conn, http.ConnState) { t.Error("a request reached the origin") }
	origin.Start()
	t.Cleanup(origin.Close)
	addr := serve(t, newProxy(t, origin.URL))
	for _, tt := range []struct {
		request    string
		wantStatus int
	}{
		{"GET http:hidden HTTP/1.1\r\nHost: shop.example\r\n\r\n", http.StatusBadRequest},
		{"CONNECT shop.example:443 HTTP/1.1\r\nHost: shop.example:443\r\n\r\n", http.StatusMethodNotAllowed},
	} {
		if resp, _ := exchange(t, addr, tt.request); resp.StatusCode != tt.wantStatus {
			t.Errorf("status of %q = %d, want %d", tt.request, resp.StatusCode, tt.wantStatus)
		}
	}
}

func TestDoesNotAnswerCanceledRequest(t *testing.T) {
	addr := startProxy(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	conn := dial(t, addr)
	send(t, conn, getRequest)
	// The server takes the end of the client's data as the end of the client, but this one still reads.
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// The proxy may also reset the connection, so an error is fine too.
	if response, err := io.ReadAll(conn); len(response) > 0 {
		t.Errorf("response = %q, %v, want none, because the result is unknown", response, err)
	}
}

func TestLogHasNoContent(t *testing.T) {
	const secret = "s3cret"
	for _, tt := range []struct {
		name, response string
		wantStatus     int
	}{
		{"no HTTP", secret + "\r\n\r\n", http.StatusBadGateway},
		{"malformed field", "HTTP/1.1 200 OK\r\nSet-Cookie " + secret + "\r\n\r\n", http.StatusBadGateway},
		{"invalid length", "HTTP/1.1 200 OK\r\nContent-Length: " + secret + "\r\n\r\n", http.StatusBadGateway},
		{"malformed trailer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nSet-Cookie " + secret + "\r\n\r\n", http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			p := newConfiguredProxy(t, startRawOrigin(t, tt.response), `{}`, Block, &log)
			w := httptest.NewRecorder()

			p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

			if w.Code != tt.wantStatus || log.Len() == 0 || strings.Contains(log.String(), secret) {
				t.Errorf("status = %d, log = %q, want %d and a log without %q", w.Code, log.String(), tt.wantStatus, secret)
			}
		})
	}
}

func TestReportsOriginFailure(t *testing.T) {
	t.Run("connection refused", func(t *testing.T) {
		closed := httptest.NewServer(nil)
		closed.Close()
		p := newProxy(t, closed.URL)
		resp, _ := exchange(t, serve(t, p), getRequest)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status = %d, want 502", resp.StatusCode)
		}
	})
	t.Run("no connection in time", func(t *testing.T) {
		p := newProxy(t, "http://127.0.0.1")
		p.dialer.Timeout = time.Nanosecond
		resp, _ := exchange(t, serve(t, p), getRequest)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status = %d, want 502", resp.StatusCode)
		}
	})
	t.Run("no TLS handshake in time", func(t *testing.T) {
		silent, err := net.Listen("tcp", "127.0.0.1:0") // The system accepts connections, and nobody answers.
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { silent.Close() })
		p := newProxy(t, "https://"+silent.Addr().String())
		p.dialer.Timeout = 50 * time.Millisecond
		resp, _ := exchange(t, serve(t, p), getRequest)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status = %d, want 502", resp.StatusCode)
		}
	})
	t.Run("no answer in time", func(t *testing.T) {
		silent := startServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		p := newProxy(t, silent.URL)
		if got := p.transport.ResponseHeaderTimeout; got != time.Minute {
			t.Errorf("timeout = %v, want 1m", got)
		}
		p.transport.ResponseHeaderTimeout = 10 * time.Millisecond
		resp, _ := exchange(t, serve(t, p), getRequest)
		if resp.StatusCode != http.StatusGatewayTimeout {
			t.Errorf("status = %d, want 504", resp.StatusCode)
		}
	})
}
