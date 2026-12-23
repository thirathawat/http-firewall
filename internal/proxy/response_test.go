package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const responseConfig = `{"response": {"max_bytes": 30, "patterns": [{"id": "secret-key", "pattern": "secret=\\w+"}]}}`

// originResponse returns a response with status 200 and header, whose body the origin ends
// by closing the connection.
func originResponse(header, body string) string {
	return "HTTP/1.1 200 OK\r\nConnection: close\r\n" + header + "\r\n" + body
}

func TestWithholdsResponses(t *testing.T) {
	const (
		text = "Content-Type: text/html\r\n"
		leak = "a secret=abc"
	)
	for _, tt := range []struct{ name, response, wantReason string }{
		{"leak", originResponse(text, leak), "leak"},
		{"leak in an error", "HTTP/1.1 500 Oops\r\nContent-Length: 12\r\n" + text + "\r\n" + leak, "leak"},
		{"leak in JSON", originResponse("Content-Type: application/problem+json\r\n", `{"a": "\u0073ecret=abc"}`), "leak"},
		{"leak in a script", originResponse("Content-Type: text/javascript\r\n", leak), "leak"},
		{"leak without a type", originResponse("", leak), "leak"},
		{"leak in a message", originResponse("Content-Type: message/rfc822\r\n", leak), "leak"},
		{"leak in parts", "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Type: multipart/byteranges; boundary=b\r\n\r\nabc", "partial response"},
		{"leak with an invalid type", originResponse("Content-Type: ;\r\n", leak), "leak"},
		{"leak with two types", originResponse("Content-Type: image/png\r\n"+text, leak), "leak"},
		{"text over the limit", originResponse(text, strings.Repeat("a", 31)), "response too large"},
		{"compressed text", originResponse(text+"Content-Encoding: gzip\r\n", "abc"), "compressed response"},
		{"part of a text", "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-2/9\r\nContent-Length: 3\r\n" + text + "\r\nabc", "partial response"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			origin := startRawOrigin(t, tt.response)
			var log strings.Builder
			resp, body := exchange(t, serve(t, newConfiguredProxy(t, origin, responseConfig, Block, &log)), getRequest)
			if resp.StatusCode != http.StatusBadGateway || !strings.HasPrefix(body, "Bad Gateway\nRequest ID: ") {
				t.Errorf("response = %d %q, want 502 without the content", resp.StatusCode, body)
			}
			if got := log.String(); !strings.Contains(got, `msg="block response"`) || !strings.Contains(got, tt.wantReason) || strings.Contains(got, "abc") || !strings.Contains(got, "method=GET path=/\n") {
				t.Errorf("log = %q, want the reason %q without the content", got, tt.wantReason)
			}
			if tt.wantReason == "leak" && !strings.Contains(log.String(), "patterns=secret-key") {
				t.Errorf("log = %q, want the pattern", log.String())
			}

			log.Reset()
			resp, body = exchange(t, serve(t, newConfiguredProxy(t, origin, responseConfig, LogOnly, &log)), getRequest)
			if _, want, _ := strings.Cut(tt.response, "\r\n\r\n"); resp.StatusCode == http.StatusBadGateway || body != want {
				t.Errorf("response in log-only mode = %d %q, want %q", resp.StatusCode, body, want)
			}
			if got := log.String(); !strings.Contains(got, `msg="would block response"`) || !strings.Contains(got, tt.wantReason) {
				t.Errorf("log in log-only mode = %q, want the reason %q", got, tt.wantReason)
			}
		})
	}
}

func TestForwardsOtherResponses(t *testing.T) {
	long := strings.Repeat("a", 30)
	for _, tt := range []struct{ name, config, response string }{
		{"harmless text at the limit", responseConfig, originResponse("Content-Type: text/plain\r\n", long)},
		{"image", responseConfig, originResponse("Content-Type: image/png\r\n", "secret=abc"+long)},
		{"document of an office program", responseConfig, originResponse("Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document\r\n", "secret=abc"+long)},
		{"file name without quotation marks", responseConfig, originResponse("Content-Type: application/pdf; name=my report.pdf\r\n", "secret=abc"+long)},
		{"repeated parameter", responseConfig, originResponse("Content-Type: image/png; a=1; a=2\r\n", "secret=abc"+long)},
		{"images of a camera", responseConfig, originResponse("Content-Type: multipart/x-mixed-replace; boundary=b\r\n", "secret=abc"+long)},
		{"compressed archive", responseConfig, originResponse("Content-Type: application/zip\r\nContent-Encoding: gzip\r\n", "secret=abc")},
		{"no patterns", `{}`, originResponse("Content-Type: text/plain\r\nContent-Encoding: gzip\r\n", "secret=abc")},
	} {
		resp, body := exchange(t, serve(t, newConfiguredProxy(t, startRawOrigin(t, tt.response), tt.config, Block, io.Discard)), getRequest)
		if _, want, _ := strings.Cut(tt.response, "\r\n\r\n"); resp.StatusCode != http.StatusOK || body != want {
			t.Errorf("%s: response = %d %q, want 200 %q", tt.name, resp.StatusCode, body, want)
		}
	}
}

func TestFindsLeaksInTextFormats(t *testing.T) {
	for _, format := range []string{
		"json", "x-ndjson", "jsonl", "jsonlines", "jwt", "x-yml", "json-seq", "json-rpc", "x-pem-file", "json5", "xml", "xml-dtd", "javascript", "ecmascript",
		"x-www-form-urlencoded", "yaml", "toml", "csv", "sql", "graphql", "x-sh",
	} {
		origin := startRawOrigin(t, originResponse("Content-Type: application/"+format+"\r\n", "secret=abc"))
		resp, _ := exchange(t, serve(t, newConfiguredProxy(t, origin, responseConfig, Block, io.Discard)), getRequest)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status for application/%s = %d, want 502", format, resp.StatusCode)
		}
	}
}

func TestReadmeListsTextFormats(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range textFormats {
		if !strings.Contains(string(readme), "`"+format+"`") {
			t.Errorf("README.md doesn't have the format %s", format)
		}
	}
}

func TestStreamsUnfinishedResponses(t *testing.T) {
	for _, tt := range []struct {
		contentType string
		mode        Mode
	}{
		{"text/event-stream", Block},
		{"text/event-stream; charset", Block},
		{"application/x-ndjson", LogOnly},
	} {
		t.Run(tt.contentType, func(t *testing.T) {
			release := make(chan struct{})
			origin := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				send(t, w, "secret=abc\n")
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Error(err)
				}
				<-release
			}))
			defer close(release)
			conn := dial(t, serve(t, newConfiguredProxy(t, origin.URL, responseConfig, tt.mode, io.Discard)))
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			send(t, conn, getRequest)

			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if line, err := bufio.NewReader(resp.Body).ReadString('\n'); line != "secret=abc\n" || err != nil {
				t.Errorf("first line = %q, %v, want it before the response ends", line, err)
			}
		})
	}
}

func TestLogsLongResponseBeforeItEnds(t *testing.T) {
	logged := make(chan string, 1)
	origin := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		send(t, w, strings.Repeat("a", 31))
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		select {
		case line := <-logged:
			if !strings.Contains(line, "response too large") {
				t.Errorf("log = %q, want the reason", line)
			}
		case <-time.After(5 * time.Second):
			t.Error("no log before the response ended")
		}
	}))
	exchange(t, serve(t, newConfiguredProxy(t, origin.URL, responseConfig, LogOnly, lineChannel(logged))), getRequest)
}

// lineChannel is an [io.Writer] that sends each line of a log.
type lineChannel chan<- string

func (c lineChannel) Write(line []byte) (int, error) {
	c <- string(line)
	return len(line), nil
}

func TestResponsesWithoutBodyKeepHeader(t *testing.T) {
	const header = "Content-Type: text/html\r\nContent-Encoding: gzip\r\n"
	for _, tt := range []struct{ method, header, response string }{
		{http.MethodHead, "", "200 OK\r\nContent-Length: 99\r\n"},
		{http.MethodGet, "", "304 Not Modified\r\n"},
		{http.MethodGet, "", "204 No Content\r\n"},
		{http.MethodGet, "Connection: Upgrade\r\nUpgrade: websocket\r\n", "101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"},
	} {
		t.Run(tt.response, func(t *testing.T) {
			origin := startRawOrigin(t, "HTTP/1.1 "+tt.response+header+"\r\n")
			conn := dial(t, serve(t, newConfiguredProxy(t, origin, responseConfig, Block, io.Discard)))
			send(t, conn, tt.method+" / HTTP/1.1\r\nHost: shop.example\r\n"+tt.header+"\r\n")

			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: tt.method})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(tt.response, resp.Status) || resp.Header.Get("Content-Encoding") != "gzip" {
				t.Errorf("response = %s with %v, want the header of the origin", resp.Status, resp.Header)
			}
			if tt.method == http.MethodHead && resp.ContentLength != 99 {
				t.Errorf("length = %d, want 99", resp.ContentLength)
			}
		})
	}
}

func TestAsksForUncompressedResponse(t *testing.T) {
	for config, want := range map[string]string{`{}`: "[gzip]", responseConfig: "[]"} {
		addr := serve(t, newConfiguredProxy(t, startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			send(t, w, fmt.Sprint(r.Header["Accept-Encoding"]))
		})).URL, config, Block, io.Discard))
		if _, got := exchange(t, addr, "GET / HTTP/1.1\r\nHost: shop.example\r\nAccept-Encoding: gzip\r\n\r\n"); got != want {
			t.Errorf("origin received Accept-Encoding = %s with the config %s, want %s", got, config, want)
		}
	}
}

func TestIncompleteResponseIsNotForwarded(t *testing.T) {
	origin := startRawOrigin(t, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\nabc")
	resp, _ := exchange(t, serve(t, newConfiguredProxy(t, origin, responseConfig, Block, io.Discard)), getRequest)
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
}

func TestInvalidStatusFromOrigin(t *testing.T) {
	for _, status := range []string{"099", "000"} {
		origin := startRawOrigin(t, "HTTP/1.1 "+status+" Odd\r\nContent-Length: 0\r\n\r\n")
		if resp, _ := exchange(t, serve(t, newProxy(t, origin)), getRequest); resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status for %s = %d, want 502", status, resp.StatusCode)
		}
	}
}
