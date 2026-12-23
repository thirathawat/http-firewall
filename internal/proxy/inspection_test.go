package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const testConfig = `{
	"max_body_bytes": 20,
	"rules": [{"id": "bandit", "pattern": "<bandit", "score": 5}, {"id": "select", "pattern": "select", "score": 2}]
}`

func post(target, header, body string) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: shop.example\r\n%sContent-Length: %d\r\n\r\n%s", target, header, len(body), body)
}

func chunked(chunks string) string {
	return "POST / HTTP/1.1\r\nHost: shop.example\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks
}

var refusedRequests = []struct {
	name, request string
	wantStatus    int
	wantReason    string
	loggedBody    string // Body that the origin receives in log-only mode.
}{
	{"attack in the query", post("/a?q=%3Cbandit", "", ""), http.StatusForbidden, "attack", ""},
	{"attack in the body", post("/a", "", "<bandit>"), http.StatusForbidden, "attack", "<bandit>"},
	{"attack in a chunked body", chunked("4\r\n<ban\r\n4\r\ndit>\r\n0\r\n\r\n"), http.StatusForbidden, "attack", "<bandit>"},
	{"body over the limit", post("/", "", strings.Repeat("a", 21)), http.StatusRequestEntityTooLarge, "body too large", strings.Repeat("a", 21)},
	{"chunked body over the limit", chunked("15\r\n" + strings.Repeat("a", 21) + "\r\n0\r\n\r\n"), http.StatusRequestEntityTooLarge, "body too large", strings.Repeat("a", 21)},
	{"compressed body", post("/", "Content-Encoding: gzip\r\n", "abc"), http.StatusUnsupportedMediaType, "compressed body", "abc"},
	{"second encoding", post("/", "Content-Encoding: identity\r\nContent-Encoding: br\r\n", "abc"), http.StatusUnsupportedMediaType, "compressed body", "abc"},
	{"encoding with an underscore", post("/", "Content_Encoding: gzip\r\n", "abc"), http.StatusUnsupportedMediaType, "compressed body", "abc"},
	{"encoding in a list", post("/", "Content-Encoding: identity, gzip\r\n", "abc"), http.StatusUnsupportedMediaType, "compressed body", "abc"},
}

func TestBlocksRequests(t *testing.T) {
	origin := startServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("%s %s reached the origin", r.Method, r.RequestURI)
	}))
	for _, tt := range refusedRequests {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			addr := serve(t, newConfiguredProxy(t, origin.URL, testConfig, Block, &log))

			resp, body := exchange(t, addr, tt.request)

			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			_, id, ok := strings.Cut(strings.TrimSpace(body), "Request ID: ")
			if !ok || !strings.Contains(log.String(), "request_id="+id+" ") {
				t.Errorf("response body = %q, log = %q, want the same request ID in both", body, log.String())
			}
			if !strings.Contains(log.String(), `msg="block request"`) || !strings.Contains(log.String(), tt.wantReason) {
				t.Errorf("log = %q, want a blocked request with the reason %q", log.String(), tt.wantReason)
			}
		})
	}
}

func TestLogOnlyForwardsRequests(t *testing.T) {
	received := make(chan string, 1)
	origin := startServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		received <- string(body)
	}))
	for _, tt := range refusedRequests {
		t.Run(tt.name, func(t *testing.T) {
			var log strings.Builder
			addr := serve(t, newConfiguredProxy(t, origin.URL, testConfig, LogOnly, &log))

			resp, _ := exchange(t, addr, tt.request)

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if got := <-received; got != tt.loggedBody {
				t.Errorf("origin received the body %q, want %q", got, tt.loggedBody)
			}
			if !strings.Contains(log.String(), `msg="would block request"`) || !strings.Contains(log.String(), tt.wantReason) {
				t.Errorf("log = %q, want a request to block with the reason %q", log.String(), tt.wantReason)
			}
		})
	}
}

func TestForwardsHarmlessRequests(t *testing.T) {
	addr := serve(t, newConfiguredProxy(t, startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Error(err)
		}
	})).URL, testConfig, Block, io.Discard))
	for _, tt := range []struct{ name, request, wantBody string }{
		{"score below the threshold", post("/?q=select", "", "select"), "select"},
		{"body at the limit", post("/", "", strings.Repeat("a", 20)), strings.Repeat("a", 20)},
		{"chunked body", chunked("3\r\nabc\r\n0\r\n\r\n"), "abc"},
		{"identity encoding", post("/", "Content-Encoding: identity\r\n", "abc"), "abc"},
		{"empty encoding", post("/", "Content-Encoding:\r\n", "abc"), "abc"},
		{"encoding without a body", getRequest[:len(getRequest)-2] + "Content-Encoding: gzip\r\n\r\n", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := exchange(t, addr, tt.request)
			if resp.StatusCode != http.StatusOK || body != tt.wantBody {
				t.Errorf("response = %d %q, want 200 %q", resp.StatusCode, body, tt.wantBody)
			}
		})
	}
}

func TestBlocksRestrictedValue(t *testing.T) {
	const config = `{"max_body_bytes": 30, "endpoints": [
		{"id": "signup-role", "method": "POST", "path": "/users", "field": "role", "allowed_values": ["guest"]}
	]}`
	var log strings.Builder
	origin := startServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := serve(t, newConfiguredProxy(t, origin.URL, config, Block, &log))
	const jsonType = "Content-Type: application/json\r\n"

	if resp, _ := exchange(t, addr, post("/users", jsonType, `{"role": "guest"}`)); resp.StatusCode != http.StatusOK {
		t.Errorf("status for an allowed value = %d, want 200", resp.StatusCode)
	}
	if resp, _ := exchange(t, addr, post("/users", "", "")); resp.StatusCode != http.StatusForbidden {
		t.Errorf("status without a body = %d, want 403", resp.StatusCode)
	}
	log.Reset()
	if resp, _ := exchange(t, addr, post("/users", jsonType, `{"role": "admin"}`)); resp.StatusCode != http.StatusForbidden {
		t.Errorf("status for another value = %d, want 403", resp.StatusCode)
	}
	if got := log.String(); !strings.Contains(got, `reason="value not allowed" endpoints=signup-role `) || strings.Contains(got, "admin") {
		t.Errorf("log = %q, want the endpoint without the value", got)
	}
}

func TestExceptionNeedsUnambiguousPath(t *testing.T) {
	const config = `{
		"rules": [{"id": "bandit", "pattern": "<bandit", "score": 5}],
		"exceptions": [{"path": "/tree/", "rules": ["bandit"]}]
	}`
	origin := startServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := serve(t, newConfiguredProxy(t, origin.URL, config, Block, io.Discard))
	for target, want := range map[string]int{
		"/tree/a%20b": http.StatusOK,
		"/other":      http.StatusForbidden,
		// An application might read this as one name at the top level.
		"/tree%2Fa": http.StatusForbidden,
	} {
		if resp, _ := exchange(t, addr, post(target, "", "<bandit>")); resp.StatusCode != want {
			t.Errorf("status for %s = %d, want %d", target, resp.StatusCode, want)
		}
	}
}

func TestLogNamesRulesWithoutContent(t *testing.T) {
	var log strings.Builder
	addr := serve(t, newConfiguredProxy(t, "http://127.0.0.1", testConfig, Block, &log))

	resp, body := exchange(t, addr, post("/a?token=s3cret", "Cookie: s3cret\r\n", "<bandit select s3c"))

	if got := log.String(); !strings.Contains(got, "rules=bandit,select score=7") || !strings.Contains(got, "path=/a\n") || !strings.Contains(got, "client=127.0.0.1:") {
		t.Errorf("log = %q, want the rules, the score, the path, and the client", got)
	}
	if strings.Contains(log.String(), "s3c") {
		t.Errorf("log = %q, want none of the content", log.String())
	}
	if response := fmt.Sprint(resp.Header, body); strings.Contains(response, "bandit") {
		t.Errorf("response = %q, want no rule names", response)
	}
}

func TestRefusesIncompleteBody(t *testing.T) {
	t.Parallel()
	origin := startServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err == nil {
			t.Error("a complete request reached the origin")
		}
	}))
	const (
		malformed   = "invalid body"
		interrupted = "client stopped sending the body"
	)
	for _, tt := range []struct {
		name, request string
		mode          Mode
		wantStatus    int
		wantReason    string
	}{
		{"malformed chunk", chunked("x\r\n"), Block, http.StatusBadRequest, malformed},
		{"pause", chunked("3\r\nabc\r\n"), Block, http.StatusRequestTimeout, interrupted},
		{"malformed chunk in log-only mode", chunked("x\r\n"), LogOnly, http.StatusBadRequest, malformed},
		{"pause in log-only mode", chunked("3\r\nabc\r\n"), LogOnly, http.StatusRequestTimeout, interrupted},
		// The proxy forwards this body while it receives it.
		{"malformed chunk after the limit", chunked("15\r\n" + strings.Repeat("a", 21) + "\r\nx\r\n"), LogOnly, http.StatusBadRequest, malformed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var log strings.Builder
			p := newConfiguredProxy(t, origin.URL, testConfig, tt.mode, &log)
			p.bodyIdleTimeout = 50 * time.Millisecond
			resp, _ := exchange(t, serve(t, p), tt.request)
			if resp.StatusCode != tt.wantStatus || !strings.Contains(log.String(), tt.wantReason) {
				t.Errorf("status = %d, log = %q, want %d and %q", resp.StatusCode, log.String(), tt.wantStatus, tt.wantReason)
			}
		})
	}
}

func TestClosesConnectionOnPauseInForwardedBody(t *testing.T) {
	t.Parallel()
	origin := startServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err == nil {
			t.Error("a complete request reached the origin")
		}
	}))
	p := newConfiguredProxy(t, origin.URL, testConfig, LogOnly, io.Discard)
	p.bodyIdleTimeout = 50 * time.Millisecond
	conn := dial(t, serve(t, p))
	send(t, conn, "POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\nContent-Length: 10\r\n\r\nabc")

	if response, err := io.ReadAll(conn); len(response) > 0 || err != nil {
		t.Errorf("response = %q, %v, want a closed connection without one", response, err)
	}
}

// Many clients read the answer only after they sent the whole body.
func TestClientThatSendsWholeBodyGetsRefusal(t *testing.T) {
	addr := serve(t, newConfiguredProxy(t, "http://127.0.0.1", testConfig, Block, io.Discard))
	body := strings.Repeat("a", 5<<20)
	for header, want := range map[string]int{
		"":                           http.StatusRequestEntityTooLarge,
		"Content-Encoding: gzip\r\n": http.StatusUnsupportedMediaType,
	} {
		request := fmt.Sprintf("POST / HTTP/1.1\r\nHost: shop.example\r\nContent-Length: %d\r\n%s\r\n%s", len(body), header, body)
		if resp, _ := exchange(t, addr, request); resp.StatusCode != want {
			t.Errorf("status with the header %q = %d, want %d", header, resp.StatusCode, want)
		}
	}
}

func TestRefusesWithoutWaitingForTheBody(t *testing.T) {
	t.Parallel()
	const (
		large      = "Content-Length: 21\r\n"
		compressed = "Content-Length: 10\r\nContent-Encoding: gzip\r\n"
	)
	p := newConfiguredProxy(t, "http://127.0.0.1", testConfig, Block, io.Discard)
	p.bodyIdleTimeout = time.Second
	addr := serve(t, p)
	for _, tt := range []struct{ target, header string }{
		{"POST /", compressed},
		{"POST /", large},
		{"POST http:hidden", large},
		{"CONNECT a:1", large},
	} {
		t.Run(tt.target+" "+tt.header, func(t *testing.T) {
			t.Parallel()
			conn := dial(t, addr)
			start := time.Now()
			send(t, conn, tt.target+" HTTP/1.1\r\nHost: shop.example\r\n"+tt.header+"\r\nabc")
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
			if waited := time.Since(start); resp.StatusCode < 400 || waited >= p.bodyIdleTimeout {
				t.Errorf("status = %d after %v, want an error before the timeout", resp.StatusCode, waited)
			}
			if _, err := io.Copy(io.Discard, conn); err != nil {
				t.Errorf("wait for the end of the connection: %v", err)
			}
		})
	}
}

func TestBodyTimeoutEndsWithBody(t *testing.T) {
	t.Parallel()
	origin := startServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			t.Error("the request was canceled")
		case <-time.After(300 * time.Millisecond):
		}
	}))
	p := newProxy(t, origin.URL)
	if p.bodyIdleTimeout != time.Minute {
		t.Errorf("timeout = %v, want 1m", p.bodyIdleTimeout)
	}
	p.bodyIdleTimeout = 100 * time.Millisecond

	resp, _ := exchange(t, serve(t, p), post("/", "", "abc"))

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestOriginMayAnswerBeforeReadingTheBody(t *testing.T) {
	body := strings.Repeat("a", 300<<10) // More than a server reads by itself after the response.
	received := make(chan int, 1)
	addr := startProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			t.Error(err)
		}
		send(t, w, "early")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		content, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		received <- len(content)
	}))
	conn := dial(t, addr)
	request := post("/", "", body)
	send(t, conn, request[:len(request)-1])
	time.Sleep(50 * time.Millisecond)
	send(t, conn, request[len(request)-1:])

	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Fatal(err)
	}
	if got := <-received; got != len(body) {
		t.Errorf("origin received %d bytes, want %d", got, len(body))
	}
}
