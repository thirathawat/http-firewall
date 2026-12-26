// Package proxy forwards HTTP requests to the application that the firewall protects, and
// withholds requests and responses that its policy doesn't allow.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/thirathawat/http-firewall/internal/policy"
)

const (
	dialTimeout           = 10 * time.Second
	responseHeaderTimeout = 60 * time.Second
	bodyIdleTimeout       = 60 * time.Second
	originIdleTimeout     = 90 * time.Second
	maxIdleOriginConns    = 100
	maxDiscardedBytes     = 64 << 20
)

// errConnect means that the origin can't be reached, so it didn't get the request.
var errConnect = errors.New("connect to origin")

// Mode decides what happens to a request or response that the policy doesn't allow.
type Mode int

const (
	// Block refuses the request, or withholds the response.
	Block Mode = iota
	// LogOnly forwards it, and logs that [Block] wouldn't.
	LogOnly
)

// Proxy is an [http.Handler] that forwards requests to one origin.
type Proxy struct {
	dialer    *net.Dialer
	transport *http.Transport
	forwarder *httputil.ReverseProxy
	policy    *policy.Policy
	mode      Mode
	logger    *slog.Logger
	// bodyIdleTimeout is how long a client can pause while it sends a body.
	bodyIdleTimeout time.Duration
}

// New returns a proxy for the application at origin, a URL with only a scheme and a host.
func New(origin *url.URL, rules *policy.Policy, mode Mode, logger *slog.Logger) *Proxy {
	dialer := &net.Dialer{Timeout: dialTimeout}
	p := &Proxy{
		dialer: dialer,
		transport: &http.Transport{
			DialContext:           wrapConnectError(dialer.DialContext),
			DialTLSContext:        wrapConnectError((&tls.Dialer{NetDialer: dialer}).DialContext),
			ResponseHeaderTimeout: responseHeaderTimeout,
			IdleConnTimeout:       originIdleTimeout,
			MaxIdleConnsPerHost:   maxIdleOriginConns,
			DisableCompression:    true,
		},
		policy:          rules,
		mode:            mode,
		logger:          logger,
		bodyIdleTimeout: bodyIdleTimeout,
	}
	p.forwarder = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			rewrite(r, origin)
			if rules.InspectsResponses() {
				r.Out.Header.Del("Accept-Encoding")
			}
		},
		Transport:      p.transport,
		ModifyResponse: p.checkResponse,
		ErrorHandler:   p.handleForwardError,
		ErrorLog:       log.New(copyErrorLog{logger}, "", 0),
	}
	return p
}

// ServeHTTP implements [http.Handler].
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.refuse(w, r, violation{status: http.StatusMethodNotAllowed, reason: "unsupported method"})
		return
	}
	// A target such as "http:path" has no path to inspect.
	if r.URL.Opaque != "" {
		p.refuse(w, r, violation{status: http.StatusBadRequest, reason: "target without a path"})
		return
	}

	forwarded := r.Clone(r.Context())
	// Other protocols, such as h2c, would carry requests that the firewall can't see.
	if upgrade := r.Header["Upgrade"]; len(upgrade) != 1 || !strings.EqualFold(upgrade[0], "websocket") {
		forwarded.Header.Del("Upgrade")
	}
	if r.ContentLength != 0 {
		forwarded.Body = &timedBody{
			ReadCloser:  r.Body,
			conn:        http.NewResponseController(w),
			idleTimeout: p.bodyIdleTimeout,
		}
	}

	violations, err := p.inspectRequest(forwarded)
	if err != nil {
		p.refuse(w, r, describeBodyError(err))
		return
	}
	if p.mode == Block && len(violations) > 0 {
		p.refuse(w, r, violations...)
		return
	}
	for _, v := range violations {
		p.logger.Warn("would block request", v.logAttributes(r)...)
	}
	p.forwarder.ServeHTTP(typePreserver{w}, forwarded)
}

// refuse answers a request with the status of the first of its violations, of which there
// must be at least one, and logs all of them. Only the log has the reasons, because they
// would help an attacker.
func (p *Proxy) refuse(w http.ResponseWriter, r *http.Request, violations ...violation) {
	requestID := rand.Text()
	logger := p.logger.With("request_id", requestID)
	for _, v := range violations {
		logger.Warn("block request", v.logAttributes(r)...)
	}
	// Otherwise, the server would wait for the rest of the body before it answers.
	w.Header().Set("Connection", "close")
	writeError(w, violations[0].status, requestID)

	// Many clients read the answer only after they sent the whole body, and would lose it if
	// the connection closed before that.
	conn := http.NewResponseController(w)
	if err := errors.Join(conn.Flush(), conn.SetReadDeadline(time.Now().Add(p.bodyIdleTimeout))); err != nil {
		return // The client left.
	}
	if _, err := io.CopyN(io.Discard, r.Body, maxDiscardedBytes); err != nil {
		return // The body is over, or the client left.
	}
}

// handleForwardError answers a request whose response from the origin didn't arrive.
func (p *Proxy) handleForwardError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(r.Context().Err(), context.Canceled) {
		// The client left, or paused for too long while the proxy forwarded its body. It might
		// still read, and must not take an empty response for a success.
		panic(http.ErrAbortHandler)
	}
	if errors.Is(err, errReadBody) {
		p.refuse(w, r, describeBodyError(err))
		return
	}
	requestID := rand.Text()
	if violation, ok := errors.AsType[*responseViolation](err); ok {
		p.logger.With("request_id", requestID).Warn("block response", violation.logAttributes(r)...)
		writeError(w, http.StatusBadGateway, requestID)
		return
	}
	status, reason := describeForwardError(err)
	p.logger.Error("forward request", "request_id", requestID, "method", r.Method, "path", r.URL.Path, "error", reason)
	writeError(w, status, requestID)
}

// describeForwardError returns the status for the client and the reason for the log.
// The reason contains no text of err that might quote the request or the response.
func describeForwardError(err error) (status int, reason string) {
	if errors.Is(err, errConnect) {
		return http.StatusBadGateway, err.Error()
	}
	if netErr, ok := errors.AsType[net.Error](err); ok {
		if netErr.Timeout() {
			return http.StatusGatewayTimeout, netErr.Error()
		}
		return http.StatusBadGateway, netErr.Error()
	}
	return http.StatusBadGateway, "no valid response"
}

// copyErrorLog is the destination of the messages that [httputil.ReverseProxy] writes if
// it can't copy a whole response. It replaces them, because they can quote the response.
type copyErrorLog struct {
	logger *slog.Logger
}

func (l copyErrorLog) Write(message []byte) (int, error) {
	l.logger.Warn("response from the origin ended early")
	return len(message), nil
}

// rewrite addresses a request to origin, and otherwise keeps what the client sent.
func rewrite(r *httputil.ProxyRequest, origin *url.URL) {
	r.Out.URL.Scheme = origin.Scheme
	r.Out.URL.Host = origin.Host
	r.Out.URL.RawPath = escapeInvalidBytes(r.In.URL.RawPath)
	r.Out.URL.RawQuery = r.In.URL.RawQuery // ReverseProxy removes parameters that it can't parse.
	r.Out.Trailer = nil
	for name := range r.Out.Header {
		switch hyphenate(name) {
		case "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto":
			delete(r.Out.Header, name)
		}
	}
	r.SetXForwarded()
}

// hyphenate returns the canonical name of a header field with hyphens for underscores.
// Some applications, such as those that use WSGI, don't distinguish them.
func hyphenate(name string) string {
	return http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-"))
}

// escapeInvalidBytes percent-encodes the bytes of rawPath that a URL doesn't allow. If
// any remained, [url.URL] would ignore rawPath and lose escapes such as %2F.
func escapeInvalidBytes(rawPath string) string {
	const allowedPunctuation = "-._~!$&'()*+,;=:@/[]%"
	var escaped strings.Builder
	for _, b := range []byte(rawPath) {
		isAlphanumeric := 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9'
		if isAlphanumeric || strings.IndexByte(allowedPunctuation, b) >= 0 {
			escaped.WriteByte(b)
		} else {
			fmt.Fprintf(&escaped, "%%%02X", b)
		}
	}
	return escaped.String()
}

// typePreserver is a response without the Content-Type field that [http.Server] guesses
// if the origin sends none. A wrong guess could make a browser run content as HTML.
type typePreserver struct {
	http.ResponseWriter
}

// Unwrap lets [http.ResponseController] reach the original response.
func (w typePreserver) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w typePreserver) WriteHeader(status int) {
	if header := w.Header(); len(header["Content-Type"]) == 0 {
		header["Content-Type"] = nil
	}
	w.ResponseWriter.WriteHeader(status)
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// wrapConnectError returns a function that is like dial, and whose errors match errConnect.
func wrapConnectError(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errConnect, err)
		}
		return conn, nil
	}
}

// writeError sends an error of the firewall. The ID lets the operator find it in the log.
// Unlike [http.Error], it sends the length, so that the answer is complete before refuse
// reads the rest of the body.
func writeError(w http.ResponseWriter, status int, requestID string) {
	message := http.StatusText(status) + "\nRequest ID: " + requestID + "\n"
	header := w.Header()
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Length", strconv.Itoa(len(message)))
	w.WriteHeader(status)
	if _, err := io.WriteString(w, message); err != nil {
		panic(http.ErrAbortHandler) // The client left.
	}
}
