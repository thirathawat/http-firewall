// Package proxy forwards HTTP requests to the application that the firewall protects.
package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

const (
	dialTimeout           = 10 * time.Second
	responseHeaderTimeout = 60 * time.Second
	originIdleTimeout     = 90 * time.Second
	maxIdleOriginConns    = 100
)

// errConnect means that the origin can't be reached, so it didn't get the request.
var errConnect = errors.New("connect to origin")

// Proxy is an [http.Handler] that forwards requests to one origin.
type Proxy struct {
	dialer    *net.Dialer
	transport *http.Transport
	forwarder *httputil.ReverseProxy
	logger    *slog.Logger
}

// New returns a proxy for the application at origin, a URL with only a scheme and a host.
func New(origin *url.URL, logger *slog.Logger) *Proxy {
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
		logger: logger,
	}
	p.forwarder = &httputil.ReverseProxy{
		Rewrite:      func(r *httputil.ProxyRequest) { rewrite(r, origin) },
		Transport:    p.transport,
		ErrorHandler: p.handleForwardError,
		ErrorLog:     log.New(copyErrorLog{logger}, "", 0),
	}
	return p
}

// ServeHTTP implements [http.Handler].
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		writeError(w, http.StatusMethodNotAllowed)
		return
	}
	// A target such as "http:path" has no path to inspect.
	if r.URL.Opaque != "" {
		writeError(w, http.StatusBadRequest)
		return
	}
	// Other protocols, such as h2c, would carry requests that the firewall can't see.
	if upgrade := r.Header["Upgrade"]; len(upgrade) != 1 || !strings.EqualFold(upgrade[0], "websocket") {
		r = r.Clone(r.Context())
		r.Header.Del("Upgrade")
	}
	p.forwarder.ServeHTTP(typePreserver{w}, r)
}

// handleForwardError answers a request whose response from the origin didn't arrive.
func (p *Proxy) handleForwardError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(r.Context().Err(), context.Canceled) {
		// The client might still read, and must not take an empty response for a success.
		panic(http.ErrAbortHandler)
	}
	status, reason := describeForwardError(err)
	p.logger.Error("forward request", "method", r.Method, "path", r.URL.Path, "error", reason)
	writeError(w, status)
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
	// Some applications, such as those that use WSGI, read underscores like hyphens.
	for name := range r.Out.Header {
		switch http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-")) {
		case "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto":
			delete(r.Out.Header, name)
		}
	}
	r.SetXForwarded()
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

func writeError(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}
