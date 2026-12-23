package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/thirathawat/http-firewall/internal/inspect"
	"github.com/thirathawat/http-firewall/internal/policy"
)

// errReadBody means that the client didn't send a valid body.
var errReadBody = errors.New("read request body")

// violation is a reason to refuse a request.
type violation struct {
	status  int // Status of the response to the client.
	reason  string
	verdict policy.Verdict // Empty unless rules are the reason.
	// endpointIDs has the restricted endpoints that are the reason, if any.
	endpointIDs []string
}

// logAttributes describes the violation without the query, header fields, or body of r,
// which can contain secrets.
func (v violation) logAttributes(r *http.Request) []any {
	attributes := []any{"status", v.status, "reason", v.reason}
	if len(v.verdict.RuleIDs) > 0 {
		attributes = append(attributes, "rules", strings.Join(v.verdict.RuleIDs, ","), "score", v.verdict.Score)
	}
	if len(v.endpointIDs) > 0 {
		attributes = append(attributes, "endpoints", strings.Join(v.endpointIDs, ","))
	}
	return append(attributes, "client", r.RemoteAddr, "method", r.Method, "path", r.URL.Path)
}

// inspectRequest returns the violations of the policy in r. Afterward, the body of r can
// still be read from its start. An error means that the client didn't send a valid body.
func (p *Proxy) inspectRequest(r *http.Request) ([]violation, error) {
	var violations []violation
	var body []byte
	limit := p.policy.MaxBodyBytes()
	tooLarge := violation{status: http.StatusRequestEntityTooLarge, reason: "body too large"}
	switch {
	case r.ContentLength == 0:
	case isCompressed(r.Header):
		violations = append(violations, violation{status: http.StatusUnsupportedMediaType, reason: "compressed body"})
	case r.ContentLength > limit:
		violations = append(violations, tooLarge)
	default:
		var err error
		if body, err = peekBody(r, limit+1); err != nil {
			return nil, err
		}
		if int64(len(body)) > limit {
			violations = append(violations, tooLarge)
		}
	}
	if verdict := p.policy.Evaluate(r.URL, inspect.Texts(r, body)); verdict.IsAttack {
		violations = append(violations, violation{status: http.StatusForbidden, reason: "attack", verdict: verdict})
	}
	if ids := p.policy.ViolatedEndpoints(r, body); len(ids) > 0 {
		violations = append(violations, violation{status: http.StatusForbidden, reason: "value not allowed", endpointIDs: ids})
	}
	return violations, nil
}

func isCompressed(header http.Header) bool {
	for name, values := range header {
		if hyphenate(name) != "Content-Encoding" {
			continue
		}
		for encoding := range strings.SplitSeq(strings.Join(values, ","), ",") {
			if encoding := strings.TrimSpace(encoding); encoding != "" && !strings.EqualFold(encoding, "identity") {
				return true
			}
		}
	}
	return false
}

// peekBody returns up to size bytes from the start of the body of r, and leaves r with
// the whole body.
func peekBody(r *http.Request, size int64) ([]byte, error) {
	start, err := io.ReadAll(io.LimitReader(r.Body, size))
	if err != nil {
		return nil, err
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(start), r.Body), r.Body}
	return start, nil
}

// describeBodyError returns the violation for an error that matches [errReadBody].
func describeBodyError(err error) violation {
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return violation{status: http.StatusRequestTimeout, reason: "client stopped sending the body"}
	}
	return violation{status: http.StatusBadRequest, reason: "invalid body"}
}

// timedBody is a request body that fails if the client pauses for longer than idleTimeout.
// Its errors match [errReadBody].
type timedBody struct {
	io.ReadCloser
	conn        *http.ResponseController
	idleTimeout time.Duration
}

func (b *timedBody) Read(buffer []byte) (int, error) {
	if err := b.conn.SetReadDeadline(time.Now().Add(b.idleTimeout)); err != nil {
		return 0, fmt.Errorf("%w: %w", errReadBody, err)
	}
	n, err := b.ReadCloser.Read(buffer)
	if errors.Is(err, io.EOF) {
		// The server keeps reading to notice when the client leaves, which can take longer.
		err = b.conn.SetReadDeadline(time.Time{})
		if err == nil {
			return n, io.EOF
		}
	}
	if err != nil {
		return n, fmt.Errorf("%w: %w", errReadBody, err)
	}
	return n, nil
}
