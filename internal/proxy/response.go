package proxy

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/thirathawat/http-firewall/internal/inspect"
)

// responseViolation is an error with the reason to withhold a response.
type responseViolation struct {
	reason     string
	patternIDs []string // Empty unless patterns are the reason.
}

func (v *responseViolation) Error() string { return v.reason }

func (v *responseViolation) logAttributes(r *http.Request) []any {
	attributes := []any{"reason", v.reason}
	if len(v.patternIDs) > 0 {
		attributes = append(attributes, "patterns", strings.Join(v.patternIDs, ","))
	}
	return append(attributes, requestAttributes(r)...)
}

// checkResponse returns an error if the client must not get resp.
func (p *Proxy) checkResponse(resp *http.Response) error {
	if resp.StatusCode < http.StatusContinue {
		return errors.New("invalid status") // The server would panic.
	}
	hasBody := resp.Request.Method != http.MethodHead && resp.StatusCode >= http.StatusOK &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified
	if !p.policy.InspectsResponses() || !hasBody || !isText(resp.Header) {
		return nil
	}
	violation := findHeaderViolation(resp)
	if p.mode == LogOnly {
		if violation != nil {
			p.logResponse(resp.Request, violation)
		} else {
			resp.Body = &observedBody{ReadCloser: resp.Body, proxy: p, request: resp.Request}
		}
		return nil
	}
	if violation != nil {
		return violation
	}
	start, body, err := peek(resp.Body, p.policy.MaxResponseBytes()+1)
	if err != nil {
		return err
	}
	resp.Body = body
	if violation := p.findTextViolation(start); violation != nil {
		return violation
	}
	return nil
}

// findHeaderViolation returns the reason why the text of resp can't be inspected, or nil.
func findHeaderViolation(resp *http.Response) *responseViolation {
	if isCompressed(resp.Header) {
		return &responseViolation{reason: "compressed response"}
	}
	if resp.StatusCode == http.StatusPartialContent {
		// A client could otherwise ask for a leak in parts that no pattern matches.
		return &responseViolation{reason: "partial response"}
	}
	return nil
}

// findTextViolation returns the reason to withhold a response, or nil. If its text is
// longer than the limit, one byte more than the limit is enough of it.
func (p *Proxy) findTextViolation(text []byte) *responseViolation {
	if int64(len(text)) > p.policy.MaxResponseBytes() {
		return &responseViolation{reason: "response too large"}
	}
	if ids := p.policy.FindLeaks(inspect.Forms(string(text))); len(ids) > 0 {
		return &responseViolation{reason: "leak", patternIDs: ids}
	}
	return nil
}

func (p *Proxy) logResponse(r *http.Request, violation *responseViolation) {
	p.logger.Warn("would block response", violation.logAttributes(r)...)
}

// observedBody is the body of a response that gets inspected while the client receives
// it. It logs the reason to withhold the response, once the text is complete or too long.
type observedBody struct {
	io.ReadCloser
	proxy       *Proxy
	request     *http.Request
	text        []byte
	isInspected bool
}

func (b *observedBody) Read(buffer []byte) (int, error) {
	n, err := b.ReadCloser.Read(buffer)
	if b.isInspected {
		return n, err
	}
	b.text = append(b.text, buffer[:n]...)
	if isTooLong := int64(len(b.text)) > b.proxy.policy.MaxResponseBytes(); isTooLong || errors.Is(err, io.EOF) {
		if violation := b.proxy.findTextViolation(b.text); violation != nil {
			b.proxy.logResponse(b.request, violation)
		}
		b.isInspected = true
		b.text = nil
	}
	return n, err
}

// textFormats are words that stand for a text format in types such as "application/json"
// and "application/problem+json".
var textFormats = []string{
	"csv", "ecmascript", "graphql", "javascript", "json", "json5", "jsonl", "jsonlines", "jwt", "ndjson", "pem", "sh", "sql", "toml",
	"urlencoded", "xml", "yaml", "yml",
}

// isText reports whether a response with header can have text to inspect. A client might
// guess that a response without one valid type is text.
func isText(header http.Header) bool {
	types := header["Content-Type"]
	if len(types) != 1 {
		return true
	}
	// Clients accept a type with invalid parameters.
	withoutParameters, _, _ := strings.Cut(types[0], ";")
	mediaType, _, err := mime.ParseMediaType(withoutParameters)
	topLevelType, _, hasSubtype := strings.Cut(mediaType, "/")
	if err != nil || !hasSubtype {
		return true
	}
	// These can be endless streams, of events or of the images of a camera.
	if mediaType == "text/event-stream" || mediaType == "multipart/x-mixed-replace" {
		return false
	}
	if slices.Contains([]string{"text", "multipart", "message"}, topLevelType) {
		return true
	}
	words := strings.FieldsFunc(mediaType, func(r rune) bool { return strings.ContainsRune("/+-.", r) })
	return slices.ContainsFunc(words, func(word string) bool { return slices.Contains(textFormats, word) })
}

// peek returns up to size bytes from the start of body, and a replacement for body that
// still has all of it.
func peek(body io.ReadCloser, size int64) ([]byte, io.ReadCloser, error) {
	start, err := io.ReadAll(io.LimitReader(body, size))
	if err != nil {
		return nil, nil, err
	}
	return start, struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(start), body), body}, nil
}
