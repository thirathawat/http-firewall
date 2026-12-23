package policy

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/thirathawat/http-firewall/internal/inspect"
)

// endpoint restricts one field of the JSON objects that an endpoint accepts, for example
// until a vulnerable application is fixed.
type endpoint struct {
	id            string
	method        string
	path          string // In the form of canonicalPath.
	field         string
	allowedValues []string
}

type endpointConfig struct {
	ID            string    `json:"id"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Field         string    `json:"field"`
	AllowedValues []*string `json:"allowed_values"` // A pointer distinguishes null.
}

var methodName = regexp.MustCompile(`^[A-Za-z-]+$`)

func newEndpoint(cfg endpointConfig) (endpoint, error) {
	if err := checkConfigPath(cfg.Path); err != nil {
		return endpoint{}, err
	}
	switch {
	case cfg.ID == "":
		return endpoint{}, errors.New("id is missing")
	case !methodName.MatchString(cfg.Method):
		return endpoint{}, errors.New("method must be one name, such as POST")
	case cfg.Path != "/" && strings.HasSuffix(cfg.Path, "/"):
		return endpoint{}, errors.New("path must not end in a slash, because it stands for one path only")
	case cfg.Field == "":
		return endpoint{}, errors.New("field is missing")
	case len(cfg.AllowedValues) == 0 || slices.Contains(cfg.AllowedValues, nil):
		return endpoint{}, errors.New("allowed_values must be a list of strings")
	}
	e := endpoint{id: cfg.ID, method: cfg.Method, path: canonicalPath(cfg.Path), field: cfg.Field}
	for _, value := range cfg.AllowedValues {
		e.allowedValues = append(e.allowedValues, *value)
	}
	return e, nil
}

// ViolatedEndpoints returns the IDs of the endpoints that r is for, and whose field has a
// value in r or body that isn't allowed. A request that applications could read in
// different ways violates the endpoint too.
func (p *Policy) ViolatedEndpoints(r *http.Request, body []byte) []string {
	var ids []string
	for _, e := range p.endpoints {
		if !e.matches(r) {
			continue
		}
		if !e.allowsQuery(r.URL.RawQuery) || !isJSON(r.Header) || !e.allowsBody(body) {
			ids = append(ids, e.id)
		}
	}
	return ids
}

// matches reports whether an application might read r as a request for the endpoint.
func (e endpoint) matches(r *http.Request) bool {
	return e.matchesMethod(r) && e.matchesPath(r.URL)
}

// matchesMethod also considers the fields that let a client replace the method.
func (e endpoint) matchesMethod(r *http.Request) bool {
	if strings.EqualFold(r.Method, e.method) {
		return true
	}
	for _, name := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		for method := range strings.SplitSeq(strings.Join(fieldValues(r.Header, name), ","), ",") {
			if strings.EqualFold(strings.TrimSpace(method), e.method) {
				return true
			}
		}
	}
	return false
}

// fieldValues returns the values of a header field, also if its name is spelled with
// underscores, which some applications don't distinguish from hyphens.
func fieldValues(header http.Header, name string) []string {
	var values []string
	for key, keyValues := range header {
		if strings.EqualFold(strings.ReplaceAll(key, "_", "-"), name) {
			values = append(values, keyValues...)
		}
	}
	return values
}

// matchesPath also considers an extension such as ".json", which can select a format.
//
// Applications differ in how they read a path that isn't plain, in more ways than a list
// could cover. Such a path matches if it has all segments of the endpoint anywhere.
func (e endpoint) matchesPath(target *url.URL) bool {
	if isPlainTarget(target) {
		requestPath := canonicalPath(target.Path)
		return requestPath == e.path || strings.TrimSuffix(requestPath, path.Ext(requestPath)) == e.path
	}
	decoded := strings.ToLower(inspect.DecodePercent(target.Path))
	// Some applications remove these characters.
	decoded = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, decoded)
	for segment := range strings.SplitSeq(e.path, "/") {
		if !strings.Contains(decoded, segment) {
			return false
		}
	}
	return true
}

// canonicalPath returns the same path for the spellings of a plain path that applications
// don't distinguish.
func canonicalPath(p string) string { return strings.ToLower(strings.TrimSuffix(p, "/")) }

// allowsQuery reports whether query is readable and doesn't have the field, which some
// applications look for there too.
func (e endpoint) allowsQuery(query string) bool {
	values, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	field := replaceSpecial.Replace(e.field)
	for parameter := range values {
		for _, name := range parameterNames(parameter) {
			if strings.EqualFold(name, field) {
				return false
			}
		}
	}
	return true
}

// parameterNames returns the names that an application might give to a query parameter.
// PHP and some libraries for JavaScript read "role[]" and "[role]" as "role". PHP also
// reads "user[role" as "user_role".
func parameterNames(parameter string) []string {
	name, _, _ := strings.Cut(strings.TrimLeft(parameter, " []"), "\x00")
	beforeBracket := name
	if end := strings.IndexAny(name, "[]"); end >= 0 {
		beforeBracket = name[:end]
	}
	return []string{replaceSpecial.Replace(beforeBracket), replaceSpecial.Replace(name)}
}

// replaceSpecial replaces characters in the name of a parameter like PHP does.
var replaceSpecial = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

func isJSON(header http.Header) bool {
	// Some applications ignore the spelling with an underscore, and others don't.
	types := header["Content-Type"]
	if len(types) != 1 || len(fieldValues(header, "Content-Type")) != 1 {
		return false
	}
	mediaType, parameters, err := mime.ParseMediaType(types[0])
	if err != nil || mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		return false
	}
	charset, ok := parameters["charset"]
	return !ok || strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "utf8")
}

// allowsBody reports whether body is a JSON object in which the field has only allowed
// values, or is missing.
func (e endpoint) allowsBody(body []byte) bool {
	var object map[string]jsontext.Value
	// This refuses repeated names, of which applications can use either.
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return false
	}
	for name, value := range object {
		if name == e.field && e.allowsValue(value) {
			continue
		}
		if strings.EqualFold(name, e.field) { // Some applications ignore case.
			return false
		}
	}
	return true
}

// allowsValue reports whether value is an allowed string, or a list of them.
func (e endpoint) allowsValue(value jsontext.Value) bool {
	values := []jsontext.Value{value}
	if value.Kind() == '[' {
		if err := json.Unmarshal(value, &values); err != nil {
			return false
		}
	}
	return len(values) > 0 && !slices.ContainsFunc(values, func(v jsontext.Value) bool {
		var text string
		err := json.Unmarshal(v, &text)
		return v.Kind() != '"' || err != nil || !slices.Contains(e.allowedValues, text)
	})
}
