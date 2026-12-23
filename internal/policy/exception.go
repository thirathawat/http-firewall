package policy

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

// exception turns rules off for a part of the application.
type exception struct {
	path    string
	ruleIDs []string
}

type exceptionConfig struct {
	// Path is one path or, if it ends in a slash, everything below it.
	Path    string   `json:"path"`
	RuleIDs []string `json:"rules"`
}

func newException(cfg exceptionConfig, rules []rule) (exception, error) {
	if !strings.HasPrefix(cfg.Path, "/") {
		return exception{}, errors.New("path must start with a slash")
	}
	if !isPlainPath(cfg.Path) {
		return exception{}, errors.New("path must be one that every application reads in the same way, without escapes or dot segments")
	}
	if len(cfg.RuleIDs) == 0 {
		return exception{}, errors.New("rules is missing")
	}
	for _, id := range cfg.RuleIDs {
		if !slices.ContainsFunc(rules, func(r rule) bool { return r.id == id }) {
			return exception{}, fmt.Errorf("no rule has the ID %q", id)
		}
	}
	return exception{path: cfg.Path, ruleIDs: cfg.RuleIDs}, nil
}

// appliesTo reports whether the exception covers a request for target.
func (e exception) appliesTo(target *url.URL) bool {
	if e.path == "/" {
		return true
	}
	// An application might not read an encoded slash as the end of a segment.
	hasEncodedSlash := strings.Contains(strings.ToUpper(target.RawPath), "%2F")
	if hasEncodedSlash || !isPlainPath(target.Path) {
		return false
	}
	if strings.HasSuffix(e.path, "/") {
		return strings.HasPrefix(target.Path, e.path)
	}
	return target.Path == e.path
}

// isPlainPath reports whether every application reads p in the same way. An attacker
// could otherwise use an exception for one path, and reach another one.
func isPlainPath(p string) bool {
	hasSpecial := strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || strings.ContainsRune(`%\;`, r) })
	return !hasSpecial && utf8.ValidString(p) && strings.TrimSuffix(p, "/") == strings.TrimSuffix(path.Clean(p), "/")
}
