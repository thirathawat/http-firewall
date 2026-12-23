package policy

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"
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
	if err := checkConfigPath(cfg.Path); err != nil {
		return exception{}, err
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
	if !isPlainTarget(target) {
		return false
	}
	if strings.HasSuffix(e.path, "/") {
		return strings.HasPrefix(target.Path, e.path)
	}
	return target.Path == e.path
}

// checkConfigPath returns an error unless p, a path from the config, starts with a slash
// and is plain.
func checkConfigPath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return errors.New("path must start with a slash")
	}
	if !isPlainPath(p) {
		return errors.New("path must be one that every application reads in the same way, without escapes or dot segments")
	}
	return nil
}

// isPlainTarget reports whether every application reads the path of target in the same
// way.
func isPlainTarget(target *url.URL) bool {
	// An application might not read an encoded slash as the end of a segment.
	return isPlainPath(target.Path) && !strings.Contains(strings.ToUpper(target.RawPath), "%2F")
}

// isPlainPath reports whether every application reads p in the same way. An attacker
// could otherwise use an exception for one path, and reach another one.
func isPlainPath(p string) bool {
	hasSpecial := strings.ContainsFunc(p, func(r rune) bool { return unicode.IsControl(r) || strings.ContainsRune(`%\;?#`, r) })
	if hasSpecial || !utf8.ValidString(p) {
		return false
	}
	for segment := range strings.SplitSeq(p, "/") {
		if segment != strings.TrimSpace(segment) {
			return false
		}
	}
	return strings.TrimSuffix(p, "/") == strings.TrimSuffix(path.Clean(p), "/")
}
