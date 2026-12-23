// Package policy decides which requests and responses the firewall blocks, based on built-in
// rules and a config file.
package policy

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const (
	// defaultThreshold is equal to the score of one critical rule in the OWASP Core Rule Set.
	defaultThreshold    = 5
	defaultMaxBodyBytes = 1 << 20 // The default of nginx.
	highestMaxBodyBytes = 1 << 30
)

// Policy is a set of rules. It's safe for concurrent use.
type Policy struct {
	threshold    int
	maxBodyBytes int64
	rules        []rule
	exceptions   []exception
	endpoints    []endpoint
	response     responsePolicy
}

type rule struct {
	id    string
	score int
	// patterns are for texts from normalize. At least one of them must match. The patterns of a
	// built-in rule are for the same texts in lower case.
	patterns  []*regexp.Regexp
	isBuiltIn bool
}

func (r rule) matches(normalized, lowerCase string) bool {
	text := normalized
	if r.isBuiltIn {
		text = lowerCase
	}
	return slices.ContainsFunc(r.patterns, func(p *regexp.Regexp) bool { return p.MatchString(text) })
}

// Verdict is the result of the rules for one request.
type Verdict struct {
	// RuleIDs has the rules that match: the built-in ones, and then the others in the order
	// of the config.
	RuleIDs []string
	// Score is the sum of the scores of these rules.
	Score int
	// IsAttack reports whether the score reaches the threshold.
	IsAttack bool
}

// config is the content of a config file.
type config struct {
	Threshold    int   `json:"threshold"`
	MaxBodyBytes int64 `json:"max_body_bytes"`
	// Rules are added to the built-in ones.
	Rules      []ruleConfig      `json:"rules"`
	Exceptions []exceptionConfig `json:"exceptions"`
	Endpoints  []endpointConfig  `json:"endpoints"`
	Response   responseConfig    `json:"response"`
}

type ruleConfig struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Score   int    `json:"score"`
}

// Parse reads a config in JSON format. It refuses unknown and repeated fields, because a
// mistyped name would otherwise turn off protection without notice.
func Parse(data []byte) (*Policy, error) {
	cfg := config{
		Threshold:    defaultThreshold,
		MaxBodyBytes: defaultMaxBodyBytes,
		Response:     responseConfig{MaxBytes: defaultMaxResponseBytes},
	}
	if err := json.Unmarshal(data, &cfg, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	if cfg.Threshold <= 0 {
		return nil, errors.New("threshold must be greater than 0")
	}
	if cfg.MaxBodyBytes <= 0 || cfg.MaxBodyBytes > highestMaxBodyBytes {
		return nil, fmt.Errorf("max_body_bytes must be from 1 to %d", highestMaxBodyBytes)
	}
	p := &Policy{threshold: cfg.Threshold, maxBodyBytes: cfg.MaxBodyBytes}
	seen := make(map[string]bool)
	unusedScore := math.MaxInt // What the sum of all scores can still grow by.
	for _, builtIn := range builtInRules {
		seen[builtIn.id] = true
		unusedScore -= builtIn.score
		p.rules = append(p.rules, builtIn.compile())
	}
	for i, ruleCfg := range cfg.Rules {
		r, err := newRule(ruleCfg)
		if err != nil {
			return nil, fmt.Errorf("rule %d (%q): %w", i+1, ruleCfg.ID, err)
		}
		if seen[r.id] {
			return nil, fmt.Errorf("rule %d: another rule has the ID %q too", i+1, r.id)
		}
		if r.score > unusedScore {
			return nil, fmt.Errorf("rule %d (%q): the sum of all scores is too high", i+1, r.id)
		}
		unusedScore -= r.score
		seen[r.id] = true
		p.rules = append(p.rules, r)
	}
	for i, exceptionCfg := range cfg.Exceptions {
		e, err := newException(exceptionCfg, p.rules)
		if err != nil {
			return nil, fmt.Errorf("exception %d (%q): %w", i+1, exceptionCfg.Path, err)
		}
		p.exceptions = append(p.exceptions, e)
	}
	for i, endpointCfg := range cfg.Endpoints {
		e, err := newEndpoint(endpointCfg)
		if err != nil {
			return nil, fmt.Errorf("endpoint %d (%q): %w", i+1, endpointCfg.ID, err)
		}
		p.endpoints = append(p.endpoints, e)
	}
	response, err := newResponsePolicy(cfg.Response)
	if err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	p.response = response
	return p, nil
}

// MaxBodyBytes returns the size of the largest request body that the firewall accepts.
func (p *Policy) MaxBodyBytes() int64 { return p.maxBodyBytes }

// Evaluate returns the verdict on a request for target that contains texts.
func (p *Policy) Evaluate(target *url.URL, texts []string) Verdict {
	rules := slices.DeleteFunc(slices.Clone(p.rules), func(r rule) bool { return p.isExcepted(r.id, target) })
	matches := make([]bool, len(rules))
	for _, text := range texts {
		// Only one normalized text is in memory at a time, because it can be much longer.
		normalized := normalize(text)
		lowerCase := lowerASCII(normalized)
		for i, r := range rules {
			matches[i] = matches[i] || r.matches(normalized, lowerCase)
		}
	}
	var verdict Verdict
	for i, r := range rules {
		if matches[i] {
			verdict.RuleIDs = append(verdict.RuleIDs, r.id)
			verdict.Score += r.score
		}
	}
	verdict.IsAttack = verdict.Score >= p.threshold
	return verdict
}

func (p *Policy) isExcepted(ruleID string, target *url.URL) bool {
	return slices.ContainsFunc(p.exceptions, func(e exception) bool {
		return e.appliesTo(target) && slices.Contains(e.ruleIDs, ruleID)
	})
}

func newRule(cfg ruleConfig) (rule, error) {
	if cfg.ID == "" {
		return rule{}, errors.New("id is missing")
	}
	if cfg.Score <= 0 {
		return rule{}, errors.New("score must be greater than 0")
	}
	pattern, err := compilePattern(cfg.Pattern)
	if err != nil {
		return rule{}, err
	}
	return rule{id: cfg.ID, score: cfg.Score, patterns: []*regexp.Regexp{pattern}}, nil
}

// compilePattern returns a pattern for texts from [normalize]. It ignores case, and its
// dots match line breaks, so that neither hides an attack.
func compilePattern(pattern string) (*regexp.Regexp, error) {
	compiled, err := regexp.Compile("(?is)" + normalize(pattern))
	if err != nil {
		return nil, err
	}
	if compiled.MatchString("") {
		return nil, errors.New("pattern is missing or matches every text")
	}
	return compiled, nil
}

// normalize replaces letters by compatible ones, such as full-width letters by ASCII.
// Applications and databases that do the same would otherwise restore a hidden attack.
func normalize(text string) string {
	// This ligature would grow to 11 times its size, so that a small request could take a
	// lot of memory and time. It stands for Arabic letters only.
	const longLigature = "\ufdfa"
	parts := strings.Split(text, longLigature)
	for i, part := range parts {
		// NFKD, unlike NFKC, doesn't join a character such as "<" with a combining mark.
		parts[i] = norm.NFKD.String(part)
	}
	return strings.Join(parts, longLigature)
}

// lowerASCII is faster than [strings.ToLower], and keeps bytes that aren't valid UTF-8.
func lowerASCII(text string) string {
	lower := []byte(text)
	for i, b := range lower {
		if 'A' <= b && b <= 'Z' {
			lower[i] = b - 'A' + 'a'
		}
	}
	return string(lower)
}
