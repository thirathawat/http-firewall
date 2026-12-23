package policy

import (
	"errors"
	"fmt"
	"regexp"
)

const defaultMaxResponseBytes = 1 << 20

// responsePolicy decides which responses must not leave the application.
type responsePolicy struct {
	maxBytes int64
	leaks    []leak
}

// leak is a pattern for text that must not leave the application.
type leak struct {
	id      string
	pattern *regexp.Regexp
}

type responseConfig struct {
	MaxBytes int64        `json:"max_bytes"`
	Patterns []leakConfig `json:"patterns"`
}

type leakConfig struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
}

func newLeak(cfg leakConfig) (leak, error) {
	if cfg.ID == "" {
		return leak{}, errors.New("id is missing")
	}
	pattern, err := compilePattern(cfg.Pattern)
	if err != nil {
		return leak{}, err
	}
	return leak{id: cfg.ID, pattern: pattern}, nil
}

func newResponsePolicy(cfg responseConfig) (responsePolicy, error) {
	if cfg.MaxBytes <= 0 || cfg.MaxBytes > highestMaxBodyBytes {
		return responsePolicy{}, fmt.Errorf("max_bytes must be from 1 to %d", highestMaxBodyBytes)
	}
	policy := responsePolicy{maxBytes: cfg.MaxBytes}
	for i, leakCfg := range cfg.Patterns {
		l, err := newLeak(leakCfg)
		if err != nil {
			return responsePolicy{}, fmt.Errorf("pattern %d (%q): %w", i+1, leakCfg.ID, err)
		}
		policy.leaks = append(policy.leaks, l)
	}
	return policy, nil
}

// InspectsResponses reports whether the config has patterns for responses.
func (p *Policy) InspectsResponses() bool { return len(p.response.leaks) > 0 }

// MaxResponseBytes returns the size of the largest response that can be inspected.
func (p *Policy) MaxResponseBytes() int64 { return p.response.maxBytes }

// FindLeaks returns the IDs of the response patterns that match any of texts.
func (p *Policy) FindLeaks(texts []string) []string {
	matches := make([]bool, len(p.response.leaks))
	for _, text := range texts {
		normalized := normalize(text)
		for i, l := range p.response.leaks {
			matches[i] = matches[i] || l.pattern.MatchString(normalized)
		}
	}
	var ids []string
	for i, l := range p.response.leaks {
		if matches[i] {
			ids = append(ids, l.id)
		}
	}
	return ids
}
