package policy

import (
	"slices"
	"testing"
	"unicode"
)

func parse(t *testing.T, config string) *Policy {
	t.Helper()
	p, err := Parse([]byte(config))
	if err != nil {
		t.Fatalf("Parse(%s): %v", config, err)
	}
	return p
}

func TestEvaluate(t *testing.T) {
	p := parse(t, `{"threshold": 5, "rules": [
		{"id": "strong", "pattern": "<script", "score": 5},
		{"id": "weak-a", "pattern": "select", "score": 2},
		{"id": "weak-b", "pattern": "from", "score": 3}
	]}`)
	for _, tt := range []struct {
		name  string
		texts []string
		want  Verdict
	}{
		{"nothing to search", nil, Verdict{}},
		{"no match", []string{"hello"}, Verdict{}},
		{"one strong rule", []string{"a", "x<script>"}, Verdict{RuleIDs: []string{"strong"}, Score: 5, IsAttack: true}},
		{"score below the threshold", []string{"select"}, Verdict{RuleIDs: []string{"weak-a"}, Score: 2}},
		{"scores of different texts add up", []string{"from", "select"}, Verdict{RuleIDs: []string{"weak-a", "weak-b"}, Score: 5, IsAttack: true}},
		{"a rule counts once", []string{"select select", "select"}, Verdict{RuleIDs: []string{"weak-a"}, Score: 2}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := p.Evaluate(tt.texts)
			if !slices.Equal(got.RuleIDs, tt.want.RuleIDs) || got.Score != tt.want.Score || got.IsAttack != tt.want.IsAttack {
				t.Errorf("Evaluate(%q) = %+v, want %+v", tt.texts, got, tt.want)
			}
		})
	}
}

func TestEvaluateFindsOtherSpellings(t *testing.T) {
	for _, tt := range []struct{ name, pattern, text string }{
		{"upper case in the text", "script", "SCRIPT"},
		{"upper case in the pattern", "SCRIPT", "script"},
		{"full width in the text", "<script", "＜ｓｃｒｉｐｔ"},
		{"full width in the pattern", "＜script", "<script"},
		{"composed letter in the text", "cafe\u0301", "caf\u00e9"},
		{"combining mark after a match", "onload=", "onload=\u0338"},
		{"ligature that isn't expanded", "ﷺ", "aﷺb"},
		{"ligature that is expanded", "جل جلاله", "ﷻ"},
		{"Thai letter with a compatible form", "น้ำ", "ดื่มน้ำ"},
		{"line break", "union.select", "union\nselect"},
		{"every alternative", "a|script", "SCRIPT"},
		{"invalid UTF-8 beside a match", "script", "\xff<script\xfe"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := parse(t, `{"rules": [{"id": "a", "pattern": "`+tt.pattern+`", "score": 1}]}`)
			if got := p.Evaluate([]string{tt.text}); got.Score != 1 {
				t.Errorf("pattern %q in Evaluate(%q) = %+v, want a match", tt.pattern, tt.text, got)
			}
		})
	}
}

func TestParseDefaultThreshold(t *testing.T) {
	p := parse(t, `{"rules": [{"id": "a", "pattern": "a", "score": 4}, {"id": "b", "pattern": "b", "score": 1}]}`)
	for text, want := range map[string]bool{"a": false, "ab": true} {
		if got := p.Evaluate([]string{text}).IsAttack; got != want {
			t.Errorf("Evaluate(%q).IsAttack = %t, want %t", text, got, want)
		}
	}
}

func TestParseRefusesInvalidConfig(t *testing.T) {
	const valid = `{"id": "a", "pattern": "a", "score": 1}`
	parse(t, `{"rules": [`+valid+`]}`)
	for name, config := range map[string]string{
		"empty file":                      ``,
		"no JSON":                         `{`,
		"list":                            `[]`,
		"null":                            `null`,
		"text after the config":           `{} {}`,
		"unknown field":                   `{"treshold": 5}`,
		"field in another case":           `{"Threshold": 5}`,
		"repeated field":                  `{"threshold": 5, "threshold": 6}`,
		"unknown field in a rule":         `{"rules": [{"id": "a", "pattern": "a", "score": 1, "weight": 2}]}`,
		"threshold of zero":               `{"threshold": 0}`,
		"negative threshold":              `{"threshold": -1}`,
		"body limit of zero":              `{"max_body_bytes": 0}`,
		"body limit over 1 GiB":           `{"max_body_bytes": 1073741825}`,
		"rule without an ID":              `{"rules": [{"pattern": "a", "score": 1}]}`,
		"rule without a pattern":          `{"rules": [{"id": "a", "score": 1}]}`,
		"rule without a score":            `{"rules": [{"id": "a", "pattern": "a"}]}`,
		"negative score":                  `{"rules": [{"id": "a", "pattern": "a", "score": -1}]}`,
		"invalid pattern":                 `{"rules": [{"id": "a", "pattern": "(", "score": 1}]}`,
		"pattern that matches every text": `{"rules": [{"id": "a", "pattern": "a*", "score": 1}]}`,
		"scores that overflow":            `{"rules": [{"id": "a", "pattern": "a", "score": 9223372036854775807}, {"id": "b", "pattern": "b", "score": 1}]}`,
		"repeated ID":                     `{"rules": [` + valid + `, ` + valid + `]}`,
	} {
		if _, err := Parse([]byte(config)); err == nil {
			t.Errorf("%s: Parse(%s) succeeded, want an error", name, config)
		}
	}
}

func TestMaxBodyBytes(t *testing.T) {
	for _, tt := range []struct {
		config string
		want   int64
	}{
		{`{}`, 1 << 20},
		{`{"max_body_bytes": 10}`, 10},
	} {
		if got := parse(t, tt.config).MaxBodyBytes(); got != tt.want {
			t.Errorf("MaxBodyBytes of %s = %d, want %d", tt.config, got, tt.want)
		}
	}
}

func TestNormalizeLimitsGrowth(t *testing.T) {
	const highestGrowth = 6 // Of the other characters in Unicode.
	for r := range rune(unicode.MaxRune) {
		if text := string(r); len(normalize(text)) > highestGrowth*len(text) {
			t.Errorf("normalize(%q) has %d bytes, want at most %d", text, len(normalize(text)), highestGrowth*len(text))
		}
	}
}
