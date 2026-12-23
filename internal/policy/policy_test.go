package policy

import (
	"net/url"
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
		{"id": "strong", "pattern": "<red", "score": 5},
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
		{"one strong rule", []string{"a", "x<red>"}, Verdict{RuleIDs: []string{"strong"}, Score: 5, IsAttack: true}},
		{"score below the threshold", []string{"select"}, Verdict{RuleIDs: []string{"weak-a"}, Score: 2}},
		{"scores of different texts add up", []string{"from", "select"}, Verdict{RuleIDs: []string{"weak-a", "weak-b"}, Score: 5, IsAttack: true}},
		{"a rule counts once", []string{"select select", "select"}, Verdict{RuleIDs: []string{"weak-a"}, Score: 2}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := p.Evaluate(&url.URL{Path: "/"}, tt.texts)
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
		{"full width in the text", "<red", "＜ｒｅｄ"},
		{"full width in the pattern", "＜red", "<red"},
		{"composed letter in the text", "cafe\u0301", "caf\u00e9"},
		{"combining mark after a match", "onload=", "onload=\u0338"},
		{"ligature that isn't expanded", "ﷺ", "aﷺb"},
		{"ligature that is expanded", "جل جلاله", "ﷻ"},
		{"Thai letter with a compatible form", "น้ำ", "ดื่มน้ำ"},
		{"line break", "red.blue", "red\nblue"},
		{"pattern that depends on case", "(?-i:RED)", "RED"},
		{"every alternative", "a|script", "SCRIPT"},
		{"invalid UTF-8 beside a match", "script", "\xffscript\xfe"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := parse(t, `{"rules": [{"id": "a", "pattern": "`+tt.pattern+`", "score": 1}]}`)
			if got := p.Evaluate(&url.URL{Path: "/"}, []string{tt.text}); got.Score != 1 {
				t.Errorf("pattern %q in Evaluate(%q) = %+v, want a match", tt.pattern, tt.text, got)
			}
		})
	}
}

func TestParseDefaultThreshold(t *testing.T) {
	p := parse(t, `{"rules": [{"id": "a", "pattern": "a", "score": 4}, {"id": "b", "pattern": "b", "score": 1}]}`)
	for text, want := range map[string]bool{"a": false, "ab": true} {
		if got := p.Evaluate(&url.URL{Path: "/"}, []string{text}).IsAttack; got != want {
			t.Errorf("Evaluate(%q).IsAttack = %t, want %t", text, got, want)
		}
	}
}

func TestParseRefusesInvalidConfig(t *testing.T) {
	const valid = `{"id": "a", "pattern": "a", "score": 1}`
	parse(t, `{"rules": [`+valid+`]}`)
	for name, config := range map[string]string{
		"empty file":                          ``,
		"no JSON":                             `{`,
		"list":                                `[]`,
		"null":                                `null`,
		"text after the config":               `{} {}`,
		"unknown field":                       `{"treshold": 5}`,
		"field in another case":               `{"Threshold": 5}`,
		"repeated field":                      `{"threshold": 5, "threshold": 6}`,
		"unknown field in a rule":             `{"rules": [{"id": "a", "pattern": "a", "score": 1, "weight": 2}]}`,
		"threshold of zero":                   `{"threshold": 0}`,
		"negative threshold":                  `{"threshold": -1}`,
		"body limit of zero":                  `{"max_body_bytes": 0}`,
		"body limit over 1 GiB":               `{"max_body_bytes": 1073741825}`,
		"rule without an ID":                  `{"rules": [{"pattern": "a", "score": 1}]}`,
		"rule without a pattern":              `{"rules": [{"id": "a", "score": 1}]}`,
		"rule without a score":                `{"rules": [{"id": "a", "pattern": "a"}]}`,
		"negative score":                      `{"rules": [{"id": "a", "pattern": "a", "score": -1}]}`,
		"invalid pattern":                     `{"rules": [{"id": "a", "pattern": "(", "score": 1}]}`,
		"pattern that matches every text":     `{"rules": [{"id": "a", "pattern": "a*", "score": 1}]}`,
		"ID of a built-in rule":               `{"rules": [{"id": "xss-script-tag", "pattern": "a", "score": 1}]}`,
		"exception without a path":            `{"exceptions": [{"rules": ["xss-script-tag"]}]}`,
		"exception with a relative path":      `{"exceptions": [{"path": "a", "rules": ["xss-script-tag"]}]}`,
		"exception for an ambiguous path":     `{"exceptions": [{"path": "/a//b", "rules": ["xss-script-tag"]}]}`,
		"exception without rules":             `{"exceptions": [{"path": "/a"}]}`,
		"exception for an unknown rule":       `{"exceptions": [{"path": "/a", "rules": ["xss-scirpt-tag"]}]}`,
		"scores that overflow":                `{"rules": [{"id": "a", "pattern": "a", "score": 9223372036854775807}, {"id": "b", "pattern": "b", "score": 1}]}`,
		"endpoint without an ID":              `{"endpoints": [{"method": "POST", "path": "/a", "field": "b", "allowed_values": ["c"]}]}`,
		"endpoint without a method":           `{"endpoints": [{"id": "a", "path": "/a", "field": "b", "allowed_values": ["c"]}]}`,
		"endpoint with a relative path":       `{"endpoints": [{"id": "a", "method": "POST", "path": "a", "field": "b", "allowed_values": ["c"]}]}`,
		"endpoint with an escape in the path": `{"endpoints": [{"id": "a", "method": "POST", "path": "/caf%C3%A9", "field": "b", "allowed_values": ["c"]}]}`,
		"endpoint with two methods":           `{"endpoints": [{"id": "a", "method": "POST,PUT", "path": "/a", "field": "b", "allowed_values": ["c"]}]}`,
		"endpoint with an invalid method":     `{"endpoints": [{"id": "a", "method": "PO ST", "path": "/a", "field": "b", "allowed_values": ["c"]}]}`,
		"endpoint with a slash at the end":    `{"endpoints": [{"id": "a", "method": "POST", "path": "/a/", "field": "b", "allowed_values": ["c"]}]}`,
		"endpoint with null as a value":       `{"endpoints": [{"id": "a", "method": "POST", "path": "/a", "field": "b", "allowed_values": [null]}]}`,
		"endpoint without a field":            `{"endpoints": [{"id": "a", "method": "POST", "path": "/a", "allowed_values": ["c"]}]}`,
		"endpoint without values":             `{"endpoints": [{"id": "a", "method": "POST", "path": "/a", "field": "b"}]}`,
		"response limit of zero":              `{"response": {"max_bytes": 0}}`,
		"response limit over 1 GiB":           `{"response": {"max_bytes": 1073741825}}`,
		"response pattern without an ID":      `{"response": {"patterns": [{"pattern": "a"}]}}`,
		"response pattern without a pattern":  `{"response": {"patterns": [{"id": "a"}]}}`,
		"repeated ID":                         `{"rules": [` + valid + `, ` + valid + `]}`,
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

func TestExceptions(t *testing.T) {
	const text = "red blue"
	p := parse(t, `{
		"rules": [{"id": "red", "pattern": "red", "score": 1}, {"id": "blue", "pattern": "blue", "score": 1}, {"id": "all", "pattern": "red blue", "score": 1}],
		"exceptions": [
			{"path": "/exact", "rules": ["red"]},
			{"path": "/tree/", "rules": ["red"]},
			{"path": "/tree/both", "rules": ["blue"]},
			{"path": "/", "rules": ["all"]}
		]
	}`)
	for _, tt := range []struct {
		target *url.URL
		want   []string
	}{
		{&url.URL{Path: "/"}, []string{"red", "blue"}},
		{&url.URL{Path: "/exact"}, []string{"blue"}},
		{&url.URL{Path: "/exact/more"}, []string{"red", "blue"}},
		{&url.URL{Path: "/Exact"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/"}, []string{"blue"}},
		{&url.URL{Path: "/tree/a.b/c"}, []string{"blue"}},
		{&url.URL{Path: "/tree/both"}, nil},
		{&url.URL{Path: "/tree/(1)", RawPath: "/tree/(1)"}, []string{"blue"}},
		{&url.URL{Path: "/tree/a", RawPath: "/tree%2Fa"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/a", RawPath: "/tree%2fa"}, []string{"red", "blue"}},
		// An application might read these paths as ones outside of the tree.
		{&url.URL{Path: "/tree/\xc0\xae\xc0\xae/other"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/a "}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/a?b"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/a#b"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/../other"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/.."}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/./a"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree//a"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/..;/other"}, []string{"red", "blue"}},
		{&url.URL{Path: `/tree/..\other`}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/%2e%2e/other"}, []string{"red", "blue"}},
		{&url.URL{Path: "/tree/.\x00./other"}, []string{"red", "blue"}},
	} {
		if got := p.Evaluate(tt.target, []string{text}).RuleIDs; !slices.Equal(got, tt.want) {
			t.Errorf("rules for the path %q = %q, want %q", tt.target, got, tt.want)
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

func TestFindLeaks(t *testing.T) {
	p := parse(t, `{"response": {"patterns": [
		{"id": "card", "pattern": "4111 1111"}, {"id": "key", "pattern": "private key"}, {"id": "other", "pattern": "other"}
	]}}`)
	if got, want := p.FindLeaks([]string{"a PRIVATE KEY", "and 4111 1111"}), []string{"card", "key"}; !slices.Equal(got, want) {
		t.Errorf("FindLeaks = %q, want %q", got, want)
	}
}

func TestResponseDefaults(t *testing.T) {
	if p := parse(t, `{}`); p.InspectsResponses() {
		t.Error("InspectsResponses() = true without patterns, want false")
	}
	p := parse(t, `{"response": {"patterns": [{"id": "a", "pattern": "a"}]}}`)
	if got := p.MaxResponseBytes(); !p.InspectsResponses() || got != 1<<20 {
		t.Errorf("with a pattern: InspectsResponses() = %t, MaxResponseBytes() = %d, want true, 1 MiB", p.InspectsResponses(), got)
	}
}
