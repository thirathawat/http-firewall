package inspect

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestForms(t *testing.T) {
	for _, tt := range []struct {
		name, text string
		want       []string
	}{
		{"plain", "hello", []string{"hello"}},
		{"percent-encoded", "%3Cscript", []string{"%3Cscript", "<script"}},
		{"percent-encoded twice", "%253Cscript", []string{"%253Cscript", "%3Cscript", "<script"}},
		{"plus as a space", "union+select", []string{"union+select", "union select"}},
		{"incomplete escapes", "100% %zz %4", []string{"100% %zz %4"}},
		{"valid beside incomplete escapes", "100%%3C", []string{"100%%3C", "100%<"}},
		{"JSON escape", `"\u003cscript"`, []string{`"\u003cscript"`, `"<script"`}},
		{"short JSON escapes", `\"a\/b\\c\n\t\r`, []string{`\"a\/b\\c\n\t\r`, "\"a/b\\c\n\t\r"}},
		{"rare JSON escapes", `a\b\f\`, []string{`a\b\f\`, "a\b\f\\"}},
		{"surrogate pair", `\ud83d\ude00`, []string{`\ud83d\ude00`, "😀"}},
		{"incomplete JSON escapes", `\u00 \x`, []string{`\u00 \x`}},
		{"JSON in a form", `a=%7B%22b%22%3A%22%5Cu003cscript%22%7D`, []string{
			`a=%7B%22b%22%3A%22%5Cu003cscript%22%7D`, `a={"b":"\u003cscript"}`, `a={"b":"<script"}`,
		}},
		// Decoding everything first would close the tag and hide the attack.
		{"percent sign beside a JSON escape", `\u003csvg %3e onload=`, []string{
			`\u003csvg %3e onload=`, `<svg %3e onload=`, `\u003csvg > onload=`, `<svg > onload=`,
		}},
		{"percent-encoded three times", "%25253C", []string{"%25253C", "%253C", "%3C"}},
		{"percent-encoded Unicode", "%u003cscript %uff1c %ud83d%ude00", []string{
			"%u003cscript %uff1c %ud83d%ude00", "<script ＜ 😀",
		}},
		// Most applications don't decode the first escape, which would close the tag.
		{"both kinds of percent-encoding", "%3Csvg %u003e onload=", []string{
			"%3Csvg %u003e onload=", "<svg %u003e onload=", "<svg > onload=",
		}},
		{"percent-encoding in a JSON escape", `\u0025\u0033cscript`, []string{`\u0025\u0033cscript`, "%3cscript", "<script"}},
		{"percent-encoding in UTF-16", "%\x003\x00C\x00s\x00", []string{"%\x003\x00C\x00s\x00", "%3Cs", "<s"}},
		{"NUL bytes of UTF-16", "<\x00s\x00", []string{"<\x00s\x00", "<s"}},
		{"percent-encoded NUL byte", "<%00s", []string{"<%00s", "<\x00s", "<s"}},
		{"NUL byte as a JSON escape", `<\u0000s`, []string{`<\u0000s`, "<\x00s", "<s"}},
		{"JSON escape in UTF-16", "\\\x00u\x000\x000\x003\x00c\x00", []string{
			"\\\x00u\x000\x000\x003\x00c\x00", `\u003c`, "<",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Forms(tt.text); !slices.Equal(got, tt.want) {
				t.Errorf("Forms(%q) = %q, want %q", tt.text, got, tt.want)
			}
		})
	}
}

// TestFormsContainWhatApplicationsRead pairs an encoded text with the result of decoders
// that some application applies one after the other.
func TestFormsContainWhatApplicationsRead(t *testing.T) {
	utf16 := func(text string) string { return strings.Join(strings.Split(text, ""), "\x00") + "\x00" }
	percent := func(text string) string {
		var encoded strings.Builder
		for _, b := range []byte(text) {
			fmt.Fprintf(&encoded, "%%%02X", b)
		}
		return encoded.String()
	}
	for _, tt := range []struct{ name, text, want string }{
		{"percent, then UTF-16", "%3C\x00" + utf16("svg %3e onload="), "<svg %3e onload="},
		{"UTF-16, then percent", utf16("%3Csvg"), "<svg"},
		{"percent, then UTF-16, then JSON", percent(utf16(`"\u003cscript"`)), `"<script"`},
		{"percent twice, then UTF-16", percent(percent(utf16("<script"))), "<script"},
		{"percent, then UTF-16, then percent", percent(utf16("%3Cscript")), "<script"},
		{"ASP.NET", "a=%u003csvg %u00253e onload=x", "a=<svg %3e onload=x"},
		{"ASP.NET with an encoded plus sign", "a=1%27%u002b%27x", "a=1'+'x"},
		{"ASP.NET, then JSON", `%u005cu003cscript`, "<script"},
		{"ASP.NET, then JSON without NUL bytes", `%u005c%00u003cscript`, "<script"},
		{"JSON without NUL bytes, then percent twice", `\u0025\u0000253cscript`, "<script"},
	} {
		if got := Forms(tt.text); !slices.Contains(got, tt.want) {
			t.Errorf("%s: Forms(%q) = %q, want one equal to %q", tt.name, tt.text, got, tt.want)
		}
	}
}

func FuzzForms(f *testing.F) {
	f.Add(`%253C\u003c%`)
	f.Fuzz(func(t *testing.T, text string) {
		got := Forms(text)
		if len(got) == 0 || got[0] != text {
			t.Errorf("Forms(%q) = %q, want the text itself first", text, got)
		}
		for _, form := range got {
			if len(form) > len(text) {
				t.Errorf("Forms(%q) has a longer form %q", text, form)
			}
			if !slices.Contains(got, removeNUL(form)) {
				t.Errorf("Forms(%q) has %q, want it without NUL bytes too", text, form)
			}
		}
	})
}

func TestTextsCoverEveryPartOfARequest(t *testing.T) {
	const attack = "<script"
	encoded := "%3Cscript"
	newRequest := func(target string) *http.Request {
		return httptest.NewRequest(http.MethodPost, target, nil)
	}
	withHeader := func(name, value string) *http.Request {
		r := newRequest("/")
		r.Header.Add(name, "first")
		r.Header.Add(name, value)
		return r
	}
	withHost := newRequest("/")
	withHost.Host = attack
	for _, tt := range []struct {
		name string
		r    *http.Request
		body string
	}{
		{"path", newRequest("/a/" + encoded), ""},
		{"path encoded twice", newRequest("/a/%253Cscript"), ""},
		{"query value", newRequest("/?q=" + encoded), ""},
		{"query name", newRequest("/?" + encoded + "=1"), ""},
		{"query beside an invalid escape", newRequest("/?a=%zz&q=" + encoded), ""},
		{"query after a semicolon", newRequest("/?a=1;q=" + encoded), ""},
		{"second header field", withHeader("X-Custom", attack), ""},
		{"encoded cookie", withHeader("Cookie", "a="+encoded), ""},
		{"octal escapes in a cookie", withHeader("Cookie", `a="\074script\076"`), ""},
		{"backslashes in a cookie", withHeader("Cookie", `a="\<\s\c\r\i\p\t"`), ""},
		{"host", withHost, ""},
		{"JSON body", newRequest("/"), `{"a": [{"b": "\u003cscript"}]}`},
		{"JSON name", newRequest("/"), `{"\u003cscript": 1}`},
		{"JSON after a syntax error", newRequest("/"), `{,"a": "\u003cscript"`},
		{"form body", newRequest("/"), "a=1&b=" + encoded},
		{"multipart body", newRequest("/"), "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n<script>\r\n--x--"},
		{"UTF-16 body", newRequest("/"), "<\x00s\x00c\x00r\x00i\x00p\x00t\x00"},
		{"binary body", newRequest("/"), "\xff\x00<script\xfe"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			texts := Texts(tt.r, []byte(tt.body))
			if !slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, attack) }) {
				t.Errorf("Texts = %q, want one with %q", texts, attack)
			}
		})
	}
}

func TestTextsDecodeCookiesLikePython(t *testing.T) {
	for cookie, want := range map[string]string{
		`a=\b\`:   `a=b\`,
		`a=\474`:  "a=474", // The value of the octal number would be too high for a byte.
		`a=\\074`: `a=\074`,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Cookie", cookie)
		if texts := Texts(r, nil); !slices.Contains(texts, want) {
			t.Errorf("Texts with the cookie %q = %q, want one equal to %q", cookie, texts, want)
		}
	}
}

func TestTextsKeepEncodedPlusSigns(t *testing.T) {
	texts := Texts(httptest.NewRequest(http.MethodGet, "/x%2527%2B%2527y", nil), nil)
	if want := "/x'+'y"; !slices.Contains(texts, want) {
		t.Errorf("Texts = %q, want one equal to %q", texts, want)
	}
}

func TestTextsKeepPlusSigns(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x%2527+%2527%2By%2fz?q=a+b", nil)
	r.Header.Set("Cookie", "a=%27+%27z")
	texts := Texts(r, nil)
	for _, want := range []string{
		"/x%2527+%2527%2By%2fz", // The path as the client sent it.
		"/x'+'+y/z", "a='+'z",   // Only forms and queries use a plus sign as a space,
		"a=' 'z", // but some applications decode cookies in the same way.
		"q=a b",
	} {
		if !slices.Contains(texts, want) {
			t.Errorf("Texts = %q, want one equal to %q", texts, want)
		}
	}
}
