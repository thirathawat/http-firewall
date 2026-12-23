package policy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

const signupConfig = `{"endpoints": [
	{"id": "signup-role", "method": "POST", "path": "/api/users", "field": "role", "allowed_values": ["guest", "member"]}
]}`

func TestEndpointChecksValue(t *testing.T) {
	p := parse(t, signupConfig)
	for _, tt := range []struct {
		name, target, contentType, body string
		wantAllowed                     bool
	}{
		{"allowed value", "/api/users", "application/json", `{"name": "a", "role": "guest"}`, true},
		{"allowed values in a list", "/api/users", "application/json; charset=UTF-8", `{"role": ["guest", "member"]}`, true},
		{"JSON-based type", "/api/users", "application/vnd.api+json", `{"role": "guest"}`, true},
		{"no value", "/api/users?next=a", "application/json", `{"name": "a"}`, true},
		{"another value", "/api/users", "application/json", `{"role": "admin"}`, false},
		{"another value in a list", "/api/users", "application/json", `{"role": ["guest", "admin"]}`, false},
		{"empty list", "/api/users", "application/json", `{"role": []}`, false},
		{"number", "/api/users", "application/json", `{"role": 1}`, false},
		{"null", "/api/users", "application/json", `{"role": null}`, false},
		{"nested list", "/api/users", "application/json", `{"role": [["guest"]]}`, false},
		{"other case of a value", "/api/users", "application/json", `{"role": "Guest"}`, false},
		{"escaped name", "/api/users", "application/json", `{"r\u006fle": "admin"}`, false},
		{"other case of the name", "/api/users", "application/json", `{"role": "guest", "Role": "admin"}`, false},
		{"repeated name", "/api/users", "application/json", `{"role": "admin", "role": "guest"}`, false},
		{"list of objects", "/api/users", "application/json", `[{"role": "admin"}]`, false},
		{"text after the object", "/api/users", "application/json", `{"role": "guest"} {"role": "admin"}`, false},
		{"invalid JSON", "/api/users", "application/json", `{"role": "guest",}`, false},
		{"null as the body", "/api/users", "application/json", `null`, false},
		{"empty body", "/api/users", "application/json", ``, false},
		{"form", "/api/users", "application/x-www-form-urlencoded", `role=admin`, false},
		{"no type", "/api/users", "", `{"role": "guest"}`, false},
		{"other charset", "/api/users", "application/json; charset=utf-7", `{"role": "guest"}`, false},
		{"value in the query", "/api/users?role=admin", "application/json", `{"role": "guest"}`, false},
		{"other case in the query", "/api/users?Role=admin", "application/json", `{}`, false},
		{"list in the query", "/api/users?role[]=admin", "application/json", `{}`, false},
		{"brackets in the query", "/api/users?[role]=admin", "application/json", `{}`, false},
		{"encoded brackets in the query", "/api/users?%5Brole%5D=admin", "application/json", `{}`, false},
		{"space before the name", "/api/users?+role=admin", "application/json", `{}`, false},
		{"NUL byte after the name", "/api/users?role%00x=admin", "application/json", `{}`, false},
		{"list with null", "/api/users", "application/json", `{"role": ["guest", null]}`, false},
		{"other name of UTF-8", "/api/users", "application/json; charset=utf8", `{"role": "guest"}`, true},
		{"unreadable query", "/api/users?a=1;role=admin", "application/json", `{}`, false},
	} {
		r := httptest.NewRequest(http.MethodPost, tt.target, nil)
		if tt.contentType != "" {
			r.Header.Set("Content-Type", tt.contentType)
		}
		var want []string
		if !tt.wantAllowed {
			want = []string{"signup-role"}
		}
		if got := p.ViolatedEndpoints(r, []byte(tt.body)); !slices.Equal(got, want) {
			t.Errorf("%s: ViolatedEndpoints = %q, want %q", tt.name, got, want)
		}
	}
}

func TestEndpointNeedsOneContentType(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/users", nil)
	r.Header["Content-Type"] = []string{"application/json", "application/x-www-form-urlencoded"}
	if got := parse(t, signupConfig).ViolatedEndpoints(r, []byte(`{"role": "guest"}`)); len(got) != 1 {
		t.Errorf("ViolatedEndpoints = %q, want the endpoint", got)
	}
}

func TestEndpointRefusesTypeWithUnderscore(t *testing.T) {
	for _, header := range []http.Header{
		{"Content-Type": {"application/json"}, "Content_Type": {"application/x-www-form-urlencoded"}},
		{"Content_Type": {"application/json"}}, // Some applications read a form then.
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/users", nil)
		r.Header = header
		if got := parse(t, signupConfig).ViolatedEndpoints(r, []byte(`{"a": "&role=admin&"}`)); len(got) != 1 {
			t.Errorf("ViolatedEndpoints with %v = %q, want the endpoint", header, got)
		}
	}
}

func TestEndpointMatchesOverriddenMethod(t *testing.T) {
	for name, value := range map[string]string{
		"X-HTTP-Method-Override": "post",
		"X-HTTP-Method":          "POST",
		"X-Method-Override":      "POST, x",
		"X_HTTP_Method_Override": "POST",
	} {
		r := httptest.NewRequest(http.MethodPut, "/api/users", nil)
		r.Header.Set(name, value)
		if got := parse(t, signupConfig).ViolatedEndpoints(r, nil); len(got) != 1 {
			t.Errorf("ViolatedEndpoints with %s = %q, want the endpoint", name, got)
		}
	}
}

func TestEndpointMatchesEverySpellingOfPath(t *testing.T) {
	p := parse(t, signupConfig)
	for _, tt := range []struct {
		method, target string
		want           bool
	}{
		{"POST", "/api/users", true},
		{"post", "/api/users", true},
		{"POST", "/api/users/", true},
		{"POST", "/API/Users", true},
		{"POST", "//api//users", true},
		{"POST", "/x/../api/./users", true},
		{"POST", "/api/%75sers", true},
		{"POST", "/api/%2575sers", true},
		{"POST", "/api%2Fusers", true},
		{"POST", "/api%5Cusers", true},
		{"POST", "/api;v=1/users;a=b", true},
		{"POST", "/x/..;/api/users", true},
		{"POST", "//x/api/users", true},
		{"POST", "/api//../users", true},
		{"POST", "/api/;a/../users", true},
		{"POST", "/api/a%2Fb/../users", true},
		{"POST", "/api/a%2Fb/%2e%2E/users", true},
		{"POST", "/api/%2575sers;%25", true},
		{"POST", "/api/users;x%2Fy", true},
		{"POST", "/api;a%5Cb/users", true},
		{"POST", "/x/..;a%2Fb/api/users", true},
		{"POST", "/api/users;x%2Fy{", true},
		{"POST", "/api;x%2Fy|/users", true},
		{"POST", "///x/api/users", true},
		{"POST", "/x//../api/users;a%2Fy", true},
		{"POST", "/api/..;a/../users", true},
		{"POST", "/%61pi///users/..;a.//..", true},
		{"POST", "/api/users%00", true},
		{"POST", "/api/users%3Fx", true},
		{"POST", "/api/users%23x", true},
		{"POST", "/api/us%09ers", true},
		{"POST", "/api/us%0Aers", true},
		{"POST", "/api/users%20", true},
		{"POST", "/api/users%20/", true},
		{"POST", "/api/%20users", true},
		{"POST", "/api/users%C2%A0", true},
		{"POST", "/api/users.json", true},
		{"PUT", "/api/users", false},
		{"POST", "/api/users/1", false},
		{"POST", "/api", false},
		{"POST", "/api/groups;v=1", false},
		{"POST", "/projects/a%2Fb/users", false},
	} {
		r := httptest.NewRequest(tt.method, tt.target, nil)
		if got := len(p.ViolatedEndpoints(r, nil)) > 0; got != tt.want {
			t.Errorf("%s %s is the endpoint = %t, want %t", tt.method, tt.target, got, tt.want)
		}
	}
}

func TestEndpointFindsRenamedFieldInQuery(t *testing.T) {
	p := parse(t, `{"endpoints": [{"id": "a", "method": "POST", "path": "/", "field": "user_role", "allowed_values": ["", "b"]}]}`)
	for _, query := range []string{"user_role=c", "user[role=c", "user%5Brole=c", "user.role=c", "user%20role=c"} {
		r := httptest.NewRequest(http.MethodPost, "/?"+query, nil)
		r.Header.Set("Content-Type", "application/json")
		if got := p.ViolatedEndpoints(r, []byte(`{}`)); len(got) != 1 {
			t.Errorf("ViolatedEndpoints with the query %s = %q, want the endpoint", query, got)
		}
	}
}

func TestEndpointDistinguishesNullFromEmptyString(t *testing.T) {
	p := parse(t, `{"endpoints": [{"id": "a", "method": "POST", "path": "/", "field": "b", "allowed_values": [""]}]}`)
	for body, want := range map[string]int{`{"b": ""}`: 0, `{"b": null}`: 1} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Content-Type", "application/json")
		if got := p.ViolatedEndpoints(r, []byte(body)); len(got) != want {
			t.Errorf("ViolatedEndpoints for %s = %q, want %d", body, got, want)
		}
	}
}
