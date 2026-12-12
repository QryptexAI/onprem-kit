package authflow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An account whose sign-in name is its email but whose username is something else,
// with the LDAP server down: the username search reaches the directory and fails, and
// the email search finds the local account.
func TestFindUser_DirectoryDown(t *testing.T) {
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case strings.HasSuffix(r.URL.Path, "/users") && q.Get("email") == "ana@acme.test" && q.Get("max") == "1":
			_, _ = w.Write([]byte(`[{"id":"u1","username":"ana","email":"ana@acme.test"}]`))
		case strings.HasSuffix(r.URL.Path, "/users"):
			http.Error(w, `{"error":"unknown_error"}`, http.StatusBadRequest)
		case strings.HasSuffix(r.URL.Path, "/credentials"):
			_, _ = w.Write([]byte(`[]`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer kc.Close()
	realm := Realm{BaseURL: kc.URL, Name: "acme", HTTP: kc.Client(), Token: func(context.Context) (string, error) { return "t", nil }}

	if u, ok, err := realm.FindUser(context.Background(), "ana@acme.test"); err != nil || !ok || u.ID != "u1" {
		t.Errorf("local account: %+v, %v, %v", u, ok, err)
	}
	if _, ok, err := realm.FindUser(context.Background(), "nobody@acme.test"); ok || err == nil {
		t.Errorf("a failed search must be an error, not an answer: %v, %v", ok, err)
	}
}
