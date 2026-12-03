package main

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/islishude/webauthn/protocol"

	"github.com/islishude/webauthn"
	"github.com/islishude/webauthn/internal/testceremony"
)

func request(t *testing.T, h http.Handler, path string, body []byte, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, demoOrigin+path, bytes.NewReader(body))
	r.Header.Set("Origin", demoOrigin)
	r.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func findCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			if !strings.HasPrefix(c.Name, "__Host-") || c.Domain != "" || c.Path != "/" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("invalid attributes for %s", name)
			}
			return c
		}
	}
	t.Fatalf("missing cookie %s", name)
	return nil
}

func TestQuickstartLifecycleAndReplay(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	h := a.routes()
	begin := request(t, h, "/register/options", []byte(`{"email":"demo"}`))
	c := findCookie(t, begin, registrationCookie)
	f := testceremony.New(t, demoRPID, a.store.registration[c.Value].UserHandle)
	body := finishBody(t, "demo", f.RegistrationJSON(t, a.store.registration[c.Value].RegistrationState))
	if w := request(t, h, "/register/finish", body, c); w.Code != 201 {
		t.Fatalf("register %d %s", w.Code, w.Body)
	}
	if w := request(t, h, "/register/finish", body, c); w.Code != 401 {
		t.Fatal("replay accepted")
	}
	begin = request(t, h, "/login/options", []byte(`{}`))
	c = findCookie(t, begin, authenticationCookie)
	body = finishBody(t, "", f.AuthenticationJSON(t, a.store.authentication[c.Value].AuthenticationState))
	w := request(t, h, "/login/finish", body, c)
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	session := findCookie(t, w, sessionCookie)
	if w = request(t, h, "/login/finish", body, c); w.Code != 401 {
		t.Fatal("login replay accepted")
	}
	if w = request(t, h, "/logout", []byte(`{}`), session); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if cleared := findCookie(t, w, sessionCookie); cleared.MaxAge >= 0 {
		t.Fatal("logout did not clear cookie")
	}
	if len(a.store.sessions) != 0 {
		t.Fatal("logout retained session")
	}
	begin = request(t, h, "/register/options", []byte(`{"email":"another"}`))
	c = findCookie(t, begin, registrationCookie)
	if w = request(t, h, "/register/finish", []byte(`{"email":"another","credential":{}}`), c); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w = request(t, h, "/register/finish", []byte(`{"email":"another","credential":{}}`), c); w.Code != 401 {
		t.Fatal("failed state retained")
	}
}

func TestQuickstartStoreCASAndUniqueInsert(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	handle, err := protocol.NewUserHandle([]byte("test-account"))
	if err != nil {
		t.Fatal(err)
	}
	f := testceremony.New(t, demoRPID, handle)
	f.Record.BackupEligible = true
	if !a.store.insert("demo", "", false, f.Record) || a.store.insert("demo", "", false, f.Record) {
		t.Fatal("insert not unique")
	}
	u := webauthn.CredentialUpdate{ID: f.Record.ID, PreviousUVInitialized: true, BackupStateChanged: true, BackupState: true}
	if a.store.commitLogin(u, "", "first") != nil || a.store.commitLogin(u, "first", "second") == nil {
		t.Fatal("zero-counter backup CAS failed")
	}
	u.PreviousBackupState = true
	u.PreviousUVInitialized = false
	if a.store.commitLogin(u, "first", "second") == nil {
		t.Fatal("stale UV accepted")
	}
	u.PreviousUVInitialized = true
	u.PreviousAuthenticatorAttachment = "platform"
	if a.store.commitLogin(u, "first", "second") == nil {
		t.Fatal("stale attachment accepted")
	}
}

func TestQuickstartRejectsCrossOrigin(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ host, origin string }{
		{"localhost:8080", demoOrigin},
		{demoRPID + ":8080", demoOrigin},
		{demoHost, "http://" + demoHost},
		{demoHost, "https://" + demoRPID + ":8080"},
		{demoHost, "https://evil.example"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, demoOrigin+"/register/options", nil)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.routes().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("host %q origin %q: got %d", tc.host, tc.origin, w.Code)
		}
	}
}

func TestQuickstartRejectsRiskBeforePersistence(t *testing.T) {
	for _, risk := range []string{"clone", "uv"} {
		t.Run(risk, func(t *testing.T) {
			a, err := newApp()
			if err != nil {
				t.Fatal(err)
			}
			handle, err := protocol.NewUserHandle([]byte("test-account"))
			if err != nil {
				t.Fatal(err)
			}
			f := testceremony.New(t, demoRPID, handle)
			if risk == "clone" {
				f.Record.SignCount = 1
			} else {
				f.Record.UVInitialized = false
			}
			if !a.store.insert("demo", "", false, f.Record) {
				t.Fatal("insert failed")
			}
			begin := request(t, a.routes(), "/login/options", []byte(`{}`))
			c := findCookie(t, begin, authenticationCookie)
			body := finishBody(t, "", f.AuthenticationJSON(t, a.store.authentication[c.Value].AuthenticationState))
			result := request(t, a.routes(), "/login/finish", body, c)
			if result.Code != http.StatusUnauthorized || len(a.store.sessions) != 0 {
				t.Fatal("risk created session")
			}
			stored := a.store.credentials[string(f.Record.ID.Bytes())]
			if stored.SignCount != f.Record.SignCount || stored.UVInitialized != f.Record.UVInitialized {
				t.Fatal("risk wrote credential")
			}
			if _, exists := a.store.authentication[c.Value]; exists {
				t.Fatal("risk retained ceremony")
			}
		})
	}
}

func finishBody(t *testing.T, email string, credential []byte) []byte {
	t.Helper()
	b, err := json.Marshal(finishRequest{email, jsontext.Value(credential)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
