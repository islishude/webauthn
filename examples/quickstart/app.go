package main

import (
	"embed"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"time"

	"github.com/islishude/webauthn"
	"github.com/islishude/webauthn/preset"
	"github.com/islishude/webauthn/protocol"
	webauthnhttp "github.com/islishude/webauthn/transport/http"
)

//go:embed static/*
var assets embed.FS

const demoRPID = "demo.webauthn.localhost"
const demoHost = demoRPID + ":8443"
const demoOrigin = "https://" + demoHost
const registrationCookie = "__Host-demo-registration"
const authenticationCookie = "__Host-demo-authentication"
const sessionCookie = "__Host-demo-session"

type app struct {
	rp          *webauthn.RelyingParty
	store       *memoryStore
	securityKey *webauthn.RelyingParty
}

func newApp() (*app, error) {
	config, err := preset.PasskeyConfig(protocol.RPEntity{ID: demoRPID, Name: "Passkey demo"}, webauthn.OriginPolicy{AllowedOrigins: []string{demoOrigin}})
	if err != nil {
		return nil, err
	}
	rp, err := webauthn.New(config)
	if err != nil {
		return nil, err
	}
	config.Registration.AuthenticatorSelection = &protocol.AuthenticatorSelectionCriteria{
		AuthenticatorAttachment: protocol.AuthenticatorAttachmentCrossPlatform,
		ResidentKey:             protocol.ResidentKeyDiscouraged, UserVerification: protocol.UserVerificationPreferred,
	}
	config.Authentication.UserVerification = protocol.UserVerificationPreferred
	keyRP, err := webauthn.New(config)
	if err != nil {
		return nil, err
	}
	return &app{rp: rp, securityKey: keyRP, store: newMemoryStore()}, nil
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register/options", a.beginRegistration)
	mux.HandleFunc("POST /register/finish", a.finishRegistration)
	mux.HandleFunc("POST /login/options", a.beginAuthentication)
	mux.HandleFunc("POST /login/finish", a.finishAuthentication)
	mux.HandleFunc("POST /logout", a.logout)
	mux.HandleFunc("GET /me", a.me)
	files, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /", http.FileServer(http.FS(files)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		// Fixed host and Origin protect this localhost demo, including against DNS rebinding.
		if r.Host != demoHost {
			fail(w, http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if r.Header.Get("Origin") != demoOrigin || err != nil || media != "application/json" {
				fail(w, http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func fail(w http.ResponseWriter, status int) { _ = webauthnhttp.WriteError(w, status, nil) }
func cookieID(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}
func setCookie(w http.ResponseWriter, name, id string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: seconds})
}

type optionsRequest struct {
	Email string `json:"email"`
	Mode  string `json:"mode"`
}
type finishRequest struct {
	Email      string         `json:"email"`
	Credential jsontext.Value `json:"credential"`
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, webauthnhttp.DefaultMaxBodyBytes))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}
func (a *app) policy(mode string) *webauthn.RelyingParty {
	switch mode {
	case "roaming":
		return a.securityKey
	case "platform", "":
		return a.rp
	default:
		return nil
	}
}
func (a *app) me(w http.ResponseWriter, r *http.Request) {
	a.store.mu.Lock()
	a.store.prune(time.Now())
	session, ok := a.store.sessions[cookieID(r, sessionCookie)]
	a.store.mu.Unlock()
	_ = webauthnhttp.WriteJSON(w, http.StatusOK, map[string]any{"authenticated": ok, "user": map[string]string{"email": session.email}})
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	a.store.mu.Lock()
	delete(a.store.sessions, cookieID(r, sessionCookie))
	a.store.mu.Unlock()
	setCookie(w, sessionCookie, "", -1)
	_ = webauthnhttp.WriteJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}
