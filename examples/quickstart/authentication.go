package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/islishude/webauthn"
	"github.com/islishude/webauthn/browser"
	webauthnhttp "github.com/islishude/webauthn/transport/http"
)

func (a *app) beginAuthentication(w http.ResponseWriter, r *http.Request) {
	var in optionsRequest
	if readJSON(w, r, &in) != nil || a.policy(in.Mode) == nil {
		fail(w, http.StatusBadRequest)
		return
	}
	var req webauthn.AuthenticationRequest
	email := ""
	if in.Mode == "roaming" {
		handle, allow := a.store.descriptors(in.Email, true)
		if len(allow) == 0 {
			fail(w, http.StatusUnauthorized)
			return
		}
		req.ExpectedUserHandle = handle
		req.AllowCredentials = allow
		email = in.Email
	}
	start, err := a.policy(in.Mode).StartAuthentication(r.Context(), req)
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	id, err := token()
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	a.store.mu.Lock()
	a.store.prune(time.Now())
	delete(a.store.authentication, cookieID(r, authenticationCookie))
	if len(a.store.authentication) >= 128 {
		a.store.mu.Unlock()
		fail(w, http.StatusTooManyRequests)
		return
	}
	a.store.authentication[id] = signin{start.State, email, in.Mode}
	a.store.mu.Unlock()
	setCookie(w, authenticationCookie, id, int(webauthn.DefaultChallengeTTL/time.Second))
	_ = webauthnhttp.WriteRequestOptions(w, start.Options)
}

func (a *app) finishAuthentication(w http.ResponseWriter, r *http.Request) {
	id := cookieID(r, authenticationCookie)
	a.store.mu.Lock()
	a.store.prune(time.Now())
	state, ok := a.store.authentication[id]
	delete(a.store.authentication, id)
	a.store.mu.Unlock()
	setCookie(w, authenticationCookie, "", -1)
	var in finishRequest
	if readJSON(w, r, &in) != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	if !ok || in.Email != state.email {
		fail(w, http.StatusUnauthorized)
		return
	}
	response, err := browser.AuthenticationResponseFromJSON(in.Credential)
	if err != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	credential, ok := a.store.lookup(response.RawID)
	if !ok {
		fail(w, http.StatusUnauthorized)
		return
	}
	result, err := a.policy(state.mode).FinishAuthentication(r.Context(), webauthn.AuthenticationVerification{State: state.AuthenticationState, Response: response, Credential: credential})
	if err != nil {
		fail(w, http.StatusUnauthorized)
		return
	}
	// This demo rejects risk signals; the library preset only reports clone risk.
	if result.Counter.CloneRisk || result.UVInitializationPending {
		fail(w, http.StatusUnauthorized)
		return
	}
	id, err = token()
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	if err := a.store.commitLogin(result.Update, cookieID(r, sessionCookie), id); err != nil {
		if errors.Is(err, errSessionLimit) {
			fail(w, http.StatusTooManyRequests)
		} else {
			fail(w, http.StatusConflict)
		}
		return
	}
	setCookie(w, sessionCookie, id, 3600)
	_ = webauthnhttp.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
