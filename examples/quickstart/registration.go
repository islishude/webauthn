package main

import (
	"crypto/rand"
	"net/http"
	"strings"
	"time"

	"github.com/islishude/webauthn"
	"github.com/islishude/webauthn/browser"
	"github.com/islishude/webauthn/protocol"
	webauthnhttp "github.com/islishude/webauthn/transport/http"
)

func (a *app) beginRegistration(w http.ResponseWriter, r *http.Request) {
	var in optionsRequest
	if readJSON(w, r, &in) != nil || in.Email == "" || strings.TrimSpace(in.Email) != in.Email || len(in.Email) > 254 || a.policy(in.Mode) == nil {
		fail(w, http.StatusBadRequest)
		return
	}
	handle, exclude := a.store.descriptors(in.Email, false)
	if len(exclude) > 0 {
		if !a.store.signedInAs(cookieID(r, sessionCookie), in.Email) {
			fail(w, http.StatusForbidden)
			return
		}
	} else {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		var err error
		handle, err = protocol.NewUserHandle(raw[:])
		if err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
	}
	user := protocol.UserEntity{ID: handle, Name: in.Email, DisplayName: in.Email}
	start, err := a.policy(in.Mode).StartRegistration(r.Context(), webauthn.RegistrationRequest{User: user, ExcludeCredentials: exclude})
	if err != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	id, err := token()
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	a.store.mu.Lock()
	a.store.prune(time.Now())
	delete(a.store.registration, cookieID(r, registrationCookie))
	if len(a.store.registration) >= 128 {
		a.store.mu.Unlock()
		fail(w, http.StatusTooManyRequests)
		return
	}
	a.store.registration[id] = signup{start.State, in.Email, in.Mode}
	a.store.mu.Unlock()
	setCookie(w, registrationCookie, id, int(webauthn.DefaultChallengeTTL/time.Second))
	_ = webauthnhttp.WriteCreationOptions(w, start.Options)
}

func (a *app) finishRegistration(w http.ResponseWriter, r *http.Request) {
	id := cookieID(r, registrationCookie)
	a.store.mu.Lock()
	a.store.prune(time.Now())
	state, ok := a.store.registration[id]
	delete(a.store.registration, id)
	a.store.mu.Unlock()
	setCookie(w, registrationCookie, "", -1)
	var in finishRequest
	if err := readJSON(w, r, &in); err != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	if !ok || in.Email != state.email {
		fail(w, http.StatusUnauthorized)
		return
	}
	response, err := browser.RegistrationResponseFromJSON(in.Credential)
	if err != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	result, err := a.policy(state.mode).FinishRegistration(r.Context(), webauthn.RegistrationVerification{State: state.RegistrationState, Response: response})
	if err != nil {
		fail(w, http.StatusUnauthorized)
		return
	}
	if !a.store.insert(state.email, cookieID(r, sessionCookie), state.mode == "roaming", result.Credential) {
		fail(w, http.StatusConflict)
		return
	}
	_ = webauthnhttp.WriteJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}
