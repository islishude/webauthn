package main

import (
	"errors"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	webauthn "github.com/islishude/webauthn"
	"github.com/islishude/webauthn/internal/testceremony"
	"github.com/islishude/webauthn/protocol"
)

func TestStoreInsertCredentialIsAtomic(t *testing.T) {
	t.Parallel()

	store := newMemoryStore()
	credentialID, err := protocol.NewCredentialID([]byte("shared-credential"))
	if err != nil {
		t.Fatalf("NewCredentialID() error = %v", err)
	}
	userHandle, err := protocol.NewUserHandle([]byte("user-handle"))
	if err != nil {
		t.Fatalf("NewUserHandle() error = %v", err)
	}
	record := webauthn.CredentialRecord{Type: protocol.CredentialTypePublicKey, ID: credentialID, UserHandle: userHandle, RPID: demoRPID}

	const workers = 32
	var successes atomic.Int64
	var wait sync.WaitGroup
	wait.Add(workers)
	for range workers {
		go func() {
			defer wait.Done()
			if store.insert("demo", "", false, record) {
				successes.Add(1)
			}
		}()
	}
	wait.Wait()

	if got := successes.Load(); got != 1 {
		t.Fatalf("successful inserts = %d, want 1", got)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.credentials) != 1 {
		t.Fatal("duplicate insert")
	}
}

func TestStoreAppliesAuthenticatorAttachmentUpdate(t *testing.T) {
	t.Parallel()

	store := newMemoryStore()
	userHandle, err := protocol.NewUserHandle([]byte("user-handle"))
	if err != nil {
		t.Fatalf("NewUserHandle() error = %v", err)
	}
	record := testceremony.New(t, demoRPID, userHandle).Record
	record.AuthenticatorAttachment = protocol.AuthenticatorAttachmentPlatform
	credentialID := record.ID
	if !store.insert("demo", "", false, record) {
		t.Fatal("insertCredential() = false")
	}
	if err := store.commitLogin(webauthn.CredentialUpdate{
		ID:                              credentialID,
		PreviousUVInitialized:           true,
		PreviousAuthenticatorAttachment: protocol.AuthenticatorAttachmentPlatform,
		AuthenticatorAttachment:         protocol.AuthenticatorAttachmentCrossPlatform,
		AuthenticatorAttachmentChanged:  true,
	}, "", "active"); err != nil {
		t.Fatal(err)
	}
	updated := store.credentials[string(credentialID.Bytes())]
	if updated.AuthenticatorAttachment != protocol.AuthenticatorAttachmentCrossPlatform {
		t.Fatal("attachment update lost")
	}
}

func TestAdditionalCredentialRequiresSameOwnerAtCommit(t *testing.T) {
	store := newMemoryStore()
	handle, err := protocol.NewUserHandle([]byte("account"))
	if err != nil {
		t.Fatal(err)
	}
	passkey := testceremony.New(t, demoRPID, handle).Record
	key := testceremony.New(t, demoRPID, handle).Record
	key.ID, err = protocol.NewCredentialID([]byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if !store.insert("owner", "", false, passkey) {
		t.Fatal("signup failed")
	}
	store.sessions["expired"] = session{"owner", time.Now().Add(-time.Minute)}
	store.sessions["other"] = session{"other", time.Now().Add(time.Minute)}
	for _, id := range []string{"", "expired", "other"} {
		if store.insert("owner", id, true, key) {
			t.Fatalf("unauthorized session %q enrolled a credential", id)
		}
	}
	store.sessions["active"] = session{"owner", time.Now().Add(time.Minute)}
	if !store.insert("owner", "active", true, key) {
		t.Fatal("owner enrollment failed")
	}
	_, allowed := store.descriptors("owner", true)
	if len(allowed) != 1 || !allowed[0].ID.Equal(key.ID) {
		t.Fatal("username-first login included an ineligible credential")
	}
}

func TestLoginCommitAtSessionLimit(t *testing.T) {
	store := newMemoryStore()
	handle, err := protocol.NewUserHandle([]byte("bob-handle"))
	if err != nil {
		t.Fatal(err)
	}
	record := testceremony.New(t, demoRPID, handle).Record
	if !store.insert("bob", "", false, record) {
		t.Fatal("signup failed")
	}
	for i := range maxSessions {
		store.sessions[strconv.Itoa(i)] = session{"alice", time.Now().Add(time.Hour)}
	}
	update := webauthn.CredentialUpdate{ID: record.ID, PreviousUVInitialized: true, SignCountChanged: true, SignCount: 1}
	if err := store.commitLogin(update, "", "new"); !errors.Is(err, errSessionLimit) {
		t.Fatalf("unexpected error: %v", err)
	}
	if store.credentials[string(record.ID.Bytes())].SignCount != 0 || len(store.sessions) != maxSessions {
		t.Fatal("failed login changed stored state")
	}
	if err := store.commitLogin(update, "0", "new"); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.sessions["0"]; ok || !store.signedInAs("new", "bob") || !store.signedInAs("1", "alice") {
		t.Fatal("rotation changed the wrong session owner")
	}
	if err := store.commitLogin(update, "new", "stale"); !errors.Is(err, webauthn.ErrCredentialUpdateConflict) {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := store.sessions["stale"]; ok || !store.signedInAs("new", "bob") {
		t.Fatal("failed update changed sessions")
	}
}

func TestConcurrentAccountClaims(t *testing.T) {
	store := newMemoryStore()
	var ready sync.WaitGroup
	start := make(chan struct{})
	results := make(chan bool, 2)
	for _, name := range []string{"first", "second"} {
		handle, err := protocol.NewUserHandle([]byte(name))
		if err != nil {
			t.Fatal(err)
		}
		record := testceremony.New(t, demoRPID, handle).Record
		ready.Add(1)
		go func() {
			ready.Done()
			<-start
			results <- store.insert("same@email.test", "", false, record)
		}()
	}
	ready.Wait()
	close(start)
	first, second := <-results, <-results
	if first == second {
		t.Fatal("expected exactly one successful account claim")
	}
}

func TestUsernameFirstOptionsSelectOnlyOwnersSecurityKeys(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	var owners []testceremony.Fixture
	for _, email := range []string{"alice", "bob"} {
		handle, err := protocol.NewUserHandle([]byte(email))
		if err != nil {
			t.Fatal(err)
		}
		key := testceremony.New(t, demoRPID, handle)
		if !a.store.insert(email, "", true, key.Record) {
			t.Fatal("security key enrollment failed")
		}
		owners = append(owners, key)
	}
	response := request(t, a.routes(), "/login/options", []byte(`{"email":"alice","mode":"roaming"}`))
	if response.Code != http.StatusOK {
		t.Fatalf("login options returned %d", response.Code)
	}
	ceremony := findCookie(t, response, authenticationCookie)
	state := a.store.authentication[ceremony.Value]
	if !state.ExpectedUserHandle.Equal(owners[0].Record.UserHandle) || len(state.AllowCredentials) != 1 || !state.AllowCredentials[0].ID.Equal(owners[0].Record.ID) {
		t.Fatal("options must bind Alice's user handle and only her security key")
	}
	assertion := owners[1].AuthenticationJSON(t, state.AuthenticationState)
	finish := request(t, a.routes(), "/login/finish", finishBody(t, "alice", assertion), ceremony)
	if finish.Code != http.StatusUnauthorized || len(a.store.sessions) != 0 {
		t.Fatal("another account's credential must not establish a session")
	}

}
