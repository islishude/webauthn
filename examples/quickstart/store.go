package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/islishude/webauthn"
	"github.com/islishude/webauthn/protocol"
)

type signup struct {
	webauthn.RegistrationState
	email, mode string
}
type signin struct {
	webauthn.AuthenticationState
	email, mode string
}

const maxSessions = 128

var errSessionLimit = errors.New("demo session limit reached")

type session struct {
	email   string
	expires time.Time
}
type accountCredential struct {
	webauthn.CredentialRecord
	email   string
	roaming bool
}

// Production applications replace these maps with their own account database
// and atomic ceremony/session store. Every stored record crosses a copy boundary.
type memoryStore struct {
	mu             sync.Mutex
	registration   map[string]signup
	authentication map[string]signin
	credentials    map[string]accountCredential
	sessions       map[string]session
}

func newMemoryStore() *memoryStore {
	return &memoryStore{registration: make(map[string]signup), authentication: make(map[string]signin), credentials: make(map[string]accountCredential), sessions: make(map[string]session)}
}

func token() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (s *memoryStore) prune(now time.Time) {
	for id, state := range s.registration {
		if !now.Before(state.ExpiresAt) {
			delete(s.registration, id)
		}
	}
	for id, state := range s.authentication {
		if !now.Before(state.ExpiresAt) {
			delete(s.authentication, id)
		}
	}
	for id, expiry := range s.sessions {
		if !now.Before(expiry.expires) {
			delete(s.sessions, id)
		}
	}
}

func (s *memoryStore) insert(email, sessionID string, roaming bool, record webauthn.CredentialRecord) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := string(record.ID.Bytes())
	if _, ok := s.credentials[key]; ok || len(s.credentials) >= 64 {
		return false
	}
	for _, existing := range s.credentials {
		if existing.email == email && (!existing.UserHandle.Equal(record.UserHandle) || !s.ownsAccount(sessionID, email)) {
			return false
		}
	}
	s.credentials[key] = accountCredential{record.Clone(), email, roaming}
	return true
}

func (s *memoryStore) lookup(id protocol.RawID) (webauthn.CredentialRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.credentials[string(id.Bytes())]
	return entry.Clone(), ok
}

// ownsAccount requires the store lock.
func (s *memoryStore) ownsAccount(sessionID, email string) bool {
	session, ok := s.sessions[sessionID]
	return ok && session.email == email && time.Now().Before(session.expires)
}

// Account credentials are bounded by the demo's global registration limit.
func (s *memoryStore) descriptors(email string, roamingOnly bool) (protocol.UserHandle, []protocol.CredentialDescriptor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var handle protocol.UserHandle
	var descriptors []protocol.CredentialDescriptor
	for _, entry := range s.credentials {
		if entry.email == email && (!roamingOnly || entry.roaming) {
			handle = entry.UserHandle
			descriptors = append(descriptors, entry.Descriptor())
		}
	}
	return handle, descriptors
}
func (s *memoryStore) signedInAs(sessionID, email string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ownsAccount(sessionID, email)
}

// commitLogin applies the verified credential update and rotates the browser session atomically.
func (s *memoryStore) commitLogin(update webauthn.CredentialUpdate, oldID, newID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.prune(now)
	if _, replacing := s.sessions[oldID]; !replacing && len(s.sessions) >= maxSessions {
		return errSessionLimit
	}
	key := string(update.ID.Bytes())
	entry, ok := s.credentials[key]
	if !ok {
		return webauthn.ErrCredentialUpdateConflict
	}
	next, err := update.ApplyTo(entry.CredentialRecord)
	if err != nil {
		return err
	}
	entry.CredentialRecord = next
	s.credentials[key] = entry
	delete(s.sessions, oldID)
	s.sessions[newID] = session{email: entry.email, expires: now.Add(time.Hour)}
	return nil
}
