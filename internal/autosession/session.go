package autosession

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"sync"
	"time"
)

// Session is a temporary in-memory read approval window. When Vault is empty,
// the window is global (single-owner legacy mode). When Vault is non-empty,
// the window only matches requests for that exact vault, machine, and IP.
type Session struct {
	ID          string
	Approver    string
	Vault       string
	Machine     string
	RequesterIP string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// Store keeps temporary approval sessions in memory.
type Store struct {
	mu       sync.RWMutex
	now      func() time.Time
	sessions map[string]*Session
}

// NewStore creates an empty auto-approval session store.
func NewStore() *Store {
	return NewStoreWithClock(time.Now)
}

// NewStoreWithClock creates an empty session store reading time from now.
func NewStoreWithClock(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{now: now, sessions: make(map[string]*Session)}
}

func (s *Store) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Create adds a global read approval window. All covered reads match until it expires or is revoked.
func (s *Store) Create(approver string, ttl time.Duration) *Session {
	return s.CreateWithID(randomID(), approver, ttl)
}

// CreateWithID adds a read approval window with a specific ID, allowing a
// combined reads+writes window to share one ID for atomic revocation.
func (s *Store) CreateWithID(id, approver string, ttl time.Duration) *Session {
	now := s.currentTime()
	return s.CreateWithExpiry(id, approver, now.Add(ttl))
}

// CreateWithExpiry adds a read approval window expiring at an exact timestamp.
func (s *Store) CreateWithExpiry(id, approver string, expiresAt time.Time) *Session {
	return s.CreateScoped(id, approver, "", "", "", expiresAt)
}

// CreateScoped adds a read approval window bound to a specific vault, machine,
// and requester IP when vault is non-empty.
func (s *Store) CreateScoped(id, approver, vault, machine, requesterIP string, expiresAt time.Time) *Session {
	if id == "" {
		id = randomID()
	}
	now := s.currentTime()
	session := &Session{
		ID:          id,
		Approver:    approver,
		Vault:       vault,
		Machine:     machine,
		RequesterIP: requesterIP,
		CreatedAt:   now,
		ExpiresAt:   expiresAt,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[session.ID] = session
	return session
}

// Revoke closes a single live session by ID. It reports whether the session was still open.
func (s *Store) Revoke(id string) (*Session, bool) {
	now := s.currentTime()

	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	if !ok || !now.Before(session.ExpiresAt) {
		delete(s.sessions, id)
		return nil, false
	}
	delete(s.sessions, id)
	copySession := *session
	return &copySession, true
}

// Match returns any live global approval window.
func (s *Store) Match() (*Session, bool) {
	return s.MatchScope("", "", "")
}

// MatchScope returns a live approval window covering the given vault, machine,
// and requester IP. Global sessions (Vault == "") match any request; scoped
// sessions match only when Vault, Machine (if set), and RequesterIP (if set)
// match exactly.
func (s *Store) MatchScope(vault, machine, requesterIP string) (*Session, bool) {
	now := s.currentTime()

	s.mu.Lock()
	defer s.mu.Unlock()
	for id, session := range s.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(s.sessions, id)
			continue
		}
		if session.Vault != "" {
			if vault == "" || session.Vault != vault {
				continue
			}
			if session.Machine != "" && session.Machine != machine {
				continue
			}
			if session.RequesterIP != "" && session.RequesterIP != requesterIP {
				continue
			}
		}
		return session, true
	}
	return nil, false
}

// List returns all live sessions, oldest first.
func (s *Store) List() []Session {
	now := s.currentTime()

	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Session, 0, len(s.sessions))
	for id, session := range s.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(s.sessions, id)
			continue
		}
		out = append(out, *session)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Cleanup removes expired sessions and returns how many were removed.
func (s *Store) Cleanup() int {
	now := s.currentTime()
	removed := 0

	s.mu.Lock()
	defer s.mu.Unlock()
	for id, session := range s.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(s.sessions, id)
			removed++
		}
	}
	return removed
}

// Clear ends every window at once and returns how many live sessions were closed.
func (s *Store) Clear() int {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()
	closed := 0
	for _, session := range s.sessions {
		if now.Before(session.ExpiresAt) {
			closed++
		}
	}
	s.sessions = make(map[string]*Session)
	return closed
}

func randomID() string {
	bytes := make([]byte, 8)
	if _, err := rand.Read(bytes); err != nil {
		return hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(bytes)
}
