package auth

import (
	"strings"
	"time"
)

// nonceRecord binds a nonce to its quota owner.
type nonceRecord struct {
	Registered time.Time `json:"registered"`
	Principal  string    `json:"principal"`
}

func (s *Store) validNonces() bool {
	if len(s.state.Nonces) > MaxNonces {
		return false
	}
	for k, n := range s.state.Nonces {
		id, nonce, ok := strings.Cut(k, ":")
		if !ok || !validKeyID(id) || !lowerHex(nonce, saltBytes) || !validPrincipal(n.Principal) || n.Registered.IsZero() {
			return false
		}
	}

	return true
}

// CheckAndRegisterNonce commits a single use before returning success.
func (s *Store) CheckAndRegisterNonce(keyID, principalID, nonce string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.registerNonce(keyID, principalID, nonce, now)
}

func (s *Store) registerNonce(keyID, principalID, nonce string, now time.Time) error {
	if s.failed {
		return failure(ReasonUnavailable)
	}
	if !validKeyID(keyID) || !validPrincipal(principalID) || !lowerHex(nonce, saltBytes) || now.IsZero() {
		return failure(ReasonInvalidArgument)
	}
	used := 0
	for k, n := range s.state.Nonces {
		if now.Sub(n.Registered) >= MinNonceTTL {
			delete(s.state.Nonces, k)
		} else if n.Principal == principalID {
			used++
		}
	}
	k := keyID + ":" + nonce
	if _, exists := s.state.Nonces[k]; exists {
		return failure(ReasonNonceReused)
	}
	if len(s.state.Nonces) >= MaxNonces {
		return failure(ReasonUnavailable)
	}
	if used >= MaxNonces/PerPrincipalQuotaDivisor {
		return failure(ReasonResourceExhausted)
	}
	s.state.Nonces[k] = nonceRecord{Principal: principalID, Registered: now.UTC()}

	return s.save()
}
