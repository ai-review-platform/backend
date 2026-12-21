package auth

import (
	"context"
	"time"
)

// SessionRepository checks the current state of stored sessions.
type SessionRepository interface {
	Status(ctx context.Context, sessionID string, userID string) (SessionState, error)
}

// SessionState describes the lifecycle state of a session.
type SessionState int

const (
	// SessionNotFound means no session matched the identity.
	SessionNotFound SessionState = iota
	// SessionActive means the session can be used.
	SessionActive
	// SessionRevoked means the session was explicitly revoked.
	SessionRevoked
	// SessionExpired means the session lifetime elapsed.
	SessionExpired
)

// RefreshRepository atomically rotates refresh tokens.
type RefreshRepository interface {
	RotateRefreshToken(ctx context.Context, oldHash, newHash string, newExpiresAt time.Time, issueTokens func(RefreshClaims) (TokenPair, error)) (TokenPair, error)
}

// RefreshClaims identifies the owner of a refresh token.
type RefreshClaims struct{ SessionID, UserID string }
