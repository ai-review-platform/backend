package auth

import "context"

// SessionRepository checks the current state of stored sessions.
type SessionRepository interface {
	// IsActive reports whether the session is active and belongs to the given user.
	IsActive(ctx context.Context, sessionID string, userID string) (bool, error)
}
