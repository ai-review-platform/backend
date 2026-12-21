package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ai-review-platform/backend/internal/auth"
)

// SessionRepository looks up user sessions in PostgreSQL.
type SessionRepository struct {
	pool *pgxpool.Pool
}

// NewSessionRepository returns a repository that runs session queries through pool.
func NewSessionRepository(pool *pgxpool.Pool) *SessionRepository {
	return &SessionRepository{
		pool: pool,
	}
}

// Status reports whether the session is active, expired, revoked, or missing.
func (r *SessionRepository) Status(
	ctx context.Context,
	sessionID string,
	userID string,
) (auth.SessionState, error) {
	var revokedAt *time.Time
	var expiresAt time.Time
	err := r.pool.QueryRow(
		ctx,
		`SELECT revoked_at, expires_at FROM sessions WHERE id = $1 AND user_id = $2
        `,
		sessionID,
		userID,
	).Scan(&revokedAt, &expiresAt)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.SessionNotFound, nil
		}
		return auth.SessionNotFound, err
	}
	if revokedAt != nil {
		return auth.SessionRevoked, nil
	}
	if !expiresAt.After(time.Now()) {
		return auth.SessionExpired, nil
	}
	return auth.SessionActive, nil
}
