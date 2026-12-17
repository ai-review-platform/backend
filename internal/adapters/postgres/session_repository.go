package postgres

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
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

// IsActive reports whether the session belongs to the user and has neither
// expired nor been revoked.
func (r *SessionRepository) IsActive(
	ctx context.Context,
	sessionID string,
	userID string,
) (bool, error) {
	var sessionExists bool

	err := r.pool.QueryRow(
		ctx,
		`
            SELECT EXISTS (
                SELECT 1
                FROM sessions
                WHERE id = $1
                  AND user_id = $2
                  AND revoked_at IS NULL
                  AND expires_at > NOW()
            )
        `,
		sessionID,
		userID,
	).Scan(&sessionExists)

	if err != nil {
		return false, err
	}

	return sessionExists, nil
}
