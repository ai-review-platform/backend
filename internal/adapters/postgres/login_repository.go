package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ai-review-platform/backend/internal/auth"
)

// LoginRepository stores and reads authentication data in PostgreSQL.
type LoginRepository struct {
	pool *pgxpool.Pool
}

// NewLoginRepository returns a PostgreSQL login repository.
func NewLoginRepository(pool *pgxpool.Pool) *LoginRepository {
	return &LoginRepository{pool: pool}
}

// FindCredentials looks up a user by case-insensitive email.
func (r *LoginRepository) FindCredentials(ctx context.Context, email string) (auth.UserCredentials, error) {
	var credentials auth.UserCredentials
	err := r.pool.QueryRow(ctx, `
		SELECT u.id, pc.password_hash, u.email_verified_at IS NOT NULL
		FROM users u
		JOIN password_credentials pc ON pc.user_id = u.id
		WHERE LOWER(u.email) = LOWER($1)
	`, email).Scan(&credentials.ID, &credentials.PasswordHash, &credentials.EmailVerified)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.UserCredentials{}, auth.ErrInvalidCredentials
	}
	if err != nil {
		return auth.UserCredentials{}, err
	}
	return credentials, nil
}

// CreateSession atomically inserts a session and its current refresh token hash.
func (r *LoginRepository) CreateSession(
	ctx context.Context,
	sessionID string,
	userID string,
	refreshHash string,
	sessionExpiresAt time.Time,
	refreshExpiresAt time.Time,
) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			return
		}
	}()

	if _, err := tx.Exec(ctx, `
		INSERT INTO sessions (id, user_id, expires_at)
		VALUES ($1, $2, $3)
	`, sessionID, userID, sessionExpiresAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (session_id, token_hash, expires_at)
		VALUES ($1, $2, $3)
	`, sessionID, refreshHash, refreshExpiresAt); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
