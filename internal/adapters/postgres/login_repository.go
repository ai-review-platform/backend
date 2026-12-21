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

// RotateRefreshToken atomically consumes the presented token and stores its replacement.
func (r *LoginRepository) RotateRefreshToken(ctx context.Context, oldHash, newHash string, newExpiresAt time.Time, issueTokens func(auth.RefreshClaims) (auth.TokenPair, error)) (auth.TokenPair, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return auth.TokenPair{}, err
	}
	defer func() {
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			return
		}
	}()
	var tokenID, sessionID, userID string
	var tokenExpiresAt, sessionExpiresAt time.Time
	var used, revoked, sessionRevoked bool
	err = tx.QueryRow(ctx, `
		SELECT rt.id, rt.session_id, s.user_id, rt.expires_at, rt.used_at IS NOT NULL, rt.revoked_at IS NOT NULL, s.revoked_at IS NOT NULL, s.expires_at
		FROM refresh_tokens rt JOIN sessions s ON s.id = rt.session_id
		WHERE rt.token_hash = $1 FOR UPDATE
	`, oldHash).Scan(&tokenID, &sessionID, &userID, &tokenExpiresAt, &used, &revoked, &sessionRevoked, &sessionExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.TokenPair{}, auth.ErrRefreshTokenInvalid
	}
	if err != nil {
		return auth.TokenPair{}, err
	}
	if sessionRevoked {
		return auth.TokenPair{}, auth.ErrSessionRevoked
	}
	if !sessionExpiresAt.After(time.Now()) {
		return auth.TokenPair{}, auth.ErrSessionExpired
	}
	if used {
		if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`, sessionID); err != nil {
			return auth.TokenPair{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return auth.TokenPair{}, err
		}
		return auth.TokenPair{}, auth.ErrRefreshTokenInvalid
	}
	if revoked {
		return auth.TokenPair{}, auth.ErrRefreshTokenInvalid
	}
	if !tokenExpiresAt.After(time.Now()) {
		return auth.TokenPair{}, auth.ErrRefreshTokenExpired
	}
	result, err := tx.Exec(ctx, `UPDATE refresh_tokens SET used_at = NOW() WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL`, tokenID)
	if err != nil {
		return auth.TokenPair{}, err
	}
	if result.RowsAffected() != 1 {
		return auth.TokenPair{}, auth.ErrRefreshTokenInvalid
	}
	if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (session_id, token_hash, expires_at) VALUES ($1, $2, LEAST($3::timestamptz, $4::timestamptz))`, sessionID, newHash, newExpiresAt, sessionExpiresAt); err != nil {
		return auth.TokenPair{}, err
	}
	claims := auth.RefreshClaims{SessionID: sessionID, UserID: userID}
	pair, err := issueTokens(claims)
	if err != nil {
		return auth.TokenPair{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return auth.TokenPair{}, err
	}
	return pair, nil
}
