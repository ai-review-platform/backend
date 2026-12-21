package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SeedUser creates or updates a password-authenticated user from a password
// hash. The email's unique lower-case index makes the operation safe to run
// repeatedly.
func SeedUser(ctx context.Context, pool *pgxpool.Pool, email, name, passwordHash string) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin seed transaction: %w", err)
	}
	defer func() {
		if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
			return
		}
	}()

	var userID string
	if err := tx.QueryRow(ctx, `
		INSERT INTO users (email, name, email_verified_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (LOWER(email)) DO UPDATE
		SET email_verified_at = EXCLUDED.email_verified_at,
			updated_at = NOW()
		RETURNING id
	`, email, name).Scan(&userID); err != nil {
		return fmt.Errorf("seed user: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO password_credentials (user_id, password_hash)
		VALUES ($1, $2)
		ON CONFLICT (user_id) DO UPDATE
		SET password_hash = EXCLUDED.password_hash, updated_at = NOW()
	`, userID, passwordHash); err != nil {
		return fmt.Errorf("seed password credential: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit seed transaction: %w", err)
	}

	return nil
}
