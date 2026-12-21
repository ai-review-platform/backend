package testutils

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ai-review-platform/backend/internal/adapters/argon2id"
)

// UserOptions specifies the identity and contact details of a test user.
type UserOptions struct {
	ID            string
	Email         string
	Name          string
	EmailVerified bool
}

// SessionOptions specifies the owner, lifetime, and optional revocation time
// of a test session.
type SessionOptions struct {
	ID        string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
}

// CreateUser inserts a user into the test database and fails the test on error.
func CreateUser(t *testing.T, pool *pgxpool.Pool, options UserOptions) {
	t.Helper()

	_, err := pool.Exec(
		t.Context(),
		`
			INSERT INTO users (id, email, name, email_verified_at)
			VALUES ($1, $2, $3, CASE WHEN $4 THEN NOW() ELSE NULL END)
		`,
		options.ID,
		options.Email,
		options.Name,
		options.EmailVerified,
	)

	if err != nil {
		t.Fatalf("failed to create test user: %v", err)
	}
}

// CreatePasswordCredential inserts a password credential for a test user.
func CreatePasswordCredential(t *testing.T, pool *pgxpool.Pool, userID, passwordHash string) {
	t.Helper()

	_, err := pool.Exec(t.Context(), `
		INSERT INTO password_credentials (user_id, password_hash)
		VALUES ($1, $2)
	`, userID, passwordHash)
	if err != nil {
		t.Fatalf("failed to create password credential: %v", err)
	}
}

// Argon2idHash creates a PHC-formatted Argon2id hash for password fixtures.
func Argon2idHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := argon2id.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

// CreateSession inserts a session for a test user and fails the test on error.
func CreateSession(t *testing.T, pool *pgxpool.Pool, options SessionOptions) {
	t.Helper()

	_, err := pool.Exec(
		t.Context(),
		`
			INSERT INTO sessions (
				id,
				user_id,
				created_at,
				expires_at,
				revoked_at
			)
			VALUES ($1, $2, $3, $4, $5)
		`,
		options.ID,
		options.UserID,
		options.CreatedAt,
		options.ExpiresAt,
		options.RevokedAt,
	)

	if err != nil {
		t.Fatalf("failed to create test session: %v", err)
	}
}
