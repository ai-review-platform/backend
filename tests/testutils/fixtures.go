package testutils

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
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
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	const memory, iterations, parallelism, keyLength = 19 * 1024, 2, 1, 32
	key := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLength)
	encode := base64.RawStdEncoding.EncodeToString
	return "$argon2id$v=19$m=19456,t=2,p=1$" + encode(salt) + "$" + encode(key)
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
