package testutils

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type accessTokenClaims struct {
	SessionID string `json:"sid"`
	jwt.RegisteredClaims
}

// TokenOptions specifies the claims and signing key for a test access token.
type TokenOptions struct {
	SessionID string
	UserID    string
	SecretKey string
	ExpiresAt time.Time
}

// GenerateToken signs an HS256 access token for the specified user and session.
// It fails the test if signing fails.
func GenerateToken(t *testing.T, options TokenOptions) string {
	t.Helper()

	claims := accessTokenClaims{
		SessionID: options.SessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   options.UserID,
			ExpiresAt: jwt.NewNumericDate(options.ExpiresAt),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	signedToken, err := token.SignedString([]byte(options.SecretKey))
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	return signedToken
}
