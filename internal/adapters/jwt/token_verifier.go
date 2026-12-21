// Package jwtadapter verifies JWT access tokens for session authentication.
package jwtadapter

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"

	"github.com/ai-review-platform/backend/internal/auth"
)

type accessTokenClaims struct {
	SessionID string `json:"sid"`
	jwt.RegisteredClaims
}

// TokenVerifier accepts only HS256 tokens with a valid expiration time.
type TokenVerifier struct {
	secretKey []byte
}

// NewTokenVerifier returns a verifier that checks signatures using secretKey.
func NewTokenVerifier(secretKey string) *TokenVerifier {
	return &TokenVerifier{
		secretKey: []byte(secretKey),
	}
}

// Verify validates the token and extracts the user and session IDs from
// the required sub and sid claims.
// Verify validates an access token and extracts its session and user identifiers.
func (v *TokenVerifier) Verify(tokenString string) (auth.TokenClaims, error) {
	claims := &accessTokenClaims{}

	token, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(_ *jwt.Token) (any, error) {
			return v.secretKey, nil
		},
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithExpirationRequired(),
	)

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return auth.TokenClaims{}, auth.ErrExpiredToken
		}
		if isInvalidTokenError(err) {
			return auth.TokenClaims{}, auth.ErrInvalidToken
		}

		return auth.TokenClaims{}, err
	}

	if !token.Valid || claims.Subject == "" || claims.SessionID == "" {
		return auth.TokenClaims{}, auth.ErrInvalidToken
	}

	return auth.TokenClaims{
		SessionID: claims.SessionID,
		UserID:    claims.Subject,
	}, nil
}
func isInvalidTokenError(err error) bool {
	if errors.Is(err, jwt.ErrInvalidKey) ||
		errors.Is(err, jwt.ErrInvalidKeyType) {
		return false
	}

	return errors.Is(err, jwt.ErrTokenMalformed) ||
		errors.Is(err, jwt.ErrTokenSignatureInvalid) ||
		errors.Is(err, jwt.ErrTokenExpired) ||
		errors.Is(err, jwt.ErrTokenNotValidYet) ||
		errors.Is(err, jwt.ErrTokenRequiredClaimMissing) ||
		errors.Is(err, jwt.ErrTokenInvalidClaims) ||
		errors.Is(err, jwt.ErrTokenUnverifiable)
}
