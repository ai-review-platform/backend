package jwtadapter

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TokenIssuer signs access tokens with the same HS256 contract used by the verifier.
type TokenIssuer struct {
	secretKey []byte
}

// NewTokenIssuer returns an access-token issuer using secretKey.
func NewTokenIssuer(secretKey string) *TokenIssuer {
	return &TokenIssuer{secretKey: []byte(secretKey)}
}

// Issue creates an access token with required sub, sid, and exp claims.
func (i *TokenIssuer) Issue(userID, sessionID string, expiresAt time.Time) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, accessTokenClaims{
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	})
	return token.SignedString(i.secretKey)
}
