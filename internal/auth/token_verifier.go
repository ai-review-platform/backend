package auth

// TokenClaims identifies the user and session named in a verified access token.
type TokenClaims struct {
	SessionID string
	UserID    string
}

// TokenVerifier validates access tokens before a session lookup.
type TokenVerifier interface {
	// Verify returns the token's claims or an error if the token is invalid.
	Verify(token string) (TokenClaims, error)
}
