package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UserCredentials contains the data required to authenticate a user.
type UserCredentials struct {
	ID            string
	PasswordHash  string
	EmailVerified bool
}

// LoginRepository reads credentials and atomically persists a new login session.
type LoginRepository interface {
	FindCredentials(ctx context.Context, email string) (UserCredentials, error)
	CreateSession(ctx context.Context, sessionID, userID, refreshHash string, sessionExpiresAt, refreshExpiresAt time.Time) error
}

// PasswordVerifier validates a password against its encoded password hash.
type PasswordVerifier interface {
	Verify(password, encodedHash string) bool
}

// TokenIssuer creates access tokens according to the application's JWT contract.
type TokenIssuer interface {
	Issue(userID, sessionID string, expiresAt time.Time) (string, error)
}

// TokenPair contains the credentials that the HTTP adapter places in cookies.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

// Login authenticates a user and persists its session and refresh-token hash.
func (s *Service) Login(
	ctx context.Context,
	email string,
	password string,
	accessTokenTTL time.Duration,
	refreshTokenTTL time.Duration,
) (TokenPair, error) {
	email = strings.TrimSpace(email)
	if email == "" || password == "" || accessTokenTTL <= 0 || refreshTokenTTL <= 0 {
		return TokenPair{}, ErrInvalidRequest
	}

	credentials, err := s.loginRepository.FindCredentials(ctx, email)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			return TokenPair{}, ErrInvalidCredentials
		}
		return TokenPair{}, err
	}
	if !s.passwordVerifier.Verify(password, credentials.PasswordHash) {
		return TokenPair{}, ErrInvalidCredentials
	}
	if !credentials.EmailVerified {
		return TokenPair{}, ErrEmailNotVerified
	}

	sessionID, err := randomUUID()
	if err != nil {
		return TokenPair{}, err
	}
	refreshToken, err := randomToken()
	if err != nil {
		return TokenPair{}, err
	}
	now := time.Now()
	accessExpiresAt := now.Add(accessTokenTTL)
	refreshExpiresAt := now.Add(refreshTokenTTL)
	refreshHash := hashToken(refreshToken)

	accessToken, err := s.tokenIssuer.Issue(credentials.ID, sessionID, accessExpiresAt)
	if err != nil {
		return TokenPair{}, err
	}
	if err := s.loginRepository.CreateSession(
		ctx,
		sessionID,
		credentials.ID,
		refreshHash,
		refreshExpiresAt,
		refreshExpiresAt,
	); err != nil {
		return TokenPair{}, err
	}

	return TokenPair{AccessToken: accessToken, RefreshToken: refreshToken}, nil
}

// Refresh atomically rotates a refresh token and issues a new access token
// before the repository commits the rotation.
func (s *Service) Refresh(ctx context.Context, refreshToken string, accessTokenTTL, refreshTokenTTL time.Duration) (TokenPair, error) {
	if refreshToken == "" || accessTokenTTL <= 0 || refreshTokenTTL <= 0 {
		return TokenPair{}, ErrRefreshTokenInvalid
	}
	newRefreshToken, err := randomToken()
	if err != nil {
		return TokenPair{}, err
	}
	now := time.Now()
	return s.refreshRepository.RotateRefreshToken(
		ctx,
		hashToken(refreshToken),
		hashToken(newRefreshToken),
		now.Add(refreshTokenTTL),
		func(claims RefreshClaims) (TokenPair, error) {
			accessToken, err := s.tokenIssuer.Issue(claims.UserID, claims.SessionID, now.Add(accessTokenTTL))
			if err != nil {
				return TokenPair{}, err
			}
			return TokenPair{AccessToken: accessToken, RefreshToken: newRefreshToken}, nil
		},
	)
}

func randomUUID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(bytes)
	return fmt.Sprintf("%s-%s-%s-%s-%s", encoded[:8], encoded[8:12], encoded[12:16], encoded[16:20], encoded[20:]), nil
}

func randomToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}
