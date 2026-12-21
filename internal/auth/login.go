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

// LoginResult contains the credentials that the HTTP adapter places in cookies.
type LoginResult struct {
	AccessToken  string
	RefreshToken string
}

// RefreshResult contains newly issued authentication cookies.
type RefreshResult struct{ AccessToken, RefreshToken string }

// Login authenticates a user and persists its session and refresh-token hash.
func (s *Service) Login(
	ctx context.Context,
	email string,
	password string,
	accessTokenTTL time.Duration,
	refreshTokenTTL time.Duration,
) (LoginResult, error) {
	email = strings.TrimSpace(email)
	if email == "" || password == "" || accessTokenTTL <= 0 || refreshTokenTTL <= 0 {
		return LoginResult{}, ErrInvalidRequest
	}

	credentials, err := s.loginRepository.FindCredentials(ctx, email)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, err
	}
	if !s.passwordVerifier.Verify(password, credentials.PasswordHash) {
		return LoginResult{}, ErrInvalidCredentials
	}
	if !credentials.EmailVerified {
		return LoginResult{}, ErrEmailNotVerified
	}

	sessionID, err := randomUUID()
	if err != nil {
		return LoginResult{}, err
	}
	refreshToken, err := randomToken()
	if err != nil {
		return LoginResult{}, err
	}
	now := time.Now()
	accessExpiresAt := now.Add(accessTokenTTL)
	refreshExpiresAt := now.Add(refreshTokenTTL)
	refreshHash := hashToken(refreshToken)

	accessToken, err := s.tokenIssuer.Issue(credentials.ID, sessionID, accessExpiresAt)
	if err != nil {
		return LoginResult{}, err
	}
	if err := s.loginRepository.CreateSession(
		ctx,
		sessionID,
		credentials.ID,
		refreshHash,
		refreshExpiresAt,
		refreshExpiresAt,
	); err != nil {
		return LoginResult{}, err
	}

	return LoginResult{AccessToken: accessToken, RefreshToken: refreshToken}, nil
}

// Refresh atomically rotates a refresh token and issues a new access token.
func (s *Service) Refresh(ctx context.Context, refreshToken string, accessTokenTTL, refreshTokenTTL time.Duration) (RefreshResult, error) {
	if refreshToken == "" || accessTokenTTL <= 0 || refreshTokenTTL <= 0 {
		return RefreshResult{}, ErrRefreshTokenInvalid
	}
	newRefreshToken, err := randomToken()
	if err != nil {
		return RefreshResult{}, err
	}
	now := time.Now()
	claims, err := s.refreshRepository.RotateRefreshToken(ctx, hashToken(refreshToken), hashToken(newRefreshToken), now.Add(refreshTokenTTL))
	if err != nil {
		return RefreshResult{}, err
	}
	accessToken, err := s.tokenIssuer.Issue(claims.UserID, claims.SessionID, now.Add(accessTokenTTL))
	if err != nil {
		return RefreshResult{}, err
	}
	return RefreshResult{AccessToken: accessToken, RefreshToken: newRefreshToken}, nil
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
