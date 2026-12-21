// Package auth checks whether an access token identifies an active user session.
package auth

import (
	"context"
	"errors"
)

// Service verifies access tokens against stored session data.
type Service struct {
	tokenVerifier     TokenVerifier
	sessionRepository SessionRepository
	loginRepository   LoginRepository
	passwordVerifier  PasswordVerifier
	tokenIssuer       TokenIssuer
	refreshRepository RefreshRepository
}

// NewService returns a service that uses tokenVerifier to validate tokens
// and sessionRepository to look up sessions.
func NewService(
	tokenVerifier TokenVerifier,
	sessionRepository SessionRepository,
) *Service {
	return &Service{
		tokenVerifier:     tokenVerifier,
		sessionRepository: sessionRepository,
	}
}

// NewLoginService returns a service with the dependencies required by login.
func NewLoginService(
	loginRepository LoginRepository,
	passwordVerifier PasswordVerifier,
	tokenIssuer TokenIssuer,
	refreshRepository RefreshRepository,
) *Service {
	return &Service{
		loginRepository:   loginRepository,
		passwordVerifier:  passwordVerifier,
		tokenIssuer:       tokenIssuer,
		refreshRepository: refreshRepository,
	}
}

// CheckSession returns the user ID if the token identifies an active session.
// It returns an empty user ID with no error if token verification fails and
// propagates errors from the session repository.
func (s *Service) CheckSession(
	ctx context.Context,
	token string,
) (string, error) {
	claims, err := s.tokenVerifier.Verify(token)

	if errors.Is(err, ErrInvalidToken) {
		return "", ErrInvalidToken
	}
	if errors.Is(err, ErrExpiredToken) {
		return "", ErrExpiredToken
	}

	if err != nil {
		return "", err
	}

	sessionState, err := s.sessionRepository.Status(
		ctx,
		claims.SessionID,
		claims.UserID,
	)
	if err != nil {
		return "", err
	}

	switch sessionState {
	case SessionRevoked:
		return "", ErrSessionRevoked
	case SessionExpired:
		return "", ErrSessionExpired
	case SessionNotFound:
		return "", ErrInvalidToken
	}

	return claims.UserID, nil
}
