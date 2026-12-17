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

// CheckSession reports whether the token identifies an active session for its user.
// It returns false with no error if token verification fails and propagates
// errors from the session repository.
func (s *Service) CheckSession(
	ctx context.Context,
	token string,
) (bool, error) {
	claims, err := s.tokenVerifier.Verify(token)

	if errors.Is(err, ErrInvalidToken) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return s.sessionRepository.IsActive(
		ctx,
		claims.SessionID,
		claims.UserID,
	)
}
