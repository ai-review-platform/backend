package main

import (
	"errors"
	"testing"
	"time"

	"github.com/ai-review-platform/backend/internal/adapters/postgres"
	"github.com/ai-review-platform/backend/internal/auth"
	"github.com/ai-review-platform/backend/tests/testutils"
)

func TestRotateRefreshTokenRollsBackWhenTokenIssuingFails(t *testing.T) {
	pool := testutils.SetupTestDB(t)
	const (
		userID    = "550e8400-e29b-41d4-a716-446655440030"
		sessionID = "550e8400-e29b-41d4-a716-446655440031"
		oldHash   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		newHash   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)

	testutils.CreateUser(t, pool, testutils.UserOptions{
		ID: userID, Email: "rotate@example.com", Name: "Rotate User", EmailVerified: true,
	})
	testutils.CreateSession(t, pool, testutils.SessionOptions{
		ID: sessionID, UserID: userID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	})
	if _, err := pool.Exec(t.Context(), `
		INSERT INTO refresh_tokens (session_id, token_hash, expires_at)
		VALUES ($1, $2, $3)
	`, sessionID, oldHash, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	repository := postgres.NewLoginRepository(pool)
	issuerError := errors.New("jwt issuer unavailable")
	if _, err := repository.RotateRefreshToken(
		t.Context(), oldHash, newHash, time.Now().Add(time.Hour),
		func(auth.RefreshClaims) (auth.TokenPair, error) {
			return auth.TokenPair{}, issuerError
		},
	); !errors.Is(err, issuerError) {
		t.Fatalf("expected issuer error, got %v", err)
	}

	var used bool
	var tokenCount int
	if err := pool.QueryRow(t.Context(), `
		SELECT used_at IS NOT NULL FROM refresh_tokens WHERE token_hash = $1
	`, oldHash).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(t.Context(), `
		SELECT COUNT(*) FROM refresh_tokens WHERE session_id = $1
	`, sessionID).Scan(&tokenCount); err != nil {
		t.Fatal(err)
	}
	if used {
		t.Fatal("expected the failed rotation to leave the old refresh token unused")
	}
	if tokenCount != 1 {
		t.Fatalf("expected only the original refresh token, got %d", tokenCount)
	}

	if _, err := repository.RotateRefreshToken(
		t.Context(), oldHash, newHash, time.Now().Add(time.Hour),
		func(claims auth.RefreshClaims) (auth.TokenPair, error) {
			return auth.TokenPair{AccessToken: claims.UserID, RefreshToken: newHash}, nil
		},
	); err != nil {
		t.Fatalf("expected the old token to remain usable, got %v", err)
	}
}
