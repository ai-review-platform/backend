package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ai-review-platform/backend/tests/testutils"
)

const (
	testSessionID = "550e8400-e29b-41d4-a716-446655440000"
	testUserID    = "550e8400-e29b-41d4-a716-446655440001"
	testSecretKey = "test-secret-key-0123456789abcdef"
)

func TestSessionUnauthorized(t *testing.T) {
	router := newRouter(nil, testSecretKey)
	now := time.Now()

	tests := []struct {
		name   string
		cookie *http.Cookie
	}{
		{name: "missing cookie"},
		{name: "empty cookie", cookie: accessTokenCookie("")},
		{name: "invalid JWT", cookie: accessTokenCookie("invalid-token")},
		{
			name: "expired JWT",
			cookie: accessTokenCookie(testutils.GenerateToken(t, testutils.TokenOptions{
				SessionID: testSessionID,
				UserID:    testUserID,
				SecretKey: testSecretKey,
				ExpiresAt: now.Add(-time.Hour),
			})),
		},
		{
			name: "invalid JWT signature",
			cookie: accessTokenCookie(testutils.GenerateToken(t, testutils.TokenOptions{
				SessionID: testSessionID,
				UserID:    testUserID,
				SecretKey: "wrong-secret-key-0123456789abcde",
				ExpiresAt: now.Add(time.Hour),
			})),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := requestSession(t, router, tt.cookie)
			if res.Code != http.StatusUnauthorized {
				t.Errorf("expected status 401, got %d", res.Code)
			}
		})
	}
}

func TestSessionIntegration(t *testing.T) {
	pool := testutils.SetupTestDB(t)
	router := newRouter(pool, testSecretKey)
	now := time.Now()

	const anotherUserID = "550e8400-e29b-41d4-a716-446655440002"

	tests := []struct {
		name           string
		session        *testutils.SessionOptions
		expectedStatus int
	}{
		{
			name:           "session not found",
			session:        nil,
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name: "valid session",
			session: &testutils.SessionOptions{
				ID:        testSessionID,
				UserID:    testUserID,
				CreatedAt: now,
				ExpiresAt: now.Add(24 * time.Hour),
			},
			expectedStatus: http.StatusOK,
		},
		{
			name: "revoked session",
			session: &testutils.SessionOptions{
				ID:        testSessionID,
				UserID:    testUserID,
				CreatedAt: now.Add(-time.Hour),
				ExpiresAt: now.Add(24 * time.Hour),
				RevokedAt: &now,
			},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name: "expired session",
			session: &testutils.SessionOptions{
				ID:        testSessionID,
				UserID:    testUserID,
				CreatedAt: now.Add(-48 * time.Hour),
				ExpiresAt: now.Add(-24 * time.Hour),
			},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name: "session belongs to another user",
			session: &testutils.SessionOptions{
				ID:        testSessionID,
				UserID:    anotherUserID,
				CreatedAt: now,
				ExpiresAt: now.Add(24 * time.Hour),
			},
			expectedStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() {
				testutils.CleanupTestDB(t, pool)
			})

			testutils.CreateUser(t, pool, testutils.UserOptions{
				ID:    testUserID,
				Email: "ivan@example.com",
				Name:  "Иван",
			})

			if tt.session != nil {
				if tt.session.UserID != testUserID {
					testutils.CreateUser(t, pool, testutils.UserOptions{
						ID:    tt.session.UserID,
						Email: "alex@example.com",
						Name:  "Алексей",
					})
				}

				testutils.CreateSession(t, pool, *tt.session)
			}

			res := requestSession(t, router, validAccessTokenCookie(t))
			if res.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d", tt.expectedStatus, res.Code)
			}
		})
	}

	t.Run("database unavailable", func(t *testing.T) {
		closedPool, err := pgxpool.NewWithConfig(t.Context(), pool.Config())
		if err != nil {
			t.Fatalf("failed to create pool: %v", err)
		}

		closedPool.Close()
		unavailableRouter := newRouter(closedPool, testSecretKey)

		res := requestSession(t, unavailableRouter, validAccessTokenCookie(t))
		if res.Code != http.StatusInternalServerError {
			t.Errorf("expected status 500, got %d", res.Code)
		}
	})
}

func requestSession(
	t *testing.T,
	router http.Handler,
	cookie *http.Cookie,
) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/session", nil)
	res := httptest.NewRecorder()

	if cookie != nil {
		req.AddCookie(cookie)
	}

	router.ServeHTTP(res, req)

	return res
}

func validAccessTokenCookie(t *testing.T) *http.Cookie {
	t.Helper()

	token := testutils.GenerateToken(t, testutils.TokenOptions{
		SessionID: testSessionID,
		UserID:    testUserID,
		SecretKey: testSecretKey,
		ExpiresAt: time.Now().Add(time.Hour),
	})

	return accessTokenCookie(token)
}

func accessTokenCookie(token string) *http.Cookie {
	return &http.Cookie{
		Name:     "access_token",
		Value:    token,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}
