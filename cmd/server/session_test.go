package main

import (
	"encoding/json"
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
	anotherUserID = "550e8400-e29b-41d4-a716-446655440002"
	testSecretKey = "test-secret-key-0123456789abcdef"
)

type sessionCase struct {
	name           string
	session        *testutils.SessionOptions
	expectedStatus int
	expectedCode   string
}

func TestSessionUnauthorized(t *testing.T) {
	router := newRouter(nil, testSecretKey)
	now := time.Now()

	tests := []struct {
		name         string
		cookie       *http.Cookie
		expectedCode string
	}{
		{name: "missing cookie", expectedCode: "ACCESS_TOKEN_MISSING"},
		{name: "empty cookie", cookie: accessTokenCookie(""), expectedCode: "ACCESS_TOKEN_MISSING"},
		{name: "invalid JWT", cookie: accessTokenCookie("invalid-token"), expectedCode: "ACCESS_TOKEN_INVALID"},
		{
			name: "expired JWT", expectedCode: "ACCESS_TOKEN_EXPIRED",
			cookie: accessTokenCookie(testutils.GenerateToken(t, testutils.TokenOptions{
				SessionID: testSessionID,
				UserID:    testUserID,
				SecretKey: testSecretKey,
				ExpiresAt: now.Add(-time.Hour),
			})),
		},
		{
			name: "invalid JWT signature", expectedCode: "ACCESS_TOKEN_INVALID",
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
			assertErrorCode(t, res, tt.expectedCode)
		})
	}
}

func TestSessionIntegration(t *testing.T) {
	pool := testutils.SetupTestDB(t)
	router := newRouter(pool, testSecretKey)
	now := time.Now()

	runSessionCases(t, pool, router, []sessionCase{
		{
			name:           "session not found",
			session:        nil,
			expectedStatus: http.StatusUnauthorized,
			expectedCode:   "ACCESS_TOKEN_INVALID",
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
			expectedCode:   "SESSION_REVOKED",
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
			expectedCode:   "SESSION_EXPIRED",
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
			expectedCode:   "ACCESS_TOKEN_INVALID",
		},
	})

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
		assertErrorCode(t, res, "INTERNAL_ERROR")
	})
}

func runSessionCases(
	t *testing.T,
	pool *pgxpool.Pool,
	router http.Handler,
	tests []sessionCase,
) {
	t.Helper()

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runSessionCase(t, pool, router, test)
		})
	}
}

func runSessionCase(
	t *testing.T,
	pool *pgxpool.Pool,
	router http.Handler,
	test sessionCase,
) {
	t.Helper()
	t.Cleanup(func() {
		testutils.CleanupTestDB(t, pool)
	})

	testutils.CreateUser(t, pool, testutils.UserOptions{
		ID:    testUserID,
		Email: "ivan@example.com",
		Name:  "Иван",
	})

	if test.session != nil {
		if test.session.UserID != testUserID {
			testutils.CreateUser(t, pool, testutils.UserOptions{
				ID:    test.session.UserID,
				Email: "alex@example.com",
				Name:  "Алексей",
			})
		}

		testutils.CreateSession(t, pool, *test.session)
	}

	res := requestSession(t, router, validAccessTokenCookie(t))
	if res.Code != test.expectedStatus {
		t.Errorf("expected status %d, got %d", test.expectedStatus, res.Code)
	}
	if test.expectedCode != "" {
		assertErrorCode(t, res, test.expectedCode)
	}

	if test.name != "valid session" {
		return
	}

	var response struct {
		UserID string `json:"userId"`
	}

	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if response.UserID != testUserID {
		t.Errorf("expected userId %q, got %q", testUserID, response.UserID)
	}
}

func assertErrorCode(t *testing.T, res *httptest.ResponseRecorder, expected string) {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if body.Code != expected {
		t.Errorf("expected error code %q, got %q", expected, body.Code)
	}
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
