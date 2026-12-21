// Package testutils provides PostgreSQL fixtures and access tokens for integration tests.
package testutils

import (
	"context"

	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// CleanupTestDB truncates the users table and all tables that reference it.
func CleanupTestDB(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := pool.Exec(ctx, "TRUNCATE TABLE users CASCADE")
	if err != nil {
		t.Fatalf("failed to clean database: %v", err)
	}
}

// SetupTestDB starts a PostgreSQL container, applies migrations, and returns
// a connection pool. It registers the pool and container for cleanup after the test.
func SetupTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	container, err := postgres.Run(
		ctx,
		"postgres:17-alpine",
		postgres.WithDatabase("ai_review_test"),
		postgres.WithUsername("test"),
		postgres.WithPassword("test"),
		postgres.BasicWaitStrategies(),
	)

	testcontainers.CleanupContainer(t, container)

	if err != nil {
		t.Fatalf("failed to start PostgreSQL: %v", err)
	}

	databaseURL, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("failed to get connection string: %v", err)
	}

	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("failed to create database pool: %v", err)
	}

	t.Cleanup(pool.Close)

	db := stdlib.OpenDBFromPool(pool)
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("failed to close database: %v", err)
		}
	}()

	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		db,
		os.DirFS("../../migrations"),
	)
	if err != nil {
		t.Fatalf("failed to create migration provider: %v", err)
	}

	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("failed to apply migrations: %v", err)
	}

	return pool
}
