// Command seed creates local development data.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ai-review-platform/backend/internal/adapters/argon2id"
	"github.com/ai-review-platform/backend/internal/adapters/postgres"
)

const (
	testEmail    = "test@example.com"
	testPassword = "Test123456!"
)

func main() {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		log.Fatal("DATABASE_URL is required")
	}

	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		log.Fatalf("parse DATABASE_URL: %v", err)
	}
	if !isLocalHost(poolConfig.ConnConfig.Host) {
		log.Fatal("refusing to seed a non-local database")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		log.Print(err)
		return
	}
	defer pool.Close()

	passwordHash, err := argon2id.Hash(testPassword)
	if err != nil {
		log.Printf("hash test user password: %v", err)
		return
	}
	if err := postgres.SeedUser(ctx, pool, testEmail, "Test User", passwordHash); err != nil {
		log.Print(err)
		return
	}

	fmt.Printf("Seeded local test user %s\n", testEmail)
}

func isLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
