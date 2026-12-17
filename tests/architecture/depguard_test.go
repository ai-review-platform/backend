// Package architecture tests project architecture restrictions.
package architecture

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/ai-review-platform/backend"

type depguardCase struct {
	name       string
	source     string
	dependency string
	allowed    bool
}

func TestDepguard(t *testing.T) {
	config, err := os.ReadFile("../../.golangci.yml")
	if err != nil {
		t.Fatal(err)
	}

	tests := []depguardCase{
		// Review core
		{"review_to_context", "internal/review", "context", true},
		{"review_to_http_std", "internal/review", "net/http", false},
		{"review_to_sql", "internal/review", "database/sql", false},
		{"review_to_http", "internal/review", "internal/adapters/http", false},
		{"review_to_ollama", "internal/review", "internal/adapters/ollama", false},
		{"review_to_config", "internal/review", "internal/config", false},
		{"review_to_postgres", "internal/review", "internal/adapters/postgres", false},
		{"review_to_jwt_library", "internal/review", "github.com/golang-jwt/jwt/v5", false},
		{"review_to_testcontainers", "internal/review", "github.com/testcontainers/testcontainers-go", false},

		// Authentication core
		{"auth_to_context", "internal/auth", "context", true},
		{"auth_to_http_std", "internal/auth", "net/http", false},
		{"auth_to_sql", "internal/auth", "database/sql", false},
		{"auth_to_http", "internal/auth", "internal/adapters/http", false},
		{"auth_to_postgres", "internal/auth", "internal/adapters/postgres", false},
		{"auth_to_jwt_adapter", "internal/auth", "internal/adapters/jwt", false},
		{"auth_to_jwt_library", "internal/auth", "github.com/golang-jwt/jwt/v5", false},
		{"auth_to_goose", "internal/auth", "github.com/pressly/goose/v3", false},

		// HTTP adapter
		{"http_to_review", "internal/adapters/http", "internal/review", true},
		{"http_to_auth", "internal/adapters/http", "internal/auth", true},
		{"http_to_net_http", "internal/adapters/http", "net/http", true},
		{"http_to_postgres", "internal/adapters/http", "internal/adapters/postgres", false},
		{"http_to_jwt_library", "internal/adapters/http", "github.com/golang-jwt/jwt/v5", false},
		{"http_to_ollama", "internal/adapters/http", "internal/adapters/ollama", false},
		{"http_to_config", "internal/adapters/http", "internal/config", false},

		// Ollama adapter
		{"ollama_to_review", "internal/adapters/ollama", "internal/review", true},
		{"ollama_to_http", "internal/adapters/ollama", "internal/adapters/http", false},
		{"ollama_to_config", "internal/adapters/ollama", "internal/config", false},

		// JWT adapter
		{"jwt_to_auth", "internal/adapters/jwt", "internal/auth", true},
		{"jwt_to_library", "internal/adapters/jwt", "github.com/golang-jwt/jwt/v5", true},
		{"jwt_to_postgres", "internal/adapters/jwt", "internal/adapters/postgres", false},
		{"jwt_to_http_stdlib", "internal/adapters/jwt", "net/http", true},

		// PostgreSQL adapter
		{"postgres_to_auth", "internal/adapters/postgres", "internal/auth", true},
		{"postgres_to_pgx", "internal/adapters/postgres", "github.com/jackc/pgx/v5/pgxpool", true},
		{"postgres_to_jwt", "internal/adapters/postgres", "internal/adapters/jwt", false},
		{"postgres_to_goose", "internal/adapters/postgres", "github.com/pressly/goose/v3", false},

		// Configuration
		{"config_to_review", "internal/config", "internal/review", false},
		{"config_to_http", "internal/config", "internal/adapters/http", false},
		{"config_to_ollama", "internal/config", "internal/adapters/ollama", false},

		// Composition root
		{"server_to_review", "cmd/server", "internal/review", true},
		{"server_to_http", "cmd/server", "internal/adapters/http", true},
		{"server_to_ollama", "cmd/server", "internal/adapters/ollama", true},
		{"server_to_config", "cmd/server", "internal/config", true},
		{"server_to_auth", "cmd/server", "internal/auth", true},
		{"server_to_jwt", "cmd/server", "internal/adapters/jwt", true},
		{"server_to_postgres", "cmd/server", "internal/adapters/postgres", true},
		{"server_to_pgxpool", "cmd/server", "github.com/jackc/pgx/v5/pgxpool", true},
		{"server_to_jwt_library", "cmd/server", "github.com/golang-jwt/jwt/v5", false},
		{"server_to_testutils", "cmd/server", "tests/testutils", false},
		{"server_to_testcontainers", "cmd/server", "github.com/testcontainers/testcontainers-go", false},
		{"server_test_to_testutils", "cmd/server", "tests/testutils", true},
		{"server_test_to_postgres", "cmd/server", "internal/adapters/postgres", true},
		{"server_test_to_testcontainers", "cmd/server", "github.com/testcontainers/testcontainers-go", false},

		// Test infrastructure
		{"testutils_to_stdlib", "tests/testutils", "context", true},
		{"testutils_to_jwt", "tests/testutils", "github.com/golang-jwt/jwt/v5", true},
		{"testutils_to_goose", "tests/testutils", "github.com/pressly/goose/v3", true},
		{"testutils_to_testcontainers", "tests/testutils", "github.com/testcontainers/testcontainers-go/modules/postgres", true},
		{"testutils_to_auth", "tests/testutils", "internal/auth", false},
		{"testutils_to_http", "tests/testutils", "internal/adapters/http", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, importPath := prepareFixture(t, config, tt)

			output, err := runDepguard(t, dir)

			assertResult(t, tt.allowed, importPath, output, err)
		})
	}
}

func prepareFixture(
	t *testing.T,
	config []byte,
	tt depguardCase,
) (string, string) {
	t.Helper()

	dir := t.TempDir()

	goMod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "go.mod", goMod)

	goSum, err := os.ReadFile("../../go.sum")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "go.sum", goSum)

	writeFile(t, dir, ".golangci.yml", config)

	importPath := tt.dependency

	if strings.HasPrefix(tt.dependency, "internal/") || strings.HasPrefix(tt.dependency, "tests/") {
		importPath = modulePath + "/" + tt.dependency

		writeFile(
			t,
			dir,
			tt.dependency+"/probe.go",
			[]byte("package "+filepath.Base(tt.dependency)+"\n"),
		)
	}

	source := createSource(tt.source, importPath)

	fileName := "probe.go"
	if strings.HasPrefix(tt.name, "server_test_") {
		fileName = "probe_test.go"
	}
	writeFile(t, dir, tt.source+"/"+fileName, []byte(source))

	return dir, importPath
}

func createSource(sourcePath, importPath string) string {
	packageName := filepath.Base(sourcePath)

	if sourcePath == "cmd/server" {
		packageName = "main"
	}

	source := fmt.Sprintf(
		"package %s\n\nimport _ %q\n",
		packageName,
		importPath,
	)

	if packageName == "main" {
		source += "\nfunc main() {}\n"
	}

	return source
}

func runDepguard(t *testing.T, dir string) ([]byte, error) {
	t.Helper()

	cmd := exec.CommandContext(
		t.Context(),
		"golangci-lint",
		"run",
		"--enable-only=depguard",
		"./...",
	)

	cmd.Dir = dir

	return cmd.CombinedOutput()
}

func assertResult(
	t *testing.T,
	allowed bool,
	importPath string,
	output []byte,
	err error,
) {
	t.Helper()

	if allowed {
		if err != nil {
			t.Fatalf(
				"expected allowed import, got error: %v\n%s",
				err,
				output,
			)
		}

		return
	}

	if err == nil {
		t.Fatal("expected forbidden import to be rejected")
	}

	expected := fmt.Sprintf(
		"import '%s' is not allowed",
		importPath,
	)

	if !strings.Contains(string(output), expected) ||
		!strings.Contains(string(output), "(depguard)") {
		t.Fatalf(
			"expected depguard violation, got:\n%s",
			output,
		)
	}
}

func writeFile(t *testing.T, root, name string, content []byte) {
	t.Helper()

	dir, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})

	if err := dir.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}

	if err := dir.WriteFile(name, content, 0600); err != nil {
		t.Fatal(err)
	}
}
