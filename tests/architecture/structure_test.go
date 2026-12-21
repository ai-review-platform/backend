package architecture

import (
	"io/fs"
	"os"
	"strings"
	"testing"
)

func isAllowedGoPath(path string) bool {
	allowedPrefixes := []string{
		"cmd/seed/",
		"cmd/server/",

		// Business logic
		"internal/review/",
		"internal/auth/",

		// Adapters
		"internal/adapters/http/",
		"internal/adapters/argon2id/",
		"internal/adapters/ollama/",
		"internal/adapters/jwt/",
		"internal/adapters/postgres/",

		// Configuration
		"internal/config/",

		// Testing
		"tests/architecture/",
		"tests/testutils/",
	}
	for _, prefix := range allowedPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}

	return false
}

func TestProjectStructure(t *testing.T) {
	root := os.DirFS("../..")

	err := fs.WalkDir(root, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.IsDir() {
			if path == ".git" {
				return fs.SkipDir
			}

			return nil
		}

		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		if !isAllowedGoPath(path) {
			t.Errorf("Go file outside allowed architecture: %s", path)
		}

		return nil
	})

	if err != nil {
		t.Fatal(err)
	}
}

func TestAllowedGoPaths(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		allowed bool
	}{
		// Allowed paths
		{"server", "cmd/server/main.go", true},
		{"seed", "cmd/seed/main.go", true},
		{"argon2id_adapter", "internal/adapters/argon2id/password.go", true},
		{"review", "internal/review/service.go", true},
		{"review_test", "internal/review/service_test.go", true},
		{"auth", "internal/auth/service.go", true},
		{"auth_test", "internal/auth/service_test.go", true},
		{"http_adapter", "internal/adapters/http/handler.go", true},
		{"ollama_adapter", "internal/adapters/ollama/client.go", true},
		{"jwt_adapter", "internal/adapters/jwt/token_verifier.go", true},
		{"postgres_adapter", "internal/adapters/postgres/connection.go", true},
		{"config", "internal/config/config.go", true},
		{"architecture_test", "tests/architecture/structure_test.go", true},
		{"testutils", "tests/testutils/database.go", true},
		{"nested_package", "internal/review/validation/code.go", true},

		// Forbidden paths
		{"root_file", "main.go", false},
		{"unknown_command", "cmd/worker/main.go", false},
		{"utils", "internal/utils/helper.go", false},
		{"services", "internal/services/service.go", false},
		{"unknown_adapter", "internal/adapters/openai/client.go", false},
		{"similar_adapter", "internal/adapters/postgresql/client.go", false},
		{"adapter_nested_unknown", "internal/adapters/httpclient/client.go", false},
		{"adapter_root", "internal/adapters/client.go", false},
		{"unknown_tests", "tests/helpers/helper.go", false},
		{"pkg_directory", "pkg/utils/helper.go", false},
		{"similar_prefix", "internal/reviewextra/service.go", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isAllowedGoPath(tt.path)

			if got != tt.allowed {
				t.Errorf(
					"path %q: got %v, want %v",
					tt.path,
					got,
					tt.allowed,
				)
			}
		})
	}
}
