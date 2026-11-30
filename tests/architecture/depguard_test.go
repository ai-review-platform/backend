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

const modulePath = "github.com/ivan-chulannikov/ai-code-review-backend"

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

		// HTTP adapter
		{"http_to_review", "internal/adapters/http", "internal/review", true},
		{"http_to_ollama", "internal/adapters/http", "internal/adapters/ollama", false},
		{"http_to_config", "internal/adapters/http", "internal/config", false},

		// Ollama adapter
		{"ollama_to_review", "internal/adapters/ollama", "internal/review", true},
		{"ollama_to_http", "internal/adapters/ollama", "internal/adapters/http", false},
		{"ollama_to_config", "internal/adapters/ollama", "internal/config", false},

		// Configuration
		{"config_to_review", "internal/config", "internal/review", false},
		{"config_to_http", "internal/config", "internal/adapters/http", false},
		{"config_to_ollama", "internal/config", "internal/adapters/ollama", false},

		// Composition root
		{"server_to_review", "cmd/server", "internal/review", true},
		{"server_to_http", "cmd/server", "internal/adapters/http", true},
		{"server_to_ollama", "cmd/server", "internal/adapters/ollama", true},
		{"server_to_config", "cmd/server", "internal/config", true},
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

	writeFile(t, dir, "go.mod", []byte(
		"module "+modulePath+"\n\ngo 1.27.4\n",
	))

	writeFile(t, dir, ".golangci.yml", config)

	importPath := tt.dependency

	if strings.HasPrefix(tt.dependency, "internal/") {
		importPath = modulePath + "/" + tt.dependency

		writeFile(
			t,
			dir,
			tt.dependency+"/probe.go",
			[]byte("package "+filepath.Base(tt.dependency)+"\n"),
		)
	}

	source := createSource(tt.source, importPath)

	writeFile(t, dir, tt.source+"/probe.go", []byte(source))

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
