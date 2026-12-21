// PoC for OA-RAG-01: store-admin arbitrary local file read via
// object.RefreshFileVectors -> AddVectorsForFile -> txt.GetParsedTextFromUrl.
//
// Runs against the UNMODIFIED object package at commit
// 4537a5a791fb25cb33197786bb0ab71d8dda275d. Uses a SQLite database, a mock
// OpenAI-compatible embedding endpoint (httptest), and a "Local" model
// provider that is never actually queried for text files.
//
// NOTE: upstream `go test ./object` does not build at this commit because
// org_test.go, name_test.go and video_import_test.go reference removed
// fields. Run this file with those excluded, e.g.:
//
//	go test -vet=off -overlay=<overlay.json> ./object \
//	  -run TestRefreshFileVectorsLocalFileRead -v
//
// where overlay.json maps the three stale test files to /dev/null.
package object

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/the-open-agent/openagent/conf"
)

// mockEmbeddingServer returns a minimal OpenAI-compatible /embeddings endpoint.
func mockEmbeddingServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/embeddings") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "list",
			"data": []map[string]any{{
				"object":    "embedding",
				"index":     0,
				"embedding": []float32{0.1, 0.2, 0.3, 0.4},
			}},
			"model": "mock-embedding",
			"usage": map[string]any{"prompt_tokens": 3, "total_tokens": 3},
		})
	}))
}

func TestRefreshFileVectorsLocalFileRead(t *testing.T) {
	tmp := t.TempDir()

	// Point the object layer at a throwaway SQLite database.
	conf.SetSiteOverrides(map[string]string{
		"driverName":     "sqlite3",
		"dataSourceName": filepath.Join(tmp, "poc.db"),
		"dbName":         "openagent",
	})
	InitAdapter()
	adapter.createTable()

	embSrv := mockEmbeddingServer(t)
	defer embSrv.Close()

	// Embedding provider: "Local" type hits providerUrl (our mock).
	if _, err := AddProvider(&Provider{
		Owner: "admin", Name: "emb", DisplayName: "emb",
		Category: "Embedding", Type: "Local", SubType: "custom-embedding",
		CompatibleProvider: "text-embedding-ada-002",
		ClientSecret:       "sk-test", ProviderUrl: embSrv.URL,
		IsDefault: true, State: "Active",
	}); err != nil {
		t.Fatalf("AddProvider(embedding): %v", err)
	}

	// Model provider: "Local" type constructs offline; never queried for .md.
	if _, err := AddProvider(&Provider{
		Owner: "admin", Name: "model", DisplayName: "model",
		Category: "Model", Type: "Local", SubType: "custom-model",
		ClientSecret: "sk-test", ProviderUrl: embSrv.URL,
		IsDefault: true, State: "Active",
	}); err != nil {
		t.Fatalf("AddProvider(model): %v", err)
	}

	if _, err := AddStore(&Store{
		Owner: "admin", Name: "store-built-in", DisplayName: "built-in",
		CreatedTime: "2026-12-21T00:00:00Z",
	}); err != nil {
		t.Fatalf("AddStore: %v", err)
	}

	// The "secret" the store-admin should not be able to read.
	secretPath := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("root\n\nLOCAL_FILE_SECRET_12345\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	// Attacker-controlled File record: url is a bare local path.
	ok, err := RefreshFileVectors(&File{
		Owner: "admin",
		Store: "store-built-in",
		Name:  "probe.md",
		Url:   secretPath,
	}, "en")
	if err != nil {
		t.Fatalf("RefreshFileVectors: %v", err)
	}
	if !ok {
		t.Fatal("RefreshFileVectors returned ok=false")
	}

	vectors := []*Vector{}
	if err := adapter.engine.Where("store = ? and file = ?", "store-built-in", "probe.md").Find(&vectors); err != nil {
		t.Fatalf("query vectors: %v", err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors stored for probe.md")
	}
	found := false
	for _, v := range vectors {
		t.Logf("vector store=%s file=%s text=%q", v.Store, v.File, v.Text)
		if strings.Contains(v.Text, "LOCAL_FILE_SECRET_12345") {
			found = true
		}
	}
	if !found {
		t.Fatalf("secret content not found in stored vectors: %+v", vectors)
	}
}
