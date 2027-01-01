package demo

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCollectFixture(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "..", "fixtures", "demo", "identities.json")
	ids, err := Collector{Path: path}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) < 10 {
		t.Fatalf("expected a rich fixture, got %d", len(ids))
	}
	for _, id := range ids {
		if id.ID == "" || id.Name == "" || id.Platform == "" {
			t.Fatalf("incomplete identity: %+v", id)
		}
	}
}

func TestCollectMissingFile(t *testing.T) {
	t.Parallel()
	_, err := Collector{Path: filepath.Join(t.TempDir(), "missing.json")}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}
