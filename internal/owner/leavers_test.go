package owner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadLeavers(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "leavers.yaml")
	if err := os.WriteFile(path, []byte("leavers:\n  - id: jordan.lee@examplecorp.com\n    name: Jordan Lee\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := LoadLeavers(path)
	if err != nil {
		t.Fatal(err)
	}
	keys := feed.Keys()
	want := map[string]bool{"jordan.lee@examplecorp.com": false, "jordan lee": false, "jordan.lee": false}
	for _, k := range keys {
		if _, ok := want[k]; ok {
			want[k] = true
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("missing key %s in %v", k, keys)
		}
	}
}

func TestLoadLeaversEmptyPath(t *testing.T) {
	t.Parallel()
	feed, err := LoadLeavers("")
	if err != nil {
		t.Fatal(err)
	}
	if len(feed.Leavers) != 0 {
		t.Fatalf("feed = %+v", feed)
	}
}

func TestLoadLeaversMissingFile(t *testing.T) {
	t.Parallel()
	_, err := LoadLeavers(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("expected error")
	}
}
