package census

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jakekiernan/nhi-census/internal/collect"
	"github.com/jakekiernan/nhi-census/internal/collect/demo"
	"github.com/jakekiernan/nhi-census/internal/owner"
	"github.com/jakekiernan/nhi-census/internal/risk"
	"github.com/jakekiernan/nhi-census/internal/store"
)

func TestScanDemoPersistsFindings(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	mapping, err := owner.LoadMapping(filepath.Join(root, "fixtures", "demo", "owners.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "census.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	inv, err := Scan(context.Background(), db, Options{
		Collectors: []collect.Collector{demo.Collector{Path: filepath.Join(root, "fixtures", "demo", "identities.json")}},
		Resolver:   owner.NewResolver(mapping),
		Risk:       risk.DefaultConfig(demo.ClockNow),
		Demo:       true,
		Now:        demo.ClockNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Identities) == 0 || len(inv.Findings) == 0 {
		t.Fatalf("expected identities and findings, got %d / %d", len(inv.Identities), len(inv.Findings))
	}
	loaded, err := db.LoadInventory(context.Background(), inv.Run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Identities) != len(inv.Identities) {
		t.Fatalf("loaded %d identities, want %d", len(loaded.Identities), len(inv.Identities))
	}
}
