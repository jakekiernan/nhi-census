package census

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jakekiernan/nhi-census/internal/collect"
	"github.com/jakekiernan/nhi-census/internal/collect/demo"
	"github.com/jakekiernan/nhi-census/internal/model"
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
	leavers, err := owner.LoadLeavers(filepath.Join(root, "fixtures", "demo", "leavers.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "census.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := risk.DefaultConfig(demo.ClockNow)
	cfg.Leavers = leavers.Keys()
	inv, err := Scan(context.Background(), db, Options{
		Collectors:       []collect.Collector{demo.Collector{Path: filepath.Join(root, "fixtures", "demo", "identities.json")}},
		Resolver:         owner.NewResolver(mapping),
		Risk:             cfg,
		ActiontrustSARIF: filepath.Join(root, "fixtures", "demo", "actiontrust.sarif"),
		Demo:             true,
		Now:              demo.ClockNow,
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
	if !hasRule(loaded.Findings, risk.RuleLeaverOwner) || !hasRule(loaded.Findings, risk.RuleHumanUse) {
		t.Fatalf("missing new rules in %+v", loaded.Findings)
	}
	imported := 0
	for _, f := range loaded.Findings {
		if f.Source == model.FindingSourceActiontrust && f.RuleID == risk.RuleOIDCUnconstrained {
			imported++
		}
	}
	if imported != 3 {
		t.Fatalf("imported actiontrust findings = %d", imported)
	}
}

func hasRule(findings []model.Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}
