package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
)

func TestSaveAndLoadInventory(t *testing.T) {
	t.Parallel()
	db, err := Open(filepath.Join(t.TempDir(), "census.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	inv := model.Inventory{
		Run: model.Run{
			ID:         "run-1",
			StartedAt:  created,
			FinishedAt: created.Add(time.Minute),
			Demo:       true,
			Collectors: []string{"demo"},
		},
		Identities: []model.Identity{{
			ID:          "aws:1:iam_user:ci",
			Platform:    model.PlatformAWS,
			NativeID:    "ci",
			Type:        "iam_user",
			Name:        "ci",
			Account:     "1",
			Created:     &created,
			Owner:       "payments",
			OwnerSource: model.OwnerSourceTag,
			Tags:        map[string]string{"owner": "payments"},
			Credentials: []model.Credential{{ID: "AKIA1", Type: model.CredAccessKey, Status: model.CredentialActive, Created: &created}},
			Permissions: model.PermissionSummary{Policies: []string{"ReadOnly"}},
		}},
		Findings: []model.Finding{{
			RuleID: "NHI-003", Severity: "high", IdentityID: "aws:1:iam_user:ci", IdentityName: "ci", Platform: "aws",
			Title: "long lived", Detail: "old", Remediation: "rotate",
			OWASP: "NHI7", Source: model.FindingSourceCensus,
		}},
	}
	ctx := context.Background()
	if err := db.SaveInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoadInventory(ctx, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Run.ID != "run-1" || !got.Run.Demo {
		t.Fatalf("run = %+v", got.Run)
	}
	if len(got.Identities) != 1 || got.Identities[0].Owner != "payments" {
		t.Fatalf("identities = %+v", got.Identities)
	}
	if len(got.Identities[0].Credentials) != 1 {
		t.Fatalf("credentials = %+v", got.Identities[0].Credentials)
	}
	if len(got.Findings) != 1 || got.Findings[0].RuleID != "NHI-003" || got.Findings[0].OWASP != "NHI7" {
		t.Fatalf("findings = %+v", got.Findings)
	}

	latest, err := db.LoadInventory(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Run.ID != "run-1" {
		t.Fatalf("latest = %s", latest.Run.ID)
	}
}

func TestLatestRunSameStartedAt(t *testing.T) {
	t.Parallel()
	db, err := Open(filepath.Join(t.TempDir(), "census.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	started := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	for _, id := range []string{"run-a", "run-b"} {
		inv := model.Inventory{
			Run: model.Run{ID: id, StartedAt: started, FinishedAt: started, Demo: true, Collectors: []string{"demo"}},
		}
		if err := db.SaveInventory(ctx, inv); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := db.LoadInventory(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Run.ID != "run-b" {
		t.Fatalf("latest = %s, want run-b", latest.Run.ID)
	}
}

func TestLoadMissingRun(t *testing.T) {
	t.Parallel()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.LoadInventory(context.Background(), "nope")
	if err == nil {
		t.Fatal("expected error")
	}
}
