package diff

import (
	"bytes"
	"testing"

	"github.com/jakekiernan/nhi-census/internal/model"
)

func TestCompareNewRisky(t *testing.T) {
	t.Parallel()
	prev := model.Inventory{
		Identities: []model.Identity{{ID: "a", Name: "old"}},
		Findings:   []model.Finding{{RuleID: "NHI-001", IdentityID: "a", IdentityName: "old"}},
	}
	next := model.Inventory{
		Identities: []model.Identity{
			{ID: "a", Name: "old"},
			{ID: "b", Name: "new-bot", Platform: model.PlatformAWS},
		},
		Findings: []model.Finding{
			{RuleID: "NHI-001", IdentityID: "a", IdentityName: "old"},
			{RuleID: "NHI-004", IdentityID: "b", IdentityName: "new-bot", Severity: "critical", Title: "admin"},
		},
	}
	got := Compare(prev, next)
	if len(got.AddedIdentities) != 1 || got.AddedIdentities[0].ID != "b" {
		t.Fatalf("added = %+v", got.AddedIdentities)
	}
	if len(got.NewRisky) != 1 || got.NewRisky[0].ID != "b" {
		t.Fatalf("new risky = %+v", got.NewRisky)
	}
	var buf bytes.Buffer
	if err := Write(&buf, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("new-bot")) {
		t.Fatalf("output = %s", buf.String())
	}
}

func TestCompareNoChange(t *testing.T) {
	t.Parallel()
	inv := model.Inventory{Identities: []model.Identity{{ID: "a"}}}
	got := Compare(inv, inv)
	if len(got.AddedIdentities)+len(got.RemovedIdentities)+len(got.NewRisky) != 0 {
		t.Fatalf("expected empty diff, got %+v", got)
	}
}
