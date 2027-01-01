package ingest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jakekiernan/nhi-census/internal/model"
	"github.com/jakekiernan/nhi-census/internal/risk"
)

func TestParseDemoFixture(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "fixtures", "demo", "actiontrust.sarif")
	got, err := LoadActiontrustSARIF(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("findings = %d", len(got))
	}
	if got[0].RuleID != "AT003" || got[0].RoleARN == "" || got[0].PermissionClass != "admin" {
		t.Fatalf("first = %+v", got[0])
	}
}

func TestRejectOtherDriver(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"other"}},"results":[]}]}`)
	if _, err := ParseActiontrustSARIF(raw); err == nil {
		t.Fatal("expected driver error")
	}
}

func TestFoldAndBlastRadius(t *testing.T) {
	t.Parallel()
	ids := []model.Identity{{
		ID: "aws:1:iam_role:arn:aws:iam::111122223333:role/payments-deploy", Platform: model.PlatformAWS,
		NativeID: "arn:aws:iam::111122223333:role/payments-deploy", Name: "payments-deploy",
		Permissions: model.PermissionSummary{Admin: true},
	}}
	imported := []ActiontrustFinding{{
		RuleID: "AT003", Level: "error", Message: "broad sub",
		RoleARN:  "arn:aws:iam::111122223333:role/payments-deploy",
		Workflow: ".github/workflows/release.yml", Job: "deploy", PermissionClass: "admin",
	}}
	findings := FoldNHI007(ids, imported)
	if len(findings) != 1 || findings[0].RuleID != risk.RuleOIDCUnconstrained {
		t.Fatalf("findings = %+v", findings)
	}
	if findings[0].IdentityName != "payments-deploy" || findings[0].Source != model.FindingSourceActiontrust {
		t.Fatalf("folded = %+v", findings[0])
	}
	rows := BlastRadius(ids, findings)
	if len(rows) != 1 || rows[0].PermissionClass != "admin" {
		t.Fatalf("blast = %+v", rows)
	}
}

func TestLoadMissingSARIF(t *testing.T) {
	t.Parallel()
	_, err := LoadActiontrustSARIF(filepath.Join(t.TempDir(), "missing.sarif"))
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestLoadEmptyPath(t *testing.T) {
	t.Parallel()
	got, err := LoadActiontrustSARIF("")
	if err != nil || got != nil {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestParseARNFromMessage(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"actiontrust"}},"results":[{"ruleId":"AT003","level":"error","message":{"text":"broad sub on arn:aws:iam::111122223333:role/payments-deploy"}}]}]}`)
	got, err := ParseActiontrustSARIF(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].RoleARN != "arn:aws:iam::111122223333:role/payments-deploy" {
		t.Fatalf("got %+v", got)
	}
}

func TestRejectOversize(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "big.sarif")
	if err := os.WriteFile(path, make([]byte, maxSARIFBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadActiontrustSARIF(path); err == nil {
		t.Fatal("expected size error")
	}
}
