package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
)

func sample() model.Inventory {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	return model.Inventory{
		Run: model.Run{ID: "run-test", StartedAt: now, FinishedAt: now, Demo: true, Collectors: []string{"demo"}},
		Identities: []model.Identity{{
			ID: "aws:1:iam_user:x", Platform: model.PlatformAWS, Type: "iam_user", Name: `<script>alert(1)</script>`,
			Account: "1", OwnerSource: model.OwnerSourceUnowned, Credentials: []model.Credential{{ID: "k"}},
		}},
		Findings: []model.Finding{{
			RuleID: "NHI-001", Severity: "high", IdentityID: "aws:1:iam_user:x", IdentityName: `<script>alert(1)</script>`,
			Platform: "aws", Title: "Identity has no owner", Detail: "none", Remediation: "assign owner",
		}},
	}
}

func TestWriteAllAndEscaping(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	inv := sample()
	if err := WriteAll(dir, inv); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"census.json", "identities.csv", "findings.csv", "census.sarif", "report.html"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	html, err := os.ReadFile(filepath.Join(dir, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(html, []byte("<script>alert(1)</script>")) {
		t.Fatal("HTML report must escape identity names")
	}
	if !bytes.Contains(html, []byte("&lt;script&gt;alert(1)&lt;/script&gt;")) {
		t.Fatal("expected escaped script tag in HTML")
	}
	if !bytes.Contains(html, []byte("OWASP NHI Top 10 scorecard")) {
		t.Fatal("expected OWASP scorecard section")
	}
	if !bytes.Contains(html, []byte("OIDC blast radius")) {
		t.Fatal("expected blast radius section")
	}
}

func TestSummaryAndSARIF(t *testing.T) {
	t.Parallel()
	inv := sample()
	var buf bytes.Buffer
	if err := Summary(&buf, inv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "identities: 1") {
		t.Fatalf("summary = %s", buf.String())
	}
	buf.Reset()
	if err := SARIF(&buf, inv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"version": "2.1.0"`) {
		t.Fatalf("sarif = %s", buf.String())
	}
}
