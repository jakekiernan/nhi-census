package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestScanDemo(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	fixture := filepath.Join(root, "fixtures", "demo", "identities.json")
	owners := filepath.Join(root, "fixtures", "demo", "owners.yaml")
	out := t.TempDir()

	cmd := NewRoot()
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"scan", "--demo", "--fixture", fixture, "--owners", owners, "--out-dir", out, "--db", filepath.Join(out, "census.db")})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan: %v\n%s", err, buf.String())
	}
	for _, name := range []string{"census.json", "identities.csv", "findings.csv", "census.sarif", "report.html", "census.db"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	if !bytes.Contains(buf.Bytes(), []byte("identities:")) {
		t.Fatalf("summary missing: %s", buf.String())
	}
	html, err := os.ReadFile(filepath.Join(out, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NHI-008", "NHI-009", "OWASP NHI Top 10 scorecard", "OIDC blast radius", "AT003"} {
		if !bytes.Contains(html, []byte(want)) {
			t.Fatalf("html missing %s", want)
		}
	}
	csv, err := os.ReadFile(filepath.Join(out, "findings.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(csv, []byte("NHI-008")) || !bytes.Contains(csv, []byte("actiontrust")) {
		t.Fatalf("findings.csv = %s", csv)
	}

	cmd = NewRoot()
	buf.Reset()
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"report", "--db", filepath.Join(out, "census.db"), "--out-dir", out})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("report: %v\n%s", err, buf.String())
	}
}

func TestScanRequiresDemoOrCollectors(t *testing.T) {
	cmd := NewRoot()
	cmd.SetArgs([]string{"scan"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error without --demo or --collectors")
	}
}

func TestScanRejectsUnknownCollector(t *testing.T) {
	cmd := NewRoot()
	cmd.SetArgs([]string{"scan", "--collectors", "not-a-cloud", "--out-dir", t.TempDir()})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for unknown collector")
	}
}

func TestScanRejectsDemoAndCollectorsTogether(t *testing.T) {
	cmd := NewRoot()
	cmd.SetArgs([]string{"scan", "--demo", "--collectors", "aws"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error when --demo and --collectors are combined")
	}
}

func TestVersion(t *testing.T) {
	cmd := NewRoot()
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("empty version")
	}
}
