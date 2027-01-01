package cli

import (
	"bytes"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDiffDemoRuns(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	fixture := filepath.Join(root, "fixtures", "demo", "identities.json")
	owners := filepath.Join(root, "fixtures", "demo", "owners.yaml")
	out1 := t.TempDir()
	out2 := t.TempDir()

	for _, out := range []string{out1, out2} {
		cmd := NewRoot()
		cmd.SetArgs([]string{"scan", "--demo", "--fixture", fixture, "--owners", owners, "--out-dir", out, "--db", filepath.Join(out, "census.db")})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
	}

	cmd := NewRoot()
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"diff", "--from", filepath.Join(out1, "census.db"), "--to", filepath.Join(out2, "census.db")})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("added identities: 0")) {
		t.Fatalf("diff = %s", buf.String())
	}
}
