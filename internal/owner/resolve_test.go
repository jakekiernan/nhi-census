package owner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jakekiernan/nhi-census/internal/model"
)

func TestResolvePriority(t *testing.T) {
	t.Parallel()
	r := NewResolver(Mapping{
		TagKeys: DefaultTagKeys,
		Identities: []IdentityRule{
			{Platform: "aws", NativeID: "user/mapped", Owner: "from-mapping"},
		},
	})

	tests := []struct {
		name       string
		id         model.Identity
		wantOwner  string
		wantSource string
	}{
		{
			name: "tag beats mapping and audit",
			id: model.Identity{
				Platform: model.PlatformAWS,
				NativeID: "user/mapped",
				Tags:     map[string]string{"owner": "from-tag"},
				Creator:  "from-audit",
			},
			wantOwner:  "from-tag",
			wantSource: model.OwnerSourceTag,
		},
		{
			name: "mapping beats audit",
			id: model.Identity{
				Platform: model.PlatformAWS,
				NativeID: "user/mapped",
				Creator:  "from-audit",
			},
			wantOwner:  "from-mapping",
			wantSource: model.OwnerSourceMapping,
		},
		{
			name: "audit creator when no tag or mapping",
			id: model.Identity{
				Platform: model.PlatformAWS,
				NativeID: "user/other",
				Creator:  "alice@examplecorp.com",
			},
			wantOwner:  "alice@examplecorp.com",
			wantSource: model.OwnerSourceAudit,
		},
		{
			name: "unowned when nothing matches",
			id: model.Identity{
				Platform: model.PlatformAWS,
				NativeID: "user/orphan",
			},
			wantOwner:  "",
			wantSource: model.OwnerSourceUnowned,
		},
		{
			name: "team tag counts as owner",
			id: model.Identity{
				Tags: map[string]string{"team": "platform"},
			},
			wantOwner:  "platform",
			wantSource: model.OwnerSourceTag,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := r.Resolve(tt.id)
			if got.Owner != tt.wantOwner || got.OwnerSource != tt.wantSource {
				t.Fatalf("got owner=%q source=%q, want owner=%q source=%q", got.Owner, got.OwnerSource, tt.wantOwner, tt.wantSource)
			}
		})
	}
}

func TestLoadMapping(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "owners.yaml")
	content := []byte("identities:\n  - platform: github\n    name: release-bot\n    owner: release-eng\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := LoadMapping(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Identities) != 1 || m.Identities[0].Owner != "release-eng" {
		t.Fatalf("unexpected mapping: %+v", m)
	}
	r := NewResolver(m)
	got := r.Resolve(model.Identity{Platform: model.PlatformGitHub, Name: "release-bot"})
	if got.Owner != "release-eng" || got.OwnerSource != model.OwnerSourceMapping {
		t.Fatalf("got %+v", got)
	}
}

func TestLoadMappingMissingFile(t *testing.T) {
	t.Parallel()
	_, err := LoadMapping(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("expected error for missing mapping file")
	}
}

func TestEmptyPathUsesDefaults(t *testing.T) {
	t.Parallel()
	m, err := LoadMapping("")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.TagKeys) == 0 {
		t.Fatal("expected default tag keys")
	}
}
