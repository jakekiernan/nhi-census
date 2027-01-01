package model

import "testing"

func TestMakeID(t *testing.T) {
	t.Parallel()
	got := MakeID(PlatformAWS, "111122223333", "iam_user", "arn:aws:iam::111122223333:user/ci")
	want := "aws:111122223333:iam_user:arn:aws:iam::111122223333:user/ci"
	if got != want {
		t.Fatalf("MakeID() = %q, want %q", got, want)
	}
}

func TestTagLookup(t *testing.T) {
	t.Parallel()
	id := Identity{Tags: map[string]string{"Owner": "payments", "team": "  "}}
	if got := id.TagLookup("owner", "team"); got != "payments" {
		t.Fatalf("TagLookup owner = %q", got)
	}
	if got := id.TagLookup("missing"); got != "" {
		t.Fatalf("TagLookup missing = %q", got)
	}
}

func TestActiveCredentials(t *testing.T) {
	t.Parallel()
	id := Identity{Credentials: []Credential{
		{ID: "a", Status: CredentialActive},
		{ID: "b", Status: CredentialInactive},
		{ID: "c", Status: "Active"},
	}}
	got := id.ActiveCredentials()
	if len(got) != 2 {
		t.Fatalf("active count = %d, want 2", len(got))
	}
}

func TestIsStaticCredential(t *testing.T) {
	t.Parallel()
	if !IsStaticCredential(CredAccessKey) {
		t.Fatal("access_key should be static")
	}
	if IsStaticCredential("oidc") {
		t.Fatal("oidc should not be static")
	}
}
