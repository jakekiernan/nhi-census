package risk

import (
	"testing"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
)

func ptr(t time.Time) *time.Time { return &t }

func TestEvaluateRules(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig(now)
	old := now.Add(-120 * 24 * time.Hour)
	recent := now.Add(-10 * 24 * time.Hour)

	base := model.Identity{
		ID:          "aws:1:iam_user:ok",
		Platform:    model.PlatformAWS,
		Name:        "ok",
		Owner:       "payments",
		OwnerSource: model.OwnerSourceTag,
		Created:     ptr(recent),
		LastUsed:    ptr(recent),
		Credentials: []model.Credential{{
			ID: "AKIAOK", Type: model.CredAccessKey, Status: model.CredentialActive, Created: ptr(recent), LastUsed: ptr(recent),
		}},
	}

	tests := []struct {
		name    string
		mutate  func(*model.Identity)
		want    string
		wantNot string
	}{
		{name: "clean identity has no findings", mutate: func(*model.Identity) {}, wantNot: RuleNoOwner},
		{name: "unowned", mutate: func(id *model.Identity) { id.Owner = ""; id.OwnerSource = model.OwnerSourceUnowned }, want: RuleNoOwner},
		{name: "stale last used", mutate: func(id *model.Identity) { id.LastUsed = ptr(old) }, want: RuleStale},
		{name: "recently used is not stale", mutate: func(id *model.Identity) { id.LastUsed = ptr(recent) }, wantNot: RuleStale},
		{name: "long lived key", mutate: func(id *model.Identity) { id.Credentials[0].Created = ptr(old) }, want: RuleLongLivedStatic},
		{name: "young key is not long lived", mutate: func(id *model.Identity) { id.Credentials[0].Created = ptr(recent) }, wantNot: RuleLongLivedStatic},
		{name: "admin", mutate: func(id *model.Identity) { id.Permissions.Admin = true }, want: RuleAdminWildcard},
		{name: "wildcard", mutate: func(id *model.Identity) { id.Permissions.Wildcard = true }, want: RuleAdminWildcard},
		{name: "two active keys", mutate: func(id *model.Identity) {
			id.Credentials = append(id.Credentials, model.Credential{ID: "AKIA2", Type: model.CredAccessKey, Status: model.CredentialActive, Created: ptr(recent)})
		}, want: RuleMultipleActiveKey},
		{name: "inactive second key ignored", mutate: func(id *model.Identity) {
			id.Credentials = append(id.Credentials, model.Credential{ID: "AKIA2", Type: model.CredAccessKey, Status: model.CredentialInactive, Created: ptr(recent)})
		}, wantNot: RuleMultipleActiveKey},
		{name: "external trust", mutate: func(id *model.Identity) { id.Permissions.ExternalTrust = true }, want: RuleExternalTrust},
		{name: "oidc unconstrained", mutate: func(id *model.Identity) { id.Permissions.OIDCUnconstrained = true }, want: RuleOIDCUnconstrained},
		{name: "human use tag", mutate: func(id *model.Identity) { id.Tags = map[string]string{"human_use": "true"} }, want: RuleHumanUse},
		{name: "no human use tag", mutate: func(*model.Identity) {}, wantNot: RuleHumanUse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id := base
			id.Credentials = append([]model.Credential{}, base.Credentials...)
			tt.mutate(&id)
			got := Evaluate([]model.Identity{id}, cfg)
			if tt.want != "" && !hasRule(got, tt.want) {
				t.Fatalf("expected rule %s in %+v", tt.want, got)
			}
			if tt.wantNot != "" && hasRule(got, tt.wantNot) {
				t.Fatalf("did not expect rule %s in %+v", tt.wantNot, got)
			}
		})
	}
}

func TestLeaverOwner(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	cfg := DefaultConfig(now)
	cfg.Leavers = []string{"jordan.lee@examplecorp.com", "jordan.lee"}
	id := model.Identity{
		ID: "x", Name: "pat", Owner: "jordan.lee@examplecorp.com", OwnerSource: model.OwnerSourceAudit,
		Created: ptr(now), LastUsed: ptr(now),
	}
	got := Evaluate([]model.Identity{id}, cfg)
	if !hasRule(got, RuleLeaverOwner) {
		t.Fatalf("expected leaver finding, got %+v", got)
	}
	id.Owner = "payments"
	got = Evaluate([]model.Identity{id}, cfg)
	if hasRule(got, RuleLeaverOwner) {
		t.Fatalf("did not expect leaver finding, got %+v", got)
	}
}

func TestStaleNeverUsed(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	created := now.Add(-100 * 24 * time.Hour)
	id := model.Identity{
		ID: "x", Name: "never", Owner: "a", OwnerSource: model.OwnerSourceTag,
		Created: ptr(created),
	}
	got := Evaluate([]model.Identity{id}, DefaultConfig(now))
	if !hasRule(got, RuleStale) {
		t.Fatalf("expected stale finding, got %+v", got)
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
