package aws

import (
	"context"
	"testing"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
	"github.com/jakekiernan/nhi-census/internal/risk"
)

type fakeClient struct {
	account  string
	users    []User
	keys     map[string][]AccessKey
	roles    []Role
	userPol  map[string][]Policy
	rolePol  map[string][]Policy
	creators map[string]string
}

func (f fakeClient) AccountID(context.Context) (string, error) { return f.account, nil }
func (f fakeClient) ListUsers(context.Context) ([]User, error) { return f.users, nil }
func (f fakeClient) ListAccessKeys(_ context.Context, user string) ([]AccessKey, error) {
	return f.keys[user], nil
}
func (f fakeClient) ListRoles(context.Context) ([]Role, error) { return f.roles, nil }
func (f fakeClient) UserPolicies(_ context.Context, user string) ([]Policy, error) {
	return f.userPol[user], nil
}
func (f fakeClient) RolePolicies(_ context.Context, role string) ([]Policy, error) {
	return f.rolePol[role], nil
}
func (f fakeClient) Creator(_ context.Context, name string) (string, error) {
	return f.creators[name], nil
}

func TestCollectUsersAndRoles(t *testing.T) {
	t.Parallel()
	created := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	used := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	client := fakeClient{
		account: "111122223333",
		users: []User{{
			Name: "dual-key-bot", ARN: "arn:aws:iam::111122223333:user/dual-key-bot", Created: created,
			Tags: map[string]string{"owner": "data-eng"},
		}},
		keys: map[string][]AccessKey{
			"dual-key-bot": {
				{ID: "AKIA1", Status: "Active", Created: created, LastUsed: &used},
				{ID: "AKIA2", Status: "Active", Created: created.Add(24 * time.Hour)},
			},
		},
		userPol: map[string][]Policy{
			"dual-key-bot": {{Name: "S3Star", Document: `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`}},
		},
		roles: []Role{
			{
				Name: "vendor", ARN: "arn:aws:iam::111122223333:role/vendor", Created: created,
				TrustPolicyJSON: `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}]}`,
			},
			{
				Name: "gha-open", ARN: "arn:aws:iam::111122223333:role/gha-open", Created: created,
				TrustPolicyJSON: `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`,
			},
			{
				Name: "gha-locked", ARN: "arn:aws:iam::111122223333:role/gha-locked", Created: created,
				TrustPolicyJSON: `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:examplecorp/payments:ref:refs/heads/main"}}}]}`,
			},
			{
				Name: "admin", ARN: "arn:aws:iam::111122223333:role/admin", Created: created,
				TrustPolicyJSON: `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}`,
			},
		},
		rolePol: map[string][]Policy{
			"admin": {{Name: "AdministratorAccess", Document: `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`}},
		},
		creators: map[string]string{"vendor": "alice"},
	}

	ids, err := Collector{Client: client}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 5 {
		t.Fatalf("got %d identities", len(ids))
	}

	byName := map[string]model.Identity{}
	for _, id := range ids {
		byName[id.Name] = id
	}
	if len(byName["dual-key-bot"].ActiveCredentials()) != 2 {
		t.Fatal("expected two active keys")
	}
	if !byName["dual-key-bot"].Permissions.Wildcard {
		t.Fatal("expected wildcard on s3:*")
	}
	if !byName["vendor"].Permissions.ExternalTrust {
		t.Fatal("expected external trust")
	}
	if byName["vendor"].Creator != "alice" {
		t.Fatalf("creator = %q", byName["vendor"].Creator)
	}
	if !byName["gha-open"].Permissions.OIDCUnconstrained {
		t.Fatal("expected unconstrained GitHub OIDC")
	}
	if byName["gha-locked"].Permissions.OIDCUnconstrained {
		t.Fatal("constrained GitHub OIDC should not flag")
	}
	if !byName["admin"].Permissions.Admin {
		t.Fatal("expected admin")
	}

	findings := risk.Evaluate(ids, risk.DefaultConfig(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)))
	want := []string{risk.RuleMultipleActiveKey, risk.RuleAdminWildcard, risk.RuleExternalTrust, risk.RuleOIDCUnconstrained, risk.RuleLongLivedStatic}
	for _, rule := range want {
		if !hasRule(findings, rule) {
			t.Errorf("missing rule %s", rule)
		}
	}
}

func TestCollectRequiresClient(t *testing.T) {
	t.Parallel()
	_, err := Collector{}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestDecodePolicyDocument(t *testing.T) {
	t.Parallel()
	raw := "%7B%22Statement%22%3A%5B%5D%7D"
	if got := DecodePolicyDocument(raw); got != `{"Statement":[]}` {
		t.Fatalf("decoded = %s", got)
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
