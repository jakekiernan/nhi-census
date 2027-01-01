// Package aws inventories IAM users, access keys, roles, and trust policies.
// Every remote call is a documented read; mutating IAM actions are refused.
package aws

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
)

// Collector implements collect.Collector for one AWS account.
type Collector struct {
	Client Client
}

// Name implements collect.Collector.
func (c Collector) Name() string { return "aws" }

// Collect implements collect.Collector.
func (c Collector) Collect(ctx context.Context) ([]model.Identity, error) {
	if c.Client == nil {
		return nil, fmt.Errorf("aws collector: client is required")
	}
	account, err := c.Client.AccountID(ctx)
	if err != nil {
		return nil, err
	}
	users, err := c.Client.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	roles, err := c.Client.ListRoles(ctx)
	if err != nil {
		return nil, err
	}

	var out []model.Identity
	for _, u := range users {
		id, err := c.userIdentity(ctx, account, u)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	for _, r := range roles {
		id, err := c.roleIdentity(ctx, account, r)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func (c Collector) userIdentity(ctx context.Context, account string, u User) (model.Identity, error) {
	keys, err := c.Client.ListAccessKeys(ctx, u.Name)
	if err != nil {
		return model.Identity{}, err
	}
	policies, err := c.Client.UserPolicies(ctx, u.Name)
	if err != nil {
		return model.Identity{}, err
	}
	creator, _ := c.Client.Creator(ctx, u.Name)

	id := model.Identity{
		Platform: model.PlatformAWS,
		NativeID: u.ARN,
		Type:     "iam_user",
		Name:     u.Name,
		Account:  account,
		Tags:     cloneTags(u.Tags),
		Creator:  creator,
	}
	if !u.Created.IsZero() {
		t := u.Created.UTC()
		id.Created = &t
	}
	id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)

	var lastUsed *time.Time
	for _, k := range keys {
		cred := model.Credential{
			ID:     k.ID,
			Type:   model.CredAccessKey,
			Status: normalizeStatus(k.Status),
		}
		if !k.Created.IsZero() {
			t := k.Created.UTC()
			cred.Created = &t
		}
		if k.LastUsed != nil {
			t := k.LastUsed.UTC()
			cred.LastUsed = &t
			if lastUsed == nil || t.After(*lastUsed) {
				lastUsed = &t
			}
		}
		id.Credentials = append(id.Credentials, cred)
	}
	id.LastUsed = lastUsed
	id.Permissions = summarizePolicies(policies)
	return id, nil
}

func (c Collector) roleIdentity(ctx context.Context, account string, r Role) (model.Identity, error) {
	policies, err := c.Client.RolePolicies(ctx, r.Name)
	if err != nil {
		return model.Identity{}, err
	}
	creator, _ := c.Client.Creator(ctx, r.Name)
	id := model.Identity{
		Platform: model.PlatformAWS,
		NativeID: r.ARN,
		Type:     "iam_role",
		Name:     r.Name,
		Account:  account,
		Tags:     cloneTags(r.Tags),
		Creator:  creator,
		LastUsed: r.LastUsed,
	}
	if !r.Created.IsZero() {
		t := r.Created.UTC()
		id.Created = &t
	}
	id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
	id.Permissions = summarizePolicies(policies)
	principals, external, oidcUnconstrained := analyzeTrust(account, r.TrustPolicyJSON)
	id.Permissions.TrustPrincipals = principals
	id.Permissions.ExternalTrust = external
	id.Permissions.OIDCUnconstrained = oidcUnconstrained
	return id, nil
}

func summarizePolicies(policies []Policy) model.PermissionSummary {
	var names []string
	var docs []policyDocument
	for _, p := range policies {
		names = append(names, p.Name)
		if strings.TrimSpace(p.Document) == "" {
			continue
		}
		doc, err := decodePolicy(p.Document)
		if err != nil {
			continue
		}
		docs = append(docs, doc)
	}
	admin, wildcard := analyzePermissions(names, docs)
	return model.PermissionSummary{Admin: admin, Wildcard: wildcard, Policies: names}
}

func normalizeStatus(s string) string {
	if strings.EqualFold(s, "Active") {
		return model.CredentialActive
	}
	return model.CredentialInactive
}

func cloneTags(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
