// Package gcp inventories service accounts, user-managed keys, and project IAM bindings.
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/jakekiernan/nhi-census/internal/model"
	"github.com/jakekiernan/nhi-census/internal/readonly"
)

const readOnlyScope = "https://www.googleapis.com/auth/cloud-platform.read-only"

// Collector inventories one GCP project.
type Collector struct {
	Project    string
	HTTPClient *http.Client
	IAMBase    string
	CRMBase    string
}

// Name implements collect.Collector.
func (c Collector) Name() string { return "gcp" }

// Collect implements collect.Collector.
func (c Collector) Collect(ctx context.Context) ([]model.Identity, error) {
	if c.Project == "" {
		return nil, fmt.Errorf("gcp collector: project is required")
	}
	client := c.HTTPClient
	if client == nil {
		var err error
		client, err = defaultClient(ctx)
		if err != nil {
			return nil, err
		}
	}
	iamBase := c.IAMBase
	if iamBase == "" {
		iamBase = "https://iam.googleapis.com"
	}
	crmBase := c.CRMBase
	if crmBase == "" {
		crmBase = "https://cloudresourcemanager.googleapis.com"
	}

	accounts, err := c.listServiceAccounts(ctx, client, iamBase)
	if err != nil {
		return nil, err
	}
	bindings, err := c.projectBindings(ctx, client, crmBase)
	if err != nil {
		return nil, err
	}

	var out []model.Identity
	for _, sa := range accounts {
		keys, err := c.listUserKeys(ctx, client, iamBase, sa.Email)
		if err != nil {
			return nil, err
		}
		id := model.Identity{
			Platform: model.PlatformGCP,
			NativeID: sa.Email,
			Type:     "service_account",
			Name:     sa.DisplayName,
			Account:  c.Project,
			Tags:     map[string]string{},
		}
		if id.Name == "" {
			id.Name = sa.Email
		}
		if sa.Description != "" {
			id.Tags["description"] = sa.Description
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		for _, k := range keys {
			status := model.CredentialActive
			if k.Disabled {
				status = model.CredentialInactive
			}
			cred := model.Credential{ID: k.id(), Type: model.CredServiceAccount, Status: status}
			if t, ok := parseTime(k.ValidAfterTime); ok {
				cred.Created = &t
			}
			if t, ok := parseTime(k.ValidBeforeTime); ok {
				cred.Expires = &t
			}
			id.Credentials = append(id.Credentials, cred)
		}
		roles := bindings[sa.Email]
		id.Permissions = summarizeRoles(roles)
		out = append(out, id)
	}
	return out, nil
}

type serviceAccount struct {
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
}

type saList struct {
	Accounts      []serviceAccount `json:"accounts"`
	NextPageToken string           `json:"nextPageToken"`
}

type saKey struct {
	Name            string `json:"name"`
	ValidAfterTime  string `json:"validAfterTime"`
	ValidBeforeTime string `json:"validBeforeTime"`
	KeyType         string `json:"keyType"`
	Disabled        bool   `json:"disabled"`
}

func (k saKey) id() string {
	parts := strings.Split(k.Name, "/")
	return parts[len(parts)-1]
}

type keyList struct {
	Keys []saKey `json:"keys"`
}

type iamPolicy struct {
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
}

func (c Collector) listServiceAccounts(ctx context.Context, client *http.Client, base string) ([]serviceAccount, error) {
	var all []serviceAccount
	page := ""
	for {
		u := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts", strings.TrimRight(base, "/"), url.PathEscape(c.Project))
		if page != "" {
			u += "?pageToken=" + url.QueryEscape(page)
		}
		var resp saList
		if err := getJSON(ctx, client, u, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Accounts...)
		if resp.NextPageToken == "" {
			return all, nil
		}
		page = resp.NextPageToken
	}
}

func (c Collector) listUserKeys(ctx context.Context, client *http.Client, base, email string) ([]saKey, error) {
	u := fmt.Sprintf("%s/v1/projects/%s/serviceAccounts/%s/keys?keyTypes=USER_MANAGED",
		strings.TrimRight(base, "/"), url.PathEscape(c.Project), url.PathEscape(email))
	var resp keyList
	if err := getJSON(ctx, client, u, &resp); err != nil {
		return nil, err
	}
	return resp.Keys, nil
}

func (c Collector) projectBindings(ctx context.Context, client *http.Client, base string) (map[string][]string, error) {
	u := fmt.Sprintf("%s/v1/projects/%s:getIamPolicy", strings.TrimRight(base, "/"), url.PathEscape(c.Project))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gcp getIamPolicy: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("gcp getIamPolicy: HTTP %d: %s", res.StatusCode, truncate(body))
	}
	var policy iamPolicy
	if err := json.Unmarshal(body, &policy); err != nil {
		return nil, fmt.Errorf("gcp getIamPolicy decode: %w", err)
	}
	out := map[string][]string{}
	for _, b := range policy.Bindings {
		for _, m := range b.Members {
			email, ok := strings.CutPrefix(m, "serviceAccount:")
			if !ok {
				continue
			}
			out[email] = append(out[email], b.Role)
		}
	}
	return out, nil
}

func summarizeRoles(roles []string) model.PermissionSummary {
	sum := model.PermissionSummary{Policies: roles}
	for _, r := range roles {
		switch r {
		case "roles/owner", "roles/editor", "roles/iam.securityAdmin", "roles/resourcemanager.organizationAdmin":
			sum.Admin = true
		}
		if strings.Contains(r, "*") {
			sum.Wildcard = true
		}
	}
	return sum
}

func getJSON(ctx context.Context, client *http.Client, rawURL string, dest any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("GET %s: HTTP %d: %s", rawURL, res.StatusCode, truncate(body))
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return fmt.Errorf("decode %s: %w", rawURL, err)
	}
	return nil
}

func defaultClient(ctx context.Context) (*http.Client, error) {
	creds, err := google.FindDefaultCredentials(ctx, readOnlyScope)
	if err != nil {
		return nil, fmt.Errorf("gcp credentials: %w", err)
	}
	base := readonly.GCPClient()
	return &http.Client{Transport: &oauth2.Transport{Source: creds.TokenSource, Base: base.Transport}}, nil
}

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func truncate(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
