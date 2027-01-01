// Package github inventories GitHub Apps, deploy keys, visible PATs, and Actions OIDC trust.
package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
	"github.com/jakekiernan/nhi-census/internal/readonly"
)

// Collector inventories one GitHub organization.
type Collector struct {
	Org        string
	Token      string
	BaseURL    string
	HTTPClient *http.Client
}

// Name implements collect.Collector.
func (c Collector) Name() string { return "github" }

// Collect implements collect.Collector.
func (c Collector) Collect(ctx context.Context) ([]model.Identity, error) {
	if c.Org == "" {
		return nil, fmt.Errorf("github collector: org is required")
	}
	token := c.Token
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token == "" {
		return nil, fmt.Errorf("github collector: GITHUB_TOKEN is required")
	}
	client := c.HTTPClient
	if client == nil {
		client = readonly.Client()
	}
	base := c.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	api := &apiClient{base: strings.TrimRight(base, "/"), token: token, http: client, org: c.Org}

	var out []model.Identity
	apps, err := api.installations(ctx)
	if err != nil {
		return nil, err
	}
	out = append(out, apps...)

	repos, err := api.repos(ctx)
	if err != nil {
		return nil, err
	}
	for _, repo := range repos {
		keys, err := api.deployKeys(ctx, repo)
		if err != nil {
			return nil, err
		}
		out = append(out, keys...)
		oidc, err := api.oidc(ctx, repo)
		if err != nil {
			return nil, err
		}
		if oidc != nil {
			out = append(out, *oidc)
		}
	}

	pats, err := api.fineGrainedPATs(ctx)
	if err != nil {
		return nil, err
	}
	out = append(out, pats...)

	classic, err := api.classicPATAuthorizations(ctx)
	if err != nil {
		return nil, err
	}
	out = append(out, classic...)
	return out, nil
}

type apiClient struct {
	base  string
	token string
	org   string
	http  *http.Client
}

type installation struct {
	ID      int64  `json:"id"`
	AppSlug string `json:"app_slug"`
	AppID   int64  `json:"app_id"`
	Created string `json:"created_at"`
	Account struct {
		Login string `json:"login"`
	} `json:"account"`
	Permissions map[string]string `json:"permissions"`
}

type repo struct {
	Name     string `json:"name"`
	FullName string `json:"full_name"`
}

type deployKey struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	ReadOnly bool   `json:"read_only"`
	Created  string `json:"created_at"`
	LastUsed string `json:"last_used"`
}

type pat struct {
	ID              int64          `json:"id"`
	TokenName       string         `json:"token_name"`
	Owner           map[string]any `json:"owner"`
	Permissions     map[string]any `json:"permissions"`
	AccessGrantedAt string         `json:"access_granted_at"`
	TokenExpiresAt  string         `json:"token_expires_at"`
	TokenLastUsedAt string         `json:"token_last_used_at"`
}

type credAuth struct {
	Login          string   `json:"login"`
	CredentialID   int64    `json:"credential_id"`
	CredentialType string   `json:"credential_type"`
	AuthorizedAt   string   `json:"authorized_credential_issued_at"`
	AccessedAt     string   `json:"authorized_credential_accessed_at"`
	Scopes         []string `json:"scopes"`
	Fingerprint    string   `json:"fingerprint"`
}

type oidcSub struct {
	UseDefault       bool     `json:"use_default"`
	IncludeClaimKeys []string `json:"include_claim_keys"`
}

func (a *apiClient) installations(ctx context.Context) ([]model.Identity, error) {
	var all []installation
	next := a.base + "/orgs/" + url.PathEscape(a.org) + "/installations?per_page=100"
	for next != "" {
		body, link, status, err := a.doGetRaw(ctx, next)
		if err != nil {
			return nil, err
		}
		if status >= 300 {
			return nil, fmt.Errorf("github GET installations: HTTP %d: %s", status, truncate(body))
		}
		var wrap struct {
			Installations []installation `json:"installations"`
		}
		if err := json.Unmarshal(body, &wrap); err != nil {
			return nil, fmt.Errorf("github decode installations: %w", err)
		}
		all = append(all, wrap.Installations...)
		next = nextLink(link)
		if next != "" && !strings.HasPrefix(next, a.base) {
			return nil, fmt.Errorf("github pagination refused off-host next link")
		}
	}
	var out []model.Identity
	for _, inst := range all {
		id := model.Identity{
			Platform: model.PlatformGitHub,
			NativeID: fmt.Sprintf("app:%d", inst.ID),
			Type:     "github_app",
			Name:     inst.AppSlug,
			Account:  a.org,
			Tags:     map[string]string{},
		}
		if t, ok := parseTime(inst.Created); ok {
			id.Created = &t
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		for k, v := range inst.Permissions {
			id.Permissions.Scopes = append(id.Permissions.Scopes, k+":"+v)
			if v == "write" && (k == "administration" || k == "organization_administration") {
				id.Permissions.Admin = true
			}
		}
		out = append(out, id)
	}
	return out, nil
}

func (a *apiClient) repos(ctx context.Context) ([]repo, error) {
	var repos []repo
	if err := a.getPages(ctx, "/orgs/"+url.PathEscape(a.org)+"/repos?per_page=100", &repos); err != nil {
		return nil, err
	}
	return repos, nil
}

func (a *apiClient) deployKeys(ctx context.Context, r repo) ([]model.Identity, error) {
	var keys []deployKey
	path := "/repos/" + r.FullName + "/keys?per_page=100"
	if err := a.getPages(ctx, path, &keys); err != nil {
		return nil, err
	}
	var out []model.Identity
	for _, k := range keys {
		id := model.Identity{
			Platform: model.PlatformGitHub,
			NativeID: fmt.Sprintf("deploy-key:%s:%d", r.FullName, k.ID),
			Type:     "deploy_key",
			Name:     k.Title,
			Account:  a.org,
			Tags:     map[string]string{"repo": r.FullName},
		}
		if t, ok := parseTime(k.Created); ok {
			id.Created = &t
		}
		if t, ok := parseTime(k.LastUsed); ok {
			id.LastUsed = &t
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		cred := model.Credential{ID: fmt.Sprintf("%d", k.ID), Type: model.CredDeployKey, Status: model.CredentialActive, Created: id.Created, LastUsed: id.LastUsed}
		id.Credentials = []model.Credential{cred}
		if k.ReadOnly {
			id.Permissions.Scopes = []string{"contents:read"}
		} else {
			id.Permissions.Scopes = []string{"contents:write"}
		}
		out = append(out, id)
	}
	return out, nil
}

func (a *apiClient) oidc(ctx context.Context, r repo) (*model.Identity, error) {
	var sub oidcSub
	path := "/repos/" + r.FullName + "/actions/oidc/customization/sub"
	found, err := a.getAllowNotFound(ctx, path, &sub)
	if err != nil {
		return nil, err
	}
	if !found {
		// 404 means the customization is unknown; do not invent an unconstrained trust.
		return nil, nil
	}
	if sub.UseDefault && len(sub.IncludeClaimKeys) == 0 {
		// Default subject includes repo and ref/environment. Not unconstrained.
		return nil, nil
	}
	id := model.Identity{
		Platform: model.PlatformGitHub,
		NativeID: "oidc:" + r.FullName,
		Type:     "oidc_trust",
		Name:     r.Name + "-oidc",
		Account:  a.org,
		Tags:     map[string]string{"repo": r.FullName},
	}
	id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
	tmpl := strings.Join(sub.IncludeClaimKeys, ",")
	id.Permissions.OIDCSubjectTemplate = tmpl
	hasRepo := containsFold(sub.IncludeClaimKeys, "repo") || sub.UseDefault
	hasRef := containsFold(sub.IncludeClaimKeys, "ref") || containsFold(sub.IncludeClaimKeys, "environment") || sub.UseDefault
	id.Permissions.OIDCUnconstrained = !hasRepo || !hasRef
	return &id, nil
}

func (a *apiClient) fineGrainedPATs(ctx context.Context) ([]model.Identity, error) {
	var tokens []pat
	err := a.getPagesAllowNotFound(ctx, "/orgs/"+url.PathEscape(a.org)+"/personal-access-tokens?per_page=100", &tokens)
	if err != nil {
		return nil, err
	}
	var out []model.Identity
	for _, tok := range tokens {
		id := model.Identity{
			Platform: model.PlatformGitHub,
			NativeID: fmt.Sprintf("pat:fine:%d", tok.ID),
			Type:     "pat",
			Name:     tok.TokenName,
			Account:  a.org,
			Tags:     map[string]string{},
		}
		if t, ok := parseTime(tok.AccessGrantedAt); ok {
			id.Created = &t
		}
		if t, ok := parseTime(tok.TokenLastUsedAt); ok {
			id.LastUsed = &t
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		cred := model.Credential{ID: fmt.Sprintf("%d", tok.ID), Type: model.CredPAT, Status: model.CredentialActive, Created: id.Created, LastUsed: id.LastUsed}
		if t, ok := parseTime(tok.TokenExpiresAt); ok {
			cred.Expires = &t
		}
		id.Credentials = []model.Credential{cred}
		out = append(out, id)
	}
	return out, nil
}

func (a *apiClient) classicPATAuthorizations(ctx context.Context) ([]model.Identity, error) {
	var auths []credAuth
	// Available on SAML SSO organizations. 404 means the API is not visible; skip.
	err := a.getPagesAllowNotFound(ctx, "/orgs/"+url.PathEscape(a.org)+"/credential-authorizations?per_page=100", &auths)
	if err != nil {
		return nil, err
	}
	var out []model.Identity
	for _, auth := range auths {
		if !strings.Contains(strings.ToLower(auth.CredentialType), "personal access token") && auth.CredentialType != "classic_pat" {
			continue
		}
		id := model.Identity{
			Platform: model.PlatformGitHub,
			NativeID: fmt.Sprintf("pat:classic:%d", auth.CredentialID),
			Type:     "pat",
			Name:     auth.Login + "-classic-pat",
			Account:  a.org,
			Creator:  auth.Login,
			Tags:     map[string]string{},
		}
		if t, ok := parseTime(auth.AuthorizedAt); ok {
			id.Created = &t
		}
		if t, ok := parseTime(auth.AccessedAt); ok {
			id.LastUsed = &t
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		id.Credentials = []model.Credential{{
			ID: fmt.Sprintf("%d", auth.CredentialID), Type: model.CredPAT, Status: model.CredentialActive, Created: id.Created, LastUsed: id.LastUsed,
		}}
		id.Permissions.Scopes = auth.Scopes
		out = append(out, id)
	}
	return out, nil
}

func (a *apiClient) getAllowNotFound(ctx context.Context, path string, dest any) (bool, error) {
	return a.doGet(ctx, path, dest, true)
}

func (a *apiClient) getPages(ctx context.Context, path string, dest any) error {
	return a.doGetPages(ctx, path, dest, false)
}

func (a *apiClient) getPagesAllowNotFound(ctx context.Context, path string, dest any) error {
	return a.doGetPages(ctx, path, dest, true)
}

func (a *apiClient) doGetPages(ctx context.Context, path string, dest any, allowNotFound bool) error {
	next := a.base + path
	first := true
	for next != "" {
		body, link, status, err := a.doGetRaw(ctx, next)
		if err != nil {
			return err
		}
		if status == http.StatusNotFound && allowNotFound && first {
			return nil
		}
		if status >= 300 {
			return fmt.Errorf("github GET %s: HTTP %d: %s", path, status, truncate(body))
		}
		if len(body) > 0 {
			var page []json.RawMessage
			if err := json.Unmarshal(body, &page); err != nil {
				return fmt.Errorf("github decode page %s: %w", path, err)
			}
			if err := appendJSONArray(dest, page); err != nil {
				return err
			}
		}
		next = nextLink(link)
		if next != "" && !strings.HasPrefix(next, a.base) {
			return fmt.Errorf("github pagination refused off-host next link")
		}
		first = false
	}
	return nil
}

func appendJSONArray(dest any, page []json.RawMessage) error {
	existing, err := json.Marshal(dest)
	if err != nil {
		return err
	}
	var cur []json.RawMessage
	if string(existing) != "null" {
		if err := json.Unmarshal(existing, &cur); err != nil {
			return err
		}
	}
	cur = append(cur, page...)
	out, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, dest)
}

func nextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start := strings.Index(part, "<")
		end := strings.Index(part, ">")
		if start >= 0 && end > start {
			return part[start+1 : end]
		}
	}
	return ""
}

func (a *apiClient) doGet(ctx context.Context, path string, dest any, allowNotFound bool) (bool, error) {
	body, _, status, err := a.doGetRaw(ctx, a.base+path)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound && allowNotFound {
		return false, nil
	}
	if status >= 300 {
		return false, fmt.Errorf("github GET %s: HTTP %d: %s", path, status, truncate(body))
	}
	if len(body) == 0 {
		return true, nil
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return false, fmt.Errorf("github decode %s: %w", path, err)
	}
	return true, nil
}

func (a *apiClient) doGetRaw(ctx context.Context, rawURL string) ([]byte, string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := a.http.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, "", 0, err
	}
	return body, res.Header.Get("Link"), res.StatusCode, nil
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

func containsFold(items []string, want string) bool {
	for _, item := range items {
		if strings.EqualFold(item, want) {
			return true
		}
	}
	return false
}

func truncate(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
