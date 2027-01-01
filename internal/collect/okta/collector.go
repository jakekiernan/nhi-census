// Package okta inventories API tokens and OAuth service apps.
package okta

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

// Collector inventories one Okta org.
type Collector struct {
	OrgURL     string
	Token      string
	HTTPClient *http.Client
}

// Name implements collect.Collector.
func (c Collector) Name() string { return "okta" }

// Collect implements collect.Collector.
func (c Collector) Collect(ctx context.Context) ([]model.Identity, error) {
	org := strings.TrimRight(c.OrgURL, "/")
	if org == "" {
		org = strings.TrimRight(os.Getenv("OKTA_ORG_URL"), "/")
	}
	if org == "" {
		return nil, fmt.Errorf("okta collector: --okta-org or OKTA_ORG_URL is required")
	}
	token := c.Token
	if token == "" {
		token = os.Getenv("OKTA_API_TOKEN")
	}
	if token == "" {
		return nil, fmt.Errorf("okta collector: OKTA_API_TOKEN is required")
	}
	client := c.HTTPClient
	if client == nil {
		client = readonly.Client()
	}
	api := &apiClient{base: org, token: token, http: client}

	tokens, err := api.apiTokens(ctx)
	if err != nil {
		return nil, err
	}
	apps, err := api.serviceApps(ctx)
	if err != nil {
		return nil, err
	}
	return append(tokens, apps...), nil
}

type apiClient struct {
	base  string
	token string
	http  *http.Client
}

type apiToken struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	UserID      string `json:"userId"`
	ClientName  string `json:"clientName"`
	Created     string `json:"created"`
	ExpiresAt   string `json:"expiresAt"`
	LastUpdated string `json:"lastUpdated"`
}

type app struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Label       string `json:"label"`
	Status      string `json:"status"`
	Created     string `json:"created"`
	LastUpdated string `json:"lastUpdated"`
	SignOnMode  string `json:"signOnMode"`
	Credentials struct {
		OauthClient struct {
			ClientID                string `json:"client_id"`
			TokenEndpointAuthMethod string `json:"token_endpoint_auth_method"`
		} `json:"oauthClient"`
	} `json:"credentials"`
	Settings struct {
		OauthClient struct {
			GrantTypes []string `json:"grant_types"`
		} `json:"oauthClient"`
	} `json:"settings"`
}

type grant struct {
	ScopeID string `json:"scopeId"`
	Status  string `json:"status"`
}

func (a *apiClient) apiTokens(ctx context.Context) ([]model.Identity, error) {
	var tokens []apiToken
	if err := a.get(ctx, "/api/v1/api-tokens", &tokens); err != nil {
		return nil, err
	}
	host := hostOf(a.base)
	var out []model.Identity
	for _, tok := range tokens {
		id := model.Identity{
			Platform: model.PlatformOkta,
			NativeID: tok.ID,
			Type:     "api_token",
			Name:     tok.Name,
			Account:  host,
			Creator:  tok.UserID,
			Tags:     map[string]string{},
		}
		if tok.ClientName != "" {
			id.Tags["client"] = tok.ClientName
		}
		if t, ok := parseTime(tok.Created); ok {
			id.Created = &t
		}
		if t, ok := parseTime(tok.LastUpdated); ok {
			id.LastUsed = &t
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		cred := model.Credential{ID: tok.ID, Type: model.CredAPIToken, Status: model.CredentialActive, Created: id.Created, LastUsed: id.LastUsed}
		if t, ok := parseTime(tok.ExpiresAt); ok {
			cred.Expires = &t
		}
		id.Credentials = []model.Credential{cred}
		out = append(out, id)
	}
	return out, nil
}

func (a *apiClient) serviceApps(ctx context.Context) ([]model.Identity, error) {
	var apps []app
	q := url.Values{}
	q.Set("filter", `status eq "ACTIVE"`)
	q.Set("limit", "200")
	if err := a.get(ctx, "/api/v1/apps?"+q.Encode(), &apps); err != nil {
		return nil, err
	}
	host := hostOf(a.base)
	var out []model.Identity
	for _, ap := range apps {
		if !isServiceApp(ap) {
			continue
		}
		id := model.Identity{
			Platform: model.PlatformOkta,
			NativeID: ap.ID,
			Type:     "oauth_app",
			Name:     ap.Label,
			Account:  host,
			Tags:     map[string]string{"app": ap.Name},
		}
		if id.Name == "" {
			id.Name = ap.Name
		}
		if t, ok := parseTime(ap.Created); ok {
			id.Created = &t
		}
		if t, ok := parseTime(ap.LastUpdated); ok {
			id.LastUsed = &t
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		if ap.Credentials.OauthClient.ClientID != "" {
			id.Credentials = []model.Credential{{
				ID: ap.Credentials.OauthClient.ClientID, Type: model.CredClientSecret, Status: model.CredentialActive, Created: id.Created,
			}}
		}
		scopes, err := a.grants(ctx, ap.ID)
		if err != nil {
			return nil, err
		}
		id.Permissions.Scopes = scopes
		for _, s := range scopes {
			if strings.Contains(s, ".manage") || strings.HasSuffix(s, ".admin") {
				id.Permissions.Admin = true
			}
		}
		out = append(out, id)
	}
	return out, nil
}

func (a *apiClient) grants(ctx context.Context, appID string) ([]string, error) {
	var grants []grant
	if err := a.get(ctx, "/api/v1/apps/"+url.PathEscape(appID)+"/grants", &grants); err != nil {
		return nil, err
	}
	var scopes []string
	for _, g := range grants {
		if g.ScopeID != "" && (g.Status == "" || strings.EqualFold(g.Status, "ACTIVE")) {
			scopes = append(scopes, g.ScopeID)
		}
	}
	return scopes, nil
}

func isServiceApp(ap app) bool {
	for _, g := range ap.Settings.OauthClient.GrantTypes {
		if g == "client_credentials" {
			return true
		}
	}
	return strings.EqualFold(ap.SignOnMode, "OPENID_CONNECT") && ap.Credentials.OauthClient.TokenEndpointAuthMethod != "" &&
		contains(ap.Settings.OauthClient.GrantTypes, "client_credentials")
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func (a *apiClient) get(ctx context.Context, path string, dest any) error {
	next := a.base + path
	first := true
	for next != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "SSWS "+a.token)
		res, err := a.http.Do(req)
		if err != nil {
			return err
		}
		body, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if readErr != nil {
			return readErr
		}
		if res.StatusCode >= 300 {
			return fmt.Errorf("okta GET %s: HTTP %d: %s", path, res.StatusCode, truncate(body))
		}
		if first {
			if err := json.Unmarshal(body, dest); err != nil {
				return fmt.Errorf("okta decode %s: %w", path, err)
			}
		} else {
			if err := appendJSON(dest, body); err != nil {
				return err
			}
		}
		next = nextLink(res.Header.Values("Link"))
		if next != "" && !strings.HasPrefix(next, a.base) {
			return fmt.Errorf("okta pagination refused off-host next link")
		}
		first = false
	}
	return nil
}

func appendJSON(dest any, body []byte) error {
	existing, err := json.Marshal(dest)
	if err != nil {
		return err
	}
	var cur []json.RawMessage
	if err := json.Unmarshal(existing, &cur); err != nil {
		return err
	}
	var page []json.RawMessage
	if err := json.Unmarshal(body, &page); err != nil {
		return err
	}
	cur = append(cur, page...)
	out, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, dest)
}

func nextLink(headers []string) string {
	for _, header := range headers {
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
	}
	return ""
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

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Host
}

func truncate(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
