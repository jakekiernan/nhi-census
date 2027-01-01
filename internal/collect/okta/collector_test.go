package okta

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCollectTokensAndServiceApps(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/api-tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("missing auth")
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{
			"id": "00tok1", "name": "terraform-cloud", "userId": "00u1", "created": "2026-08-01T00:00:00Z",
		}})
	})
	mux.HandleFunc("/api/v1/apps", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"id": "0oa1", "name": "billing", "label": "billing-sync", "status": "ACTIVE",
				"created": "2025-09-01T00:00:00Z", "signOnMode": "OPENID_CONNECT",
				"credentials": map[string]any{"oauthClient": map[string]string{"client_id": "cid", "token_endpoint_auth_method": "client_secret_basic"}},
				"settings":    map[string]any{"oauthClient": map[string]any{"grant_types": []string{"client_credentials"}}},
			},
			{
				"id": "0oa2", "name": "human-app", "label": "human-app", "status": "ACTIVE",
				"signOnMode": "OPENID_CONNECT",
				"settings":   map[string]any{"oauthClient": map[string]any{"grant_types": []string{"authorization_code"}}},
			},
		})
	})
	mux.HandleFunc("/api/v1/apps/0oa1/grants", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{"scopeId": "okta.users.manage", "status": "ACTIVE"}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ids, err := Collector{OrgURL: srv.URL, Token: "ssws-test", HTTPClient: srv.Client()}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 {
		t.Fatalf("got %d identities, want token + service app", len(ids))
	}
	var sawAdmin bool
	for _, id := range ids {
		if id.Type == "oauth_app" && id.Permissions.Admin {
			sawAdmin = true
		}
		if id.Name == "human-app" {
			t.Fatal("interactive apps should be skipped")
		}
	}
	if !sawAdmin {
		t.Fatal("okta.users.manage should flag admin")
	}
}

func TestCollectRequiresOrgAndToken(t *testing.T) {
	t.Setenv("OKTA_ORG_URL", "")
	t.Setenv("OKTA_API_TOKEN", "")
	_, err := Collector{}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected org error")
	}
	_, err = Collector{OrgURL: "https://examplecorp.okta.com"}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected token error")
	}
}

func TestCollectHTTPError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "denied", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	_, err := Collector{OrgURL: srv.URL, Token: "x", HTTPClient: srv.Client()}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}
