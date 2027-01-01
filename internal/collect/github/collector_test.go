package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCollectOrgInventory(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/orgs/examplecorp/installations", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("missing auth")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"installations": []map[string]any{{
				"id": 9, "app_slug": "synth-merge-bot", "created_at": "2026-05-01T00:00:00Z",
				"permissions": map[string]string{"contents": "write"},
			}},
		})
	})
	mux.HandleFunc("/orgs/examplecorp/repos", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "payments", "full_name": "examplecorp/payments"}})
	})
	mux.HandleFunc("/repos/examplecorp/payments/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"id": 11, "title": "prod-deploy", "read_only": false, "created_at": "2025-10-01T00:00:00Z",
		}})
	})
	mux.HandleFunc("/repos/examplecorp/payments/actions/oidc/customization/sub", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"use_default": false, "include_claim_keys": []string{"repo"}})
	})
	mux.HandleFunc("/orgs/examplecorp/personal-access-tokens", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"id": 77, "token_name": "ci-fine", "access_granted_at": "2026-01-01T00:00:00Z",
		}})
	})
	mux.HandleFunc("/orgs/examplecorp/credential-authorizations", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"login": "jordan", "credential_id": 5, "credential_type": "personal access token",
			"scopes": []string{"repo"},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ids, err := Collector{Org: "examplecorp", Token: "test-token", BaseURL: srv.URL, HTTPClient: srv.Client()}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 5 {
		t.Fatalf("got %d identities: %+v", len(ids), ids)
	}
	var unconstrained bool
	for _, id := range ids {
		if id.Type == "oidc_trust" && id.Permissions.OIDCUnconstrained {
			unconstrained = true
		}
	}
	if !unconstrained {
		t.Fatal("OIDC with only repo claim should be unconstrained")
	}
}

func TestCollectRequiresOrgAndToken(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	_, err := Collector{}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected org error")
	}
	_, err = Collector{Org: "examplecorp"}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected token error")
	}
}

func TestOIDCDefaultIsConstrained(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/orgs/examplecorp/installations", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"installations": []any{}})
	})
	mux.HandleFunc("/orgs/examplecorp/repos", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "payments", "full_name": "examplecorp/payments"}})
	})
	mux.HandleFunc("/repos/examplecorp/payments/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]any{})
	})
	mux.HandleFunc("/repos/examplecorp/payments/actions/oidc/customization/sub", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"use_default": true})
	})
	mux.HandleFunc("/orgs/examplecorp/personal-access-tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/orgs/examplecorp/credential-authorizations", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ids, err := Collector{Org: "examplecorp", Token: "t", BaseURL: srv.URL, HTTPClient: srv.Client()}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("default OIDC should not emit an identity, got %+v", ids)
	}
}

func TestOIDCNotFoundSkipped(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/orgs/examplecorp/installations", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"installations": []any{}})
	})
	mux.HandleFunc("/orgs/examplecorp/repos", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "payments", "full_name": "examplecorp/payments"}})
	})
	mux.HandleFunc("/repos/examplecorp/payments/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]any{})
	})
	mux.HandleFunc("/repos/examplecorp/payments/actions/oidc/customization/sub", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/orgs/examplecorp/personal-access-tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/orgs/examplecorp/credential-authorizations", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ids, err := Collector{Org: "examplecorp", Token: "t", BaseURL: srv.URL, HTTPClient: srv.Client()}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("OIDC 404 should not invent an identity, got %+v", ids)
	}
}
