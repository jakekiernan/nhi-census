package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCollectServiceAccounts(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/projects/synth-prod/serviceAccounts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accounts": []map[string]string{{
				"email": "etl@synth-prod.iam.gserviceaccount.com", "displayName": "etl",
			}},
		})
	})
	mux.HandleFunc("/v1/projects/synth-prod/serviceAccounts/etl@synth-prod.iam.gserviceaccount.com/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{"name": "projects/synth-prod/serviceAccounts/etl/keys/abc", "validAfterTime": "2025-01-01T00:00:00Z", "keyType": "USER_MANAGED"},
				{"name": "projects/synth-prod/serviceAccounts/etl/keys/def", "validAfterTime": "2025-06-01T00:00:00Z", "keyType": "USER_MANAGED"},
			},
		})
	})
	mux.HandleFunc("/v1/projects/synth-prod:getIamPolicy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("getIamPolicy method %s", r.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bindings": []map[string]any{{
				"role": "roles/owner", "members": []string{"serviceAccount:etl@synth-prod.iam.gserviceaccount.com"},
			}},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ids, err := Collector{Project: "synth-prod", HTTPClient: srv.Client(), IAMBase: srv.URL, CRMBase: srv.URL}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("got %d", len(ids))
	}
	if len(ids[0].Credentials) != 2 {
		t.Fatalf("keys = %d", len(ids[0].Credentials))
	}
	if !ids[0].Permissions.Admin {
		t.Fatal("roles/owner should be admin")
	}
}

func TestDisabledKeyInactive(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/projects/synth-prod/serviceAccounts", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accounts": []map[string]string{{
				"email": "etl@synth-prod.iam.gserviceaccount.com", "displayName": "etl",
			}},
		})
	})
	mux.HandleFunc("/v1/projects/synth-prod/serviceAccounts/etl@synth-prod.iam.gserviceaccount.com/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"name": "projects/synth-prod/serviceAccounts/etl/keys/abc", "validAfterTime": "2025-01-01T00:00:00Z", "keyType": "USER_MANAGED", "disabled": true},
				{"name": "projects/synth-prod/serviceAccounts/etl/keys/def", "validAfterTime": "2025-06-01T00:00:00Z", "keyType": "USER_MANAGED"},
			},
		})
	})
	mux.HandleFunc("/v1/projects/synth-prod:getIamPolicy", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"bindings": []any{}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ids, err := Collector{Project: "synth-prod", HTTPClient: srv.Client(), IAMBase: srv.URL, CRMBase: srv.URL}.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || len(ids[0].Credentials) != 2 {
		t.Fatalf("ids=%+v", ids)
	}
	if ids[0].Credentials[0].ID != "abc" || ids[0].Credentials[0].Status != "inactive" {
		t.Fatalf("disabled key not marked inactive: %+v", ids[0].Credentials)
	}
	if ids[0].Credentials[1].Status != "active" {
		t.Fatalf("enabled key status = %q", ids[0].Credentials[1].Status)
	}
	if len(ids[0].ActiveCredentials()) != 1 {
		t.Fatalf("active keys = %d, want 1", len(ids[0].ActiveCredentials()))
	}
}

func TestCollectRequiresProject(t *testing.T) {
	t.Parallel()
	_, err := Collector{}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestCollectHTTPError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	_, err := Collector{Project: "p", HTTPClient: srv.Client(), IAMBase: srv.URL, CRMBase: srv.URL}.Collect(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
}
