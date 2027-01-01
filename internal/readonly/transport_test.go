package readonly

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTransportAllowsGET(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Transport{}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestTransportRejectsMutatingMethods(t *testing.T) {
	t.Parallel()
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req, err := http.NewRequest(method, "https://example.invalid/resource", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := Transport{Base: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("base transport should not be called")
			return nil, nil
		})}.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("%s should be refused", method)
		}
	}
}

func TestGCPTransportAllowsGetIamPolicyPOST(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/projects/p:getIamPolicy", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Transport{AllowPOST: GCPGetIAMPolicyPOST}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
}

func TestGCPTransportRejectsOtherPOST(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequest(http.MethodPost, "https://iam.googleapis.com/v1/projects/p/serviceAccounts", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Transport{AllowPOST: GCPGetIAMPolicyPOST, Base: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("base should not run")
		return nil, nil
	})}.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected refusal")
	}
}

func TestAllowAWSAction(t *testing.T) {
	t.Parallel()
	if err := AllowAWSAction("ListUsers"); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"CreateUser", "DeleteAccessKey", "AttachRolePolicy", "PutRolePolicy", "UpdateAccessKey"} {
		if err := AllowAWSAction(action); err == nil {
			t.Fatalf("expected refusal for %s", action)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
