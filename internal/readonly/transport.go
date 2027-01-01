// Package readonly provides HTTP guards that keep collectors from issuing mutating requests.
package readonly

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Transport wraps an http.RoundTripper and allows only GET and HEAD.
// REST collectors (GCP, GitHub, Okta) must use this transport.
type Transport struct {
	Base http.RoundTripper
	// AllowPOST, if set, may permit a documented read that uses POST.
	AllowPOST func(*http.Request) bool
}

// RoundTrip rejects mutating methods. GET and HEAD always pass. POST passes
// only when AllowPOST returns true.
func (t Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	method := strings.ToUpper(req.Method)
	switch method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if t.AllowPOST == nil || !t.AllowPOST(req) {
			return nil, fmt.Errorf("read-only transport refused %s %s", req.Method, req.URL.Redacted())
		}
	default:
		return nil, fmt.Errorf("read-only transport refused %s %s", req.Method, req.URL.Redacted())
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// GCPGetIAMPolicyPOST allows the Resource Manager getIamPolicy read, which is POST.
func GCPGetIAMPolicyPOST(req *http.Request) bool {
	return strings.HasSuffix(req.URL.Path, ":getIamPolicy")
}

// Client returns an HTTP client that cannot mutate remote state over REST.
func Client() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: Transport{Base: http.DefaultTransport}}
}

// GCPClient returns an HTTP client that allows GET/HEAD and POST getIamPolicy.
func GCPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: Transport{Base: http.DefaultTransport, AllowPOST: GCPGetIAMPolicyPOST}}
}

// AWSReadActions is the allowlist of AWS query actions the AWS collector may call.
var AWSReadActions = map[string]struct{}{
	"GetCallerIdentity":        {},
	"ListUsers":                {},
	"GetUser":                  {},
	"ListUserTags":             {},
	"ListAccessKeys":           {},
	"GetAccessKeyLastUsed":     {},
	"ListRoles":                {},
	"GetRole":                  {},
	"ListRoleTags":             {},
	"ListAttachedUserPolicies": {},
	"ListAttachedRolePolicies": {},
	"ListUserPolicies":         {},
	"ListRolePolicies":         {},
	"GetUserPolicy":            {},
	"GetRolePolicy":            {},
	"GetPolicy":                {},
	"GetPolicyVersion":         {},
	"LookupEvents":             {},
}

// AllowAWSAction returns an error if action is not a documented read.
func AllowAWSAction(action string) error {
	if _, ok := AWSReadActions[action]; !ok {
		return fmt.Errorf("read-only AWS guard refused action %q", action)
	}
	return nil
}
