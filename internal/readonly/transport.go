// Package readonly provides HTTP guards that keep collectors from issuing mutating requests.
package readonly

import (
	"fmt"
	"net/http"
	"strings"
)

// Transport wraps an http.RoundTripper and allows only GET and HEAD.
// REST collectors (GCP, GitHub, Okta) must use this transport.
type Transport struct {
	Base http.RoundTripper
}

// RoundTrip rejects any method other than GET or HEAD.
func (t Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	method := strings.ToUpper(req.Method)
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("read-only transport refused %s %s", req.Method, req.URL.Redacted())
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// Client returns an HTTP client that cannot mutate remote state over REST.
func Client() *http.Client {
	return &http.Client{Transport: Transport{Base: http.DefaultTransport}}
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
