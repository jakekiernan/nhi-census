// Package model defines the normalized census records shared by collectors,
// ownership resolution, risk rules, storage, and reporters.
package model

import (
	"fmt"
	"strings"
	"time"
)

// Platform is a supported inventory source.
type Platform string

const (
	// PlatformAWS is Amazon Web Services IAM.
	PlatformAWS Platform = "aws"
	// PlatformGCP is Google Cloud IAM.
	PlatformGCP Platform = "gcp"
	// PlatformGitHub is a GitHub organization.
	PlatformGitHub Platform = "github"
	// PlatformOkta is an Okta organization.
	PlatformOkta Platform = "okta"
	// PlatformDemo is reserved for synthetic demo records when needed.
	PlatformDemo Platform = "demo"
)

// Owner source values, highest priority first after resolution.
const (
	OwnerSourceTag     = "tag"
	OwnerSourceMapping = "mapping"
	OwnerSourceAudit   = "audit"
	OwnerSourceUnowned = "unowned"
)

// Credential status values.
const (
	CredentialActive   = "active"
	CredentialInactive = "inactive"
)

// Static credential types that do not expire on their own.
const (
	CredAccessKey      = "access_key"
	CredServiceAccount = "service_account_key"
	CredDeployKey      = "deploy_key"
	CredPAT            = "pat"
	CredAPIToken       = "api_token"
	CredClientSecret   = "client_secret"
)

// Identity is the normalized non-human identity record.
type Identity struct {
	ID          string            `json:"id"`
	Platform    Platform          `json:"platform"`
	NativeID    string            `json:"native_id"`
	Type        string            `json:"type"`
	Name        string            `json:"name"`
	Account     string            `json:"account"`
	Created     *time.Time        `json:"created,omitempty"`
	LastUsed    *time.Time        `json:"last_used,omitempty"`
	Credentials []Credential      `json:"credentials"`
	Permissions PermissionSummary `json:"permissions"`
	Owner       string            `json:"owner"`
	OwnerSource string            `json:"owner_source"`
	Tags        map[string]string `json:"tags"`
	Creator     string            `json:"creator,omitempty"`
}

// Credential is metadata about a key, token, or secret. Secret values are never stored.
type Credential struct {
	ID       string     `json:"id"`
	Type     string     `json:"type"`
	Status   string     `json:"status"`
	Created  *time.Time `json:"created,omitempty"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
}

// PermissionSummary is a vendor-neutral view of privilege and trust.
type PermissionSummary struct {
	Admin               bool     `json:"admin"`
	Wildcard            bool     `json:"wildcard"`
	Policies            []string `json:"policies,omitempty"`
	Scopes              []string `json:"scopes,omitempty"`
	TrustPrincipals     []string `json:"trust_principals,omitempty"`
	ExternalTrust       bool     `json:"external_trust"`
	OIDCUnconstrained   bool     `json:"oidc_unconstrained"`
	OIDCSubjectTemplate string   `json:"oidc_subject_template,omitempty"`
}

// Finding is a risk rule hit against one identity.
type Finding struct {
	RuleID          string `json:"rule_id"`
	Severity        string `json:"severity"`
	IdentityID      string `json:"identity_id"`
	IdentityName    string `json:"identity_name"`
	Platform        string `json:"platform"`
	Title           string `json:"title"`
	Detail          string `json:"detail"`
	Remediation     string `json:"remediation"`
	OWASP           string `json:"owasp,omitempty"`
	Source          string `json:"source,omitempty"`
	SourceRule      string `json:"source_rule,omitempty"`
	RoleARN         string `json:"role_arn,omitempty"`
	Workflow        string `json:"workflow,omitempty"`
	Job             string `json:"job,omitempty"`
	PermissionClass string `json:"permission_class,omitempty"`
}

// Finding source values. Empty source is treated as a local census rule.
const (
	FindingSourceCensus      = "census"
	FindingSourceActiontrust = "actiontrust"
)

// Run is one census execution.
type Run struct {
	ID         string    `json:"id"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Demo       bool      `json:"demo"`
	Collectors []string  `json:"collectors"`
}

// ScorecardRow is one OWASP NHI Top 10 category in a compliance scorecard.
type ScorecardRow struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Rules    []string `json:"rules"`
	Findings int      `json:"findings"`
	Status   string   `json:"status"`
}

// BlastRadiusRow joins an imported actiontrust finding to a census identity.
type BlastRadiusRow struct {
	SourceRule      string `json:"source_rule"`
	Severity        string `json:"severity"`
	Workflow        string `json:"workflow,omitempty"`
	Job             string `json:"job,omitempty"`
	RoleARN         string `json:"role_arn,omitempty"`
	PermissionClass string `json:"permission_class,omitempty"`
	IdentityID      string `json:"identity_id,omitempty"`
	IdentityName    string `json:"identity_name,omitempty"`
	Detail          string `json:"detail"`
}

// Inventory is a completed run plus its identities and findings.
type Inventory struct {
	Run         Run              `json:"run"`
	Identities  []Identity       `json:"identities"`
	Findings    []Finding        `json:"findings"`
	Scorecard   []ScorecardRow   `json:"scorecard,omitempty"`
	BlastRadius []BlastRadiusRow `json:"blast_radius,omitempty"`
}

// MakeID builds the stable census identifier for an identity.
func MakeID(platform Platform, account, typ, nativeID string) string {
	return fmt.Sprintf("%s:%s:%s:%s", platform, account, typ, nativeID)
}

// ActiveCredentials returns credentials whose status is active.
func (id Identity) ActiveCredentials() []Credential {
	out := make([]Credential, 0, len(id.Credentials))
	for _, c := range id.Credentials {
		if strings.EqualFold(c.Status, CredentialActive) {
			out = append(out, c)
		}
	}
	return out
}

// IsStaticCredential reports whether a credential type is long-lived static material.
func IsStaticCredential(typ string) bool {
	switch typ {
	case CredAccessKey, CredServiceAccount, CredDeployKey, CredPAT, CredAPIToken, CredClientSecret:
		return true
	default:
		return false
	}
}

// TagLookup returns the first matching tag value, case-insensitive on the key.
func (id Identity) TagLookup(keys ...string) string {
	if len(id.Tags) == 0 {
		return ""
	}
	lower := make(map[string]string, len(id.Tags))
	for k, v := range id.Tags {
		lower[strings.ToLower(k)] = v
	}
	for _, key := range keys {
		if v := strings.TrimSpace(lower[strings.ToLower(key)]); v != "" {
			return v
		}
	}
	return ""
}
