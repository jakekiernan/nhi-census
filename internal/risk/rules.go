// Package risk evaluates governance rules against a normalized inventory.
package risk

import (
	"fmt"
	"strings"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
)

// Severity values used in findings and SARIF mapping.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// Rule IDs are stable and appear in SARIF, CSV, and the HTML report.
const (
	RuleNoOwner           = "NHI-001"
	RuleStale             = "NHI-002"
	RuleLongLivedStatic   = "NHI-003"
	RuleAdminWildcard     = "NHI-004"
	RuleMultipleActiveKey = "NHI-005"
	RuleExternalTrust     = "NHI-006"
	RuleOIDCUnconstrained = "NHI-007"
	RuleLeaverOwner       = "NHI-008"
	RuleHumanUse          = "NHI-009"
)

// Config controls time-based rules and the optional leaver feed.
type Config struct {
	Now          time.Time
	StaleAfter   time.Duration
	MaxStaticAge time.Duration
	Leavers      []string
}

// DefaultConfig returns 90-day thresholds evaluated at now.
func DefaultConfig(now time.Time) Config {
	return Config{
		Now:          now,
		StaleAfter:   90 * 24 * time.Hour,
		MaxStaticAge: 90 * 24 * time.Hour,
	}
}

// Evaluate runs every rule against every identity.
func Evaluate(ids []model.Identity, cfg Config) []model.Finding {
	if cfg.Now.IsZero() {
		cfg.Now = time.Now().UTC()
	}
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = 90 * 24 * time.Hour
	}
	if cfg.MaxStaticAge <= 0 {
		cfg.MaxStaticAge = 90 * 24 * time.Hour
	}
	var findings []model.Finding
	for _, id := range ids {
		findings = append(findings, evalIdentity(id, cfg)...)
	}
	return findings
}

func evalIdentity(id model.Identity, cfg Config) []model.Finding {
	var out []model.Finding
	if id.OwnerSource == model.OwnerSourceUnowned || id.Owner == "" {
		out = append(out, finding(id, RuleNoOwner, SeverityHigh,
			"Identity has no owner",
			"No owner tag, mapping, or audit creator was found.",
			"Assign an owner tag or add the identity to the ownership mapping file."))
	}
	if stale, detail := isStale(id, cfg); stale {
		out = append(out, finding(id, RuleStale, SeverityMedium,
			"Identity is stale",
			detail,
			"Confirm the identity is still required; disable or delete unused credentials after owner review."))
	}
	for _, c := range id.ActiveCredentials() {
		if !model.IsStaticCredential(c.Type) || c.Created == nil {
			continue
		}
		if cfg.Now.Sub(*c.Created) > cfg.MaxStaticAge {
			age := int(cfg.Now.Sub(*c.Created).Hours() / 24)
			out = append(out, finding(id, RuleLongLivedStatic, SeverityHigh,
				"Long-lived static credential",
				fmt.Sprintf("Credential %s (%s) is %d days old.", c.ID, c.Type, age),
				"Rotate or replace the static credential with short-lived federation where the platform supports it."))
			break
		}
	}
	if id.Permissions.Admin || id.Permissions.Wildcard {
		kind := "wildcard"
		if id.Permissions.Admin {
			kind = "admin"
		}
		out = append(out, finding(id, RuleAdminWildcard, SeverityCritical,
			"Admin or wildcard permissions",
			fmt.Sprintf("Permissions summary is flagged as %s.", kind),
			"Replace admin or wildcard grants with least-privilege policies scoped to required actions and resources."))
	}
	activeKeys := 0
	for _, c := range id.ActiveCredentials() {
		if c.Type == model.CredAccessKey || c.Type == model.CredServiceAccount {
			activeKeys++
		}
	}
	if activeKeys > 1 {
		out = append(out, finding(id, RuleMultipleActiveKey, SeverityMedium,
			"More than one active key",
			fmt.Sprintf("%d active access keys or service-account keys are present.", activeKeys),
			"Retire unused keys so each identity has at most one active key during rotation."))
	}
	if id.Permissions.ExternalTrust {
		out = append(out, finding(id, RuleExternalTrust, SeverityHigh,
			"Cross-account or external trust",
			"Trust policy or binding allows a principal outside this account or organization.",
			"Restrict trust to known principals and require external ID or equivalent conditions."))
	}
	if id.Permissions.OIDCUnconstrained {
		out = append(out, finding(id, RuleOIDCUnconstrained, SeverityHigh,
			"GitHub Actions OIDC trust lacks repo or branch conditions",
			"OIDC subject conditions do not pin repository and branch or environment.",
			"Constrain the trust policy to specific repositories and refs, for example repo:org/app:ref:refs/heads/main."))
	}
	if leaver, ok := leaverOwner(id, cfg.Leavers); ok {
		out = append(out, finding(id, RuleLeaverOwner, SeverityHigh,
			"Owner is a departed human",
			fmt.Sprintf("Resolved owner %q matches the leaver feed.", leaver),
			"Reassign the identity to a current owner and review credentials the departed owner could still use."))
	}
	if humanUse(id) {
		out = append(out, finding(id, RuleHumanUse, SeverityMedium,
			"NHI tagged for human or interactive use",
			"Identity tags mark this NHI as used by a human or for interactive work.",
			"Give operators a dedicated human identity and stop sharing this NHI for manual tasks."))
	}
	return out
}

func leaverOwner(id model.Identity, leavers []string) (string, bool) {
	owner := strings.ToLower(strings.TrimSpace(id.Owner))
	if owner == "" || id.OwnerSource == model.OwnerSourceUnowned {
		return "", false
	}
	local := owner
	if i := strings.Index(owner, "@"); i > 0 {
		local = owner[:i]
	}
	for _, raw := range leavers {
		key := strings.ToLower(strings.TrimSpace(raw))
		if key == "" {
			continue
		}
		if owner == key || local == key {
			return id.Owner, true
		}
		if i := strings.Index(key, "@"); i > 0 && local == key[:i] {
			return id.Owner, true
		}
	}
	return "", false
}

func humanUse(id model.Identity) bool {
	v := strings.ToLower(id.TagLookup("human_use", "human-use", "interactive"))
	switch v {
	case "true", "yes", "1", "human":
		return true
	default:
		return false
	}
}

func isStale(id model.Identity, cfg Config) (bool, string) {
	cutoff := cfg.Now.Add(-cfg.StaleAfter)
	if id.LastUsed != nil {
		if id.LastUsed.Before(cutoff) {
			days := int(cfg.Now.Sub(*id.LastUsed).Hours() / 24)
			return true, fmt.Sprintf("Last used %d days ago.", days)
		}
		return false, ""
	}
	if id.Created != nil && id.Created.Before(cutoff) {
		days := int(cfg.Now.Sub(*id.Created).Hours() / 24)
		return true, fmt.Sprintf("Never used and created %d days ago.", days)
	}
	// Fall back to newest credential last-used / created.
	var newest *time.Time
	for _, c := range id.Credentials {
		if c.LastUsed != nil && (newest == nil || c.LastUsed.After(*newest)) {
			t := *c.LastUsed
			newest = &t
		}
	}
	if newest != nil && newest.Before(cutoff) {
		days := int(cfg.Now.Sub(*newest).Hours() / 24)
		return true, fmt.Sprintf("Credential last used %d days ago.", days)
	}
	return false, ""
}

func finding(id model.Identity, rule, sev, title, detail, remediation string) model.Finding {
	return model.Finding{
		RuleID:       rule,
		Severity:     sev,
		IdentityID:   id.ID,
		IdentityName: id.Name,
		Platform:     string(id.Platform),
		Title:        title,
		Detail:       detail,
		Remediation:  remediation,
		OWASP:        OWASPForRule(rule),
		Source:       model.FindingSourceCensus,
	}
}
