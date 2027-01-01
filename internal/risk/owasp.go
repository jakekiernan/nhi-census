package risk

import "github.com/jakekiernan/nhi-census/internal/model"

// OWASP NHI Top 10 (2025) category IDs used in findings and the HTML scorecard.
const (
	OWASPNHI1  = "NHI1"
	OWASPNHI2  = "NHI2"
	OWASPNHI3  = "NHI3"
	OWASPNHI4  = "NHI4"
	OWASPNHI5  = "NHI5"
	OWASPNHI6  = "NHI6"
	OWASPNHI7  = "NHI7"
	OWASPNHI8  = "NHI8"
	OWASPNHI9  = "NHI9"
	OWASPNHI10 = "NHI10"
)

// Scorecard status values.
const (
	ScorecardOpen     = "open"
	ScorecardClear    = "clear"
	ScorecardUnmapped = "unmapped"
)

// OWASPCategory is one OWASP NHI Top 10 (2025) risk.
type OWASPCategory struct {
	ID   string
	Name string
}

// OWASPTop10 is the 2025 OWASP Non-Human Identities Top 10, in ranking order.
var OWASPTop10 = []OWASPCategory{
	{ID: OWASPNHI1, Name: "Improper Offboarding"},
	{ID: OWASPNHI2, Name: "Secret Leakage"},
	{ID: OWASPNHI3, Name: "Vulnerable Third-Party NHI"},
	{ID: OWASPNHI4, Name: "Insecure Authentication"},
	{ID: OWASPNHI5, Name: "Overprivileged NHI"},
	{ID: OWASPNHI6, Name: "Insecure Cloud Deployment Configurations"},
	{ID: OWASPNHI7, Name: "Long-Lived Secrets"},
	{ID: OWASPNHI8, Name: "Environment Isolation"},
	{ID: OWASPNHI9, Name: "NHI Reuse"},
	{ID: OWASPNHI10, Name: "Human Use of NHI"},
}

// ruleOWASP maps census rule IDs to one primary OWASP NHI Top 10 category.
var ruleOWASP = map[string]string{
	RuleNoOwner:           OWASPNHI1,
	RuleStale:             OWASPNHI1,
	RuleLeaverOwner:       OWASPNHI1,
	RuleLongLivedStatic:   OWASPNHI7,
	RuleAdminWildcard:     OWASPNHI5,
	RuleMultipleActiveKey: OWASPNHI7,
	RuleExternalTrust:     OWASPNHI3,
	RuleOIDCUnconstrained: OWASPNHI6,
	RuleHumanUse:          OWASPNHI10,
}

// OWASPForRule returns the OWASP NHI Top 10 ID for a census rule, or empty.
func OWASPForRule(rule string) string {
	return ruleOWASP[rule]
}

// RulesForOWASP returns census rule IDs mapped to an OWASP category.
func RulesForOWASP(owasp string) []string {
	var out []string
	for _, rule := range []string{
		RuleNoOwner, RuleStale, RuleLongLivedStatic, RuleAdminWildcard,
		RuleMultipleActiveKey, RuleExternalTrust, RuleOIDCUnconstrained,
		RuleLeaverOwner, RuleHumanUse,
	} {
		if ruleOWASP[rule] == owasp {
			out = append(out, rule)
		}
	}
	return out
}

// Scorecard counts findings per OWASP NHI Top 10 category.
func Scorecard(findings []model.Finding) []model.ScorecardRow {
	counts := map[string]int{}
	for _, f := range findings {
		id := f.OWASP
		if id == "" {
			id = OWASPForRule(f.RuleID)
		}
		if id != "" {
			counts[id]++
		}
	}
	out := make([]model.ScorecardRow, 0, len(OWASPTop10))
	for _, cat := range OWASPTop10 {
		rules := RulesForOWASP(cat.ID)
		status := ScorecardUnmapped
		if len(rules) > 0 {
			status = ScorecardClear
			if counts[cat.ID] > 0 {
				status = ScorecardOpen
			}
		}
		out = append(out, model.ScorecardRow{
			ID:       cat.ID,
			Name:     cat.Name,
			Rules:    rules,
			Findings: counts[cat.ID],
			Status:   status,
		})
	}
	return out
}
