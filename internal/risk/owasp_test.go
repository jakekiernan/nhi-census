package risk

import (
	"testing"

	"github.com/jakekiernan/nhi-census/internal/model"
)

func TestOWASPMapping(t *testing.T) {
	t.Parallel()
	want := map[string]string{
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
	for rule, owasp := range want {
		if got := OWASPForRule(rule); got != owasp {
			t.Errorf("%s -> %s, want %s", rule, got, owasp)
		}
	}
}

func TestScorecard(t *testing.T) {
	t.Parallel()
	rows := Scorecard([]model.Finding{{RuleID: RuleNoOwner, OWASP: OWASPNHI1}})
	if len(rows) != 10 {
		t.Fatalf("rows = %d", len(rows))
	}
	if rows[0].ID != OWASPNHI1 || rows[0].Status != ScorecardOpen || rows[0].Findings != 1 {
		t.Fatalf("nhi1 = %+v", rows[0])
	}
	if rows[1].Status != ScorecardUnmapped {
		t.Fatalf("nhi2 = %+v", rows[1])
	}
	if rows[9].ID != OWASPNHI10 || rows[9].Status != ScorecardClear {
		t.Fatalf("nhi10 = %+v", rows[9])
	}
}
