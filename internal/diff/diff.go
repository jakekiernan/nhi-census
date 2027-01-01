// Package diff compares two census inventories.
package diff

import (
	"fmt"
	"io"
	"sort"

	"github.com/jakekiernan/nhi-census/internal/model"
)

// Result is the comparison of two runs.
type Result struct {
	AddedIdentities   []model.Identity `json:"added_identities"`
	RemovedIdentities []model.Identity `json:"removed_identities"`
	AddedFindings     []model.Finding  `json:"added_findings"`
	RemovedFindings   []model.Finding  `json:"removed_findings"`
	NewRisky          []model.Identity `json:"new_risky_identities"`
}

// Compare returns identities and findings present in next but not prev, and the reverse.
func Compare(prev, next model.Inventory) Result {
	prevIDs := indexIdentities(prev.Identities)
	nextIDs := indexIdentities(next.Identities)
	var res Result
	for id, ident := range nextIDs {
		if _, ok := prevIDs[id]; !ok {
			res.AddedIdentities = append(res.AddedIdentities, ident)
		}
	}
	for id, ident := range prevIDs {
		if _, ok := nextIDs[id]; !ok {
			res.RemovedIdentities = append(res.RemovedIdentities, ident)
		}
	}
	prevF := indexFindings(prev.Findings)
	nextF := indexFindings(next.Findings)
	for k, f := range nextF {
		if _, ok := prevF[k]; !ok {
			res.AddedFindings = append(res.AddedFindings, f)
		}
	}
	for k, f := range prevF {
		if _, ok := nextF[k]; !ok {
			res.RemovedFindings = append(res.RemovedFindings, f)
		}
	}
	risky := map[string]struct{}{}
	for _, f := range res.AddedFindings {
		risky[f.IdentityID] = struct{}{}
	}
	for _, ident := range res.AddedIdentities {
		for _, f := range next.Findings {
			if f.IdentityID == ident.ID {
				risky[ident.ID] = struct{}{}
				break
			}
		}
	}
	for id := range risky {
		if ident, ok := nextIDs[id]; ok {
			res.NewRisky = append(res.NewRisky, ident)
		}
	}
	sort.Slice(res.AddedIdentities, func(i, j int) bool { return res.AddedIdentities[i].ID < res.AddedIdentities[j].ID })
	sort.Slice(res.RemovedIdentities, func(i, j int) bool { return res.RemovedIdentities[i].ID < res.RemovedIdentities[j].ID })
	sort.Slice(res.NewRisky, func(i, j int) bool { return res.NewRisky[i].ID < res.NewRisky[j].ID })
	return res
}

// Write prints a terminal diff.
func Write(w io.Writer, res Result) error {
	if _, err := fmt.Fprintf(w, "added identities: %d\nremoved identities: %d\nadded findings: %d\nremoved findings: %d\nnew risky identities: %d\n",
		len(res.AddedIdentities), len(res.RemovedIdentities), len(res.AddedFindings), len(res.RemovedFindings), len(res.NewRisky)); err != nil {
		return err
	}
	if len(res.NewRisky) > 0 {
		if _, err := fmt.Fprintln(w, "\nnew risky identities:"); err != nil {
			return err
		}
		for _, id := range res.NewRisky {
			if _, err := fmt.Fprintf(w, "  %s  %s  %s\n", id.Platform, id.Name, id.ID); err != nil {
				return err
			}
		}
	}
	if len(res.AddedFindings) > 0 {
		if _, err := fmt.Fprintln(w, "\nadded findings:"); err != nil {
			return err
		}
		for _, f := range res.AddedFindings {
			if _, err := fmt.Fprintf(w, "  [%s] %s  %s  %s\n", f.Severity, f.RuleID, f.IdentityName, f.Title); err != nil {
				return err
			}
		}
	}
	return nil
}

func indexIdentities(ids []model.Identity) map[string]model.Identity {
	out := make(map[string]model.Identity, len(ids))
	for _, id := range ids {
		out[id.ID] = id
	}
	return out
}

func indexFindings(fs []model.Finding) map[string]model.Finding {
	out := make(map[string]model.Finding, len(fs))
	for _, f := range fs {
		out[f.RuleID+"|"+f.IdentityID+"|"+f.SourceRule+"|"+f.Detail] = f
	}
	return out
}
