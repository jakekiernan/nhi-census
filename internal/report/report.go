// Package report writes census inventories in terminal, CSV, JSON, HTML, and SARIF formats.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jakekiernan/nhi-census/internal/ingest"
	"github.com/jakekiernan/nhi-census/internal/model"
	"github.com/jakekiernan/nhi-census/internal/risk"
)

func enrich(inv model.Inventory) model.Inventory {
	for i := range inv.Findings {
		if inv.Findings[i].OWASP == "" {
			inv.Findings[i].OWASP = risk.OWASPForRule(inv.Findings[i].RuleID)
		}
		if inv.Findings[i].Source == "" {
			inv.Findings[i].Source = model.FindingSourceCensus
		}
	}
	inv.Scorecard = risk.Scorecard(inv.Findings)
	inv.BlastRadius = ingest.BlastRadius(inv.Identities, inv.Findings)
	return inv
}

// WriteAll writes every supported format into dir.
func WriteAll(dir string, inv model.Inventory) error {
	inv = enrich(inv)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	writers := []struct {
		name string
		fn   func(io.Writer, model.Inventory) error
	}{
		{"census.json", JSON},
		{"identities.csv", IdentitiesCSV},
		{"findings.csv", FindingsCSV},
		{"census.sarif", SARIF},
		{"report.html", HTML},
	}
	for _, w := range writers {
		path := filepath.Join(dir, w.name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("create %s: %w", w.name, err)
		}
		err = w.fn(f, inv)
		cerr := f.Close()
		if err != nil {
			return fmt.Errorf("write %s: %w", w.name, err)
		}
		if cerr != nil {
			return fmt.Errorf("close %s: %w", w.name, cerr)
		}
	}
	return nil
}

// JSON writes the full inventory.
func JSON(w io.Writer, inv model.Inventory) error {
	inv = enrich(inv)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(inv)
}

// IdentitiesCSV writes one row per identity.
func IdentitiesCSV(w io.Writer, inv model.Inventory) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"id", "platform", "type", "name", "account", "owner", "owner_source", "created", "last_used", "credential_count", "admin", "wildcard"}); err != nil {
		return err
	}
	for _, id := range inv.Identities {
		if err := cw.Write([]string{
			id.ID, string(id.Platform), id.Type, id.Name, id.Account, id.Owner, id.OwnerSource,
			fmtTime(id.Created), fmtTime(id.LastUsed), fmt.Sprintf("%d", len(id.Credentials)),
			fmt.Sprintf("%t", id.Permissions.Admin), fmt.Sprintf("%t", id.Permissions.Wildcard),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// FindingsCSV writes one row per finding.
func FindingsCSV(w io.Writer, inv model.Inventory) error {
	cw := csv.NewWriter(w)
	inv = enrich(inv)
	if err := cw.Write([]string{"rule_id", "owasp", "severity", "platform", "identity_id", "identity_name", "title", "detail", "remediation", "source", "source_rule"}); err != nil {
		return err
	}
	for _, f := range inv.Findings {
		if err := cw.Write([]string{f.RuleID, f.OWASP, f.Severity, f.Platform, f.IdentityID, f.IdentityName, f.Title, f.Detail, f.Remediation, f.Source, f.SourceRule}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// Summary writes a terminal summary.
func Summary(w io.Writer, inv model.Inventory) error {
	inv = enrich(inv)
	unowned := 0
	for _, id := range inv.Identities {
		if id.OwnerSource == model.OwnerSourceUnowned || id.Owner == "" {
			unowned++
		}
	}
	bySev := map[string]int{}
	for _, f := range inv.Findings {
		bySev[f.Severity]++
	}
	if _, err := fmt.Fprintf(w, "nhi-census run %s\n", inv.Run.ID); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "collectors: %s\n", strings.Join(inv.Run.Collectors, ", ")); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "identities: %d\n", len(inv.Identities)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "unowned:    %d\n", unowned); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "findings:   %d (critical=%d high=%d medium=%d low=%d)\n",
		len(inv.Findings), bySev["critical"], bySev["high"], bySev["medium"], bySev["low"]); err != nil {
		return err
	}
	open := 0
	for _, row := range inv.Scorecard {
		if row.Status == risk.ScorecardOpen {
			open++
		}
	}
	if _, err := fmt.Fprintf(w, "owasp open: %d of %d mapped categories\n", open, mappedCategories(inv.Scorecard)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, ""); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "top findings:"); err != nil {
		return err
	}
	limit := len(inv.Findings)
	if limit > 12 {
		limit = 12
	}
	sorted := append([]model.Finding{}, inv.Findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return severityRank(sorted[i].Severity) < severityRank(sorted[j].Severity)
	})
	for _, f := range sorted[:limit] {
		if _, err := fmt.Fprintf(w, "  [%s] %s  %s  %s\n", strings.ToUpper(f.Severity), f.RuleID, f.IdentityName, f.Title); err != nil {
			return err
		}
	}
	return nil
}

func mappedCategories(rows []model.ScorecardRow) int {
	n := 0
	for _, row := range rows {
		if row.Status != risk.ScorecardUnmapped {
			n++
		}
	}
	return n
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	default:
		return 3
	}
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string `json:"id"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	LogicalLocations []struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"logicalLocations"`
}

// SARIF writes a SARIF 2.1.0 log of findings.
func SARIF(w io.Writer, inv model.Inventory) error {
	inv = enrich(inv)
	ruleSeen := map[string]string{}
	var results []sarifResult
	for _, f := range inv.Findings {
		ruleSeen[f.RuleID] = f.Title
		var r sarifResult
		r.RuleID = f.RuleID
		r.Level = sarifLevel(f.Severity)
		r.Message.Text = fmt.Sprintf("%s: %s (%s)", f.IdentityName, f.Detail, f.Remediation)
		if f.OWASP != "" {
			r.Message.Text = fmt.Sprintf("[%s] %s", f.OWASP, r.Message.Text)
		}
		r.Locations = []sarifLocation{{LogicalLocations: []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		}{{Name: f.IdentityID, Kind: "resource"}}}}
		results = append(results, r)
	}
	var rules []sarifRule
	ids := make([]string, 0, len(ruleSeen))
	for id := range ruleSeen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		var rule sarifRule
		rule.ID = id
		rule.ShortDescription.Text = ruleSeen[id]
		rules = append(rules, rule)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "nhi-census", InformationURI: "https://github.com/jakekiernan/nhi-census", Rules: rules}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifLevel(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// HTML writes a single-file static report with sortable tables.
func HTML(w io.Writer, inv model.Inventory) error {
	return htmlTmpl.Execute(w, enrich(inv))
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"fmtTime": fmtTime,
	"join":    strings.Join,
	"unowned": func(inv model.Inventory) int {
		n := 0
		for _, id := range inv.Identities {
			if id.OwnerSource == model.OwnerSourceUnowned || id.Owner == "" {
				n++
			}
		}
		return n
	},
	"countSev": func(inv model.Inventory, sev string) int {
		n := 0
		for _, f := range inv.Findings {
			if f.Severity == sev {
				n++
			}
		}
		return n
	},
	"joinRules": func(rules []string) string {
		return strings.Join(rules, ", ")
	},
}).Parse(htmlPage))

const htmlPage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>nhi-census report {{.Run.ID}}</title>
<style>
:root { --bg:#0f1419; --panel:#1a2332; --text:#e7ecf3; --muted:#9aa8b8; --line:#2b3a4d; --crit:#ff6b6b; --high:#ffb020; --med:#5eb1ff; --ok:#3dd68c; }
* { box-sizing:border-box; }
body { margin:0; font:15px/1.45 ui-sans-serif,system-ui,sans-serif; background:var(--bg); color:var(--text); }
header { padding:28px 32px 12px; }
h1 { margin:0 0 6px; font-size:28px; }
.sub { color:var(--muted); }
.cards { display:flex; gap:12px; flex-wrap:wrap; padding:12px 32px 20px; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px 16px; min-width:140px; }
.card b { display:block; font-size:22px; }
.card span { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }
section { padding:8px 32px 28px; }
h2 { font-size:18px; margin:0 0 10px; }
table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { cursor:pointer; color:var(--muted); font-weight:600; user-select:none; }
tr:hover td { background:#213044; }
.sev-critical { color:var(--crit); font-weight:700; }
.sev-high { color:var(--high); font-weight:700; }
.sev-medium { color:var(--med); }
.sev-low { color:var(--ok); }
.muted { color:var(--muted); }
footer { padding:0 32px 32px; color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<header>
  <h1>Non-human identity census</h1>
  <div class="sub">Run {{.Run.ID}} · collectors {{join .Run.Collectors ", "}} · {{.Run.StartedAt.Format "2006-01-02 15:04 UTC"}}{{if .Run.Demo}} · demo fixtures{{end}}</div>
</header>
<div class="cards">
  <div class="card"><b>{{len .Identities}}</b><span>Identities</span></div>
  <div class="card"><b>{{unowned .}}</b><span>Unowned</span></div>
  <div class="card"><b>{{len .Findings}}</b><span>Findings</span></div>
  <div class="card"><b>{{countSev . "critical"}}</b><span>Critical</span></div>
  <div class="card"><b>{{countSev . "high"}}</b><span>High</span></div>
</div>
<section>
  <h2>OWASP NHI Top 10 scorecard</h2>
  <table id="scorecard">
    <thead><tr><th>ID</th><th>Category</th><th>Census rules</th><th>Findings</th><th>Status</th></tr></thead>
    <tbody>
    {{range .Scorecard}}
      <tr>
        <td>{{.ID}}</td>
        <td>{{.Name}}</td>
        <td>{{if .Rules}}{{joinRules .Rules}}{{else}}<span class="muted">none</span>{{end}}</td>
        <td>{{.Findings}}</td>
        <td>{{.Status}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
</section>
<section>
  <h2>Findings</h2>
  <table id="findings">
    <thead><tr><th>Severity</th><th>Rule</th><th>OWASP</th><th>Identity</th><th>Platform</th><th>Title</th><th>Detail</th><th>Remediation</th></tr></thead>
    <tbody>
    {{range .Findings}}
      <tr>
        <td class="sev-{{.Severity}}">{{.Severity}}</td>
        <td>{{.RuleID}}</td>
        <td>{{.OWASP}}</td>
        <td>{{.IdentityName}}</td>
        <td>{{.Platform}}</td>
        <td>{{.Title}}</td>
        <td>{{.Detail}}</td>
        <td class="muted">{{.Remediation}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
</section>
<section>
  <h2>OIDC blast radius</h2>
  <table id="blast-radius">
    <thead><tr><th>Actiontrust rule</th><th>Severity</th><th>Workflow</th><th>Job</th><th>Role</th><th>Permission</th><th>Census identity</th><th>Detail</th></tr></thead>
    <tbody>
    {{range .BlastRadius}}
      <tr>
        <td>{{.SourceRule}}</td>
        <td class="sev-{{.Severity}}">{{.Severity}}</td>
        <td>{{.Workflow}}</td>
        <td>{{.Job}}</td>
        <td>{{.RoleARN}}</td>
        <td>{{.PermissionClass}}</td>
        <td>{{.IdentityName}}</td>
        <td class="muted">{{.Detail}}</td>
      </tr>
    {{else}}
      <tr><td colspan="8" class="muted">No actiontrust SARIF findings imported.</td></tr>
    {{end}}
    </tbody>
  </table>
</section>
<section>
  <h2>Identities</h2>
  <table id="identities">
    <thead><tr><th>Platform</th><th>Type</th><th>Name</th><th>Account</th><th>Owner</th><th>Source</th><th>Last used</th><th>Keys</th></tr></thead>
    <tbody>
    {{range .Identities}}
      <tr>
        <td>{{.Platform}}</td>
        <td>{{.Type}}</td>
        <td>{{.Name}}</td>
        <td>{{.Account}}</td>
        <td>{{if .Owner}}{{.Owner}}{{else}}<span class="muted">unowned</span>{{end}}</td>
        <td>{{.OwnerSource}}</td>
        <td>{{fmtTime .LastUsed}}</td>
        <td>{{len .Credentials}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
</section>
<footer>Generated by nhi-census. Reports contain identity metadata only; credential secret values are never collected. Click a column header to sort.</footer>
<script>
document.querySelectorAll("table").forEach(function(table) {
  table.querySelectorAll("th").forEach(function(th, idx) {
    th.addEventListener("click", function() {
      var tbody = table.tBodies[0];
      var rows = Array.from(tbody.rows);
      var asc = th.getAttribute("data-asc") !== "true";
      rows.sort(function(a, b) {
        var av = a.cells[idx].textContent.trim().toLowerCase();
        var bv = b.cells[idx].textContent.trim().toLowerCase();
        if (av < bv) return asc ? -1 : 1;
        if (av > bv) return asc ? 1 : -1;
        return 0;
      });
      rows.forEach(function(r) { tbody.appendChild(r); });
      th.setAttribute("data-asc", asc ? "true" : "false");
    });
  });
});
</script>
</body>
</html>
`
