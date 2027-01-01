// Package ingest reads local actiontrust SARIF files. It never opens a network
// connection and never writes to a cloud or SaaS API.
package ingest

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/jakekiernan/nhi-census/internal/model"
	"github.com/jakekiernan/nhi-census/internal/risk"
)

const maxSARIFBytes = 8 << 20

var roleARNPattern = regexp.MustCompile(`arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+`)

type sarifLog struct {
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
	Name string `json:"name"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties sarifProperties `json:"properties"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

// sarifProperties holds optional actiontrust fields. Current actiontrust SARIF
// may omit them; the importer still accepts the file and fills what it can
// from the message and location.
type sarifProperties struct {
	RoleARN         string `json:"role_arn"`
	Workflow        string `json:"workflow"`
	Job             string `json:"job"`
	PermissionClass string `json:"permission_class"`
}

// ActiontrustFinding is one imported SARIF result before it is folded into NHI-007.
type ActiontrustFinding struct {
	RuleID          string
	Level           string
	Message         string
	Workflow        string
	Job             string
	RoleARN         string
	PermissionClass string
}

// LoadActiontrustSARIF reads a local SARIF 2.1.0 file produced by actiontrust.
func LoadActiontrustSARIF(path string) ([]ActiontrustFinding, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat actiontrust sarif: %w", err)
	}
	if info.Size() > maxSARIFBytes {
		return nil, fmt.Errorf("actiontrust sarif exceeds %d bytes", maxSARIFBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read actiontrust sarif: %w", err)
	}
	return ParseActiontrustSARIF(raw)
}

// ParseActiontrustSARIF parses SARIF 2.1.0 and requires driver name actiontrust.
func ParseActiontrustSARIF(raw []byte) ([]ActiontrustFinding, error) {
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		return nil, fmt.Errorf("parse actiontrust sarif: %w", err)
	}
	if log.Version != "" && log.Version != "2.1.0" {
		return nil, fmt.Errorf("actiontrust sarif version %q is not 2.1.0", log.Version)
	}
	var out []ActiontrustFinding
	for _, run := range log.Runs {
		name := strings.TrimSpace(run.Tool.Driver.Name)
		if !strings.EqualFold(name, "actiontrust") {
			return nil, fmt.Errorf("sarif driver %q is not actiontrust", name)
		}
		for _, res := range run.Results {
			f := ActiontrustFinding{
				RuleID:          strings.TrimSpace(res.RuleID),
				Level:           strings.TrimSpace(res.Level),
				Message:         strings.TrimSpace(res.Message.Text),
				Workflow:        strings.TrimSpace(res.Properties.Workflow),
				Job:             strings.TrimSpace(res.Properties.Job),
				RoleARN:         strings.TrimSpace(res.Properties.RoleARN),
				PermissionClass: strings.TrimSpace(res.Properties.PermissionClass),
			}
			if f.Workflow == "" {
				f.Workflow = workflowFromLocations(res.Locations)
			}
			if f.RoleARN == "" {
				f.RoleARN = roleARNPattern.FindString(f.Message)
			}
			if f.RuleID == "" {
				continue
			}
			out = append(out, f)
		}
	}
	return out, nil
}

func workflowFromLocations(locs []sarifLocation) string {
	for _, loc := range locs {
		if loc.PhysicalLocation == nil {
			continue
		}
		if uri := strings.TrimSpace(loc.PhysicalLocation.ArtifactLocation.URI); uri != "" {
			return uri
		}
	}
	return ""
}

// FoldNHI007 converts imported actiontrust findings into NHI-007 census findings
// and joins each one to a matching identity when the inventory has one.
func FoldNHI007(ids []model.Identity, imported []ActiontrustFinding) []model.Finding {
	var out []model.Finding
	for _, src := range imported {
		id, name, platform := matchIdentity(ids, src)
		detail := src.Message
		if src.RuleID != "" {
			detail = src.RuleID + ": " + src.Message
		}
		if detail != "" && !strings.HasSuffix(detail, ".") {
			detail += "."
		}
		if src.RoleARN != "" && !strings.Contains(detail, src.RoleARN) {
			detail += " Role " + src.RoleARN + "."
		}
		if src.Workflow != "" && !strings.Contains(detail, src.Workflow) {
			detail += " Workflow " + src.Workflow
			if src.Job != "" {
				detail += " job " + src.Job
			}
			detail += "."
		}
		out = append(out, model.Finding{
			RuleID:          risk.RuleOIDCUnconstrained,
			Severity:        severityFromLevel(src.Level),
			IdentityID:      id,
			IdentityName:    name,
			Platform:        platform,
			Title:           "GitHub Actions OIDC trust finding imported from actiontrust",
			Detail:          strings.TrimSpace(detail),
			Remediation:     "Constrain the trust policy and workflow protections to the intended repository, environment, and deploy job.",
			OWASP:           risk.OWASPNHI6,
			Source:          model.FindingSourceActiontrust,
			SourceRule:      src.RuleID,
			RoleARN:         src.RoleARN,
			Workflow:        src.Workflow,
			Job:             src.Job,
			PermissionClass: src.PermissionClass,
		})
	}
	return out
}

func matchIdentity(ids []model.Identity, src ActiontrustFinding) (id, name, platform string) {
	roleName := roleNameFromARN(src.RoleARN)
	for _, ident := range ids {
		if src.RoleARN != "" && (ident.NativeID == src.RoleARN || ident.ID == src.RoleARN) {
			return ident.ID, ident.Name, string(ident.Platform)
		}
	}
	for _, ident := range ids {
		if roleName != "" && strings.EqualFold(ident.Name, roleName) {
			return ident.ID, ident.Name, string(ident.Platform)
		}
	}
	if roleName != "" {
		return src.RoleARN, roleName, "aws"
	}
	if src.Workflow != "" {
		return "actiontrust:" + src.RuleID + ":" + src.Workflow, src.Workflow, "github"
	}
	return "actiontrust:" + src.RuleID, src.RuleID, "github"
}

func roleNameFromARN(arn string) string {
	const marker = ":role/"
	i := strings.LastIndex(arn, marker)
	if i < 0 {
		return ""
	}
	return arn[i+len(marker):]
}

func severityFromLevel(level string) string {
	switch strings.ToLower(level) {
	case "error":
		return risk.SeverityHigh
	case "warning":
		return risk.SeverityMedium
	default:
		return risk.SeverityLow
	}
}

// BlastRadius builds HTML/JSON rows from imported NHI-007 findings.
func BlastRadius(ids []model.Identity, findings []model.Finding) []model.BlastRadiusRow {
	byID := map[string]model.Identity{}
	for _, id := range ids {
		byID[id.ID] = id
	}
	var out []model.BlastRadiusRow
	for _, f := range findings {
		if f.Source != model.FindingSourceActiontrust {
			continue
		}
		class := f.PermissionClass
		if class == "" {
			if ident, ok := byID[f.IdentityID]; ok {
				switch {
				case ident.Permissions.Admin:
					class = "admin"
				case ident.Permissions.Wildcard:
					class = "wildcard"
				}
			}
		}
		out = append(out, model.BlastRadiusRow{
			SourceRule:      f.SourceRule,
			Severity:        f.Severity,
			Workflow:        f.Workflow,
			Job:             f.Job,
			RoleARN:         f.RoleARN,
			PermissionClass: class,
			IdentityID:      f.IdentityID,
			IdentityName:    f.IdentityName,
			Detail:          f.Detail,
		})
	}
	return out
}
