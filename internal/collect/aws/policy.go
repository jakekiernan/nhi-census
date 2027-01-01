package aws

import (
	"encoding/json"
	"net/url"
	"strings"
)

type policyDocument struct {
	Statement statements `json:"Statement"`
}

type statements []statement

func (s *statements) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	if len(b) > 0 && b[0] == '{' {
		var one statement
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*s = []statement{one}
		return nil
	}
	var many []statement
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type statement struct {
	Effect    string          `json:"Effect"`
	Action    stringOrSlice   `json:"Action"`
	Resource  stringOrSlice   `json:"Resource"`
	Principal json.RawMessage `json:"Principal"`
	Condition json.RawMessage `json:"Condition"`
}

type stringOrSlice []string

func (s *stringOrSlice) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var one string
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*s = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

func decodePolicy(raw string) (policyDocument, error) {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		decoded = raw
	}
	var doc policyDocument
	if err := json.Unmarshal([]byte(decoded), &doc); err != nil {
		return policyDocument{}, err
	}
	return doc, nil
}

func analyzePermissions(policyNames []string, docs []policyDocument) (admin, wildcard bool) {
	for _, name := range policyNames {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "administratoraccess") || strings.Contains(lower, "iamfullaccess") {
			admin = true
		}
	}
	for _, doc := range docs {
		for _, st := range doc.Statement {
			if !strings.EqualFold(st.Effect, "Allow") && st.Effect != "" {
				continue
			}
			for _, action := range st.Action {
				if action == "*" {
					admin = true
					wildcard = true
				}
				if strings.Contains(action, "*") {
					wildcard = true
				}
				if strings.EqualFold(action, "iam:*") {
					admin = true
				}
			}
		}
	}
	return admin, wildcard
}

func analyzeTrust(accountID, raw string) (principals []string, external, oidcUnconstrained bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, false, false
	}
	doc, err := decodePolicy(raw)
	if err != nil {
		return nil, false, false
	}
	for _, st := range doc.Statement {
		ps := parsePrincipals(st.Principal)
		principals = append(principals, ps...)
		oidcGitHub := false
		for _, p := range ps {
			if p == "*" {
				external = true
			}
			if acct := awsAccountFromPrincipal(p); acct != "" && accountID != "" && acct != accountID {
				external = true
			}
			if strings.Contains(p, "token.actions.githubusercontent.com") {
				oidcGitHub = true
			}
		}
		if oidcGitHub && !githubOIDCConstrained(st.Condition) {
			oidcUnconstrained = true
		}
	}
	return principals, external, oidcUnconstrained
}

func parsePrincipals(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return []string{s}
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	var out []string
	for _, v := range obj {
		switch t := v.(type) {
		case string:
			out = append(out, t)
		case []any:
			for _, item := range t {
				if str, ok := item.(string); ok {
					out = append(out, str)
				}
			}
		}
	}
	return out
}

func awsAccountFromPrincipal(p string) string {
	// arn:aws:iam::123456789012:root or 123456789012
	if len(p) == 12 && isDigits(p) {
		return p
	}
	parts := strings.Split(p, ":")
	if len(parts) >= 5 && parts[0] == "arn" && parts[2] == "iam" {
		return parts[4]
	}
	return ""
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func githubOIDCConstrained(cond json.RawMessage) bool {
	if len(cond) == 0 {
		return false
	}
	lower := strings.ToLower(string(cond))
	hasRepo := strings.Contains(lower, "token.actions.githubusercontent.com:sub") && strings.Contains(lower, "repo:")
	hasRef := strings.Contains(lower, ":ref:") || strings.Contains(lower, ":environment:") || strings.Contains(lower, "token.actions.githubusercontent.com:ref")
	return hasRepo && hasRef
}
