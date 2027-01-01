// Package owner resolves identity ownership using a fixed priority order:
// tags/labels, then a YAML mapping file, then audit-log creator, else unowned.
package owner

import (
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/jakekiernan/nhi-census/internal/model"
)

// Mapping is the on-disk ownership file.
type Mapping struct {
	TagKeys    []string       `yaml:"tag_keys"`
	Identities []IdentityRule `yaml:"identities"`
	Rules      []MatchRule    `yaml:"rules"`
}

// IdentityRule maps one native identity to an owner.
type IdentityRule struct {
	Platform string `yaml:"platform"`
	NativeID string `yaml:"native_id"`
	Name     string `yaml:"name"`
	Account  string `yaml:"account"`
	Owner    string `yaml:"owner"`
}

// MatchRule maps a class of identities to an owner.
type MatchRule struct {
	Platform   string `yaml:"platform"`
	Type       string `yaml:"type"`
	Account    string `yaml:"account"`
	NamePrefix string `yaml:"name_prefix"`
	Owner      string `yaml:"owner"`
}

// Resolver applies ownership priority to identities.
type Resolver struct {
	mapping Mapping
}

// DefaultTagKeys are consulted when the mapping file does not override them.
var DefaultTagKeys = []string{"owner", "team", "owned_by", "owned-by"}

// LoadMapping reads a YAML ownership file. An empty path yields an empty mapping.
func LoadMapping(path string) (Mapping, error) {
	if path == "" {
		return Mapping{TagKeys: append([]string{}, DefaultTagKeys...)}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Mapping{}, fmt.Errorf("read ownership mapping: %w", err)
	}
	var m Mapping
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return Mapping{}, fmt.Errorf("parse ownership mapping: %w", err)
	}
	if len(m.TagKeys) == 0 {
		m.TagKeys = append([]string{}, DefaultTagKeys...)
	}
	return m, nil
}

// NewResolver returns a resolver for the given mapping.
func NewResolver(m Mapping) *Resolver {
	if len(m.TagKeys) == 0 {
		m.TagKeys = append([]string{}, DefaultTagKeys...)
	}
	return &Resolver{mapping: m}
}

// Resolve sets Owner and OwnerSource on a copy of id.
func (r *Resolver) Resolve(id model.Identity) model.Identity {
	if owner := id.TagLookup(r.mapping.TagKeys...); owner != "" {
		id.Owner = owner
		id.OwnerSource = model.OwnerSourceTag
		return id
	}
	if owner := r.fromMapping(id); owner != "" {
		id.Owner = owner
		id.OwnerSource = model.OwnerSourceMapping
		return id
	}
	if creator := strings.TrimSpace(id.Creator); creator != "" {
		id.Owner = creator
		id.OwnerSource = model.OwnerSourceAudit
		return id
	}
	id.Owner = ""
	id.OwnerSource = model.OwnerSourceUnowned
	return id
}

// ResolveAll applies Resolve to each identity.
func (r *Resolver) ResolveAll(ids []model.Identity) []model.Identity {
	out := make([]model.Identity, len(ids))
	for i, id := range ids {
		out[i] = r.Resolve(id)
	}
	return out
}

func (r *Resolver) fromMapping(id model.Identity) string {
	for _, rule := range r.mapping.Identities {
		if rule.Owner == "" {
			continue
		}
		if rule.Platform != "" && !strings.EqualFold(rule.Platform, string(id.Platform)) {
			continue
		}
		if rule.Account != "" && rule.Account != id.Account {
			continue
		}
		if rule.NativeID != "" && rule.NativeID == id.NativeID {
			return rule.Owner
		}
		if rule.Name != "" && strings.EqualFold(rule.Name, id.Name) {
			return rule.Owner
		}
	}
	for _, rule := range r.mapping.Rules {
		if rule.Owner == "" {
			continue
		}
		if rule.Platform != "" && !strings.EqualFold(rule.Platform, string(id.Platform)) {
			continue
		}
		if rule.Type != "" && rule.Type != id.Type {
			continue
		}
		if rule.Account != "" && rule.Account != id.Account {
			continue
		}
		if rule.NamePrefix != "" && !strings.HasPrefix(strings.ToLower(id.Name), strings.ToLower(rule.NamePrefix)) {
			continue
		}
		if rule.NamePrefix == "" && rule.Type == "" && rule.Account == "" && rule.Platform == "" {
			continue
		}
		return rule.Owner
	}
	return ""
}
