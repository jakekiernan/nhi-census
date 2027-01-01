package owner

import (
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Leaver is one departed human from a directory leaver feed.
type Leaver struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
}

// LeaverFeed is a local YAML list of departed humans. It is never fetched
// from a live directory; the operator supplies a file.
type LeaverFeed struct {
	Leavers []Leaver `yaml:"leavers"`
}

// LoadLeavers reads a YAML leaver feed. An empty path yields an empty feed.
func LoadLeavers(path string) (LeaverFeed, error) {
	if path == "" {
		return LeaverFeed{}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return LeaverFeed{}, fmt.Errorf("read leaver feed: %w", err)
	}
	var feed LeaverFeed
	if err := yaml.Unmarshal(raw, &feed); err != nil {
		return LeaverFeed{}, fmt.Errorf("parse leaver feed: %w", err)
	}
	return feed, nil
}

// Keys returns normalized identifiers used to match a resolved NHI owner.
func (f LeaverFeed) Keys() []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, l := range f.Leavers {
		add(l.ID)
		add(l.Name)
		if i := strings.Index(l.ID, "@"); i > 0 {
			add(l.ID[:i])
		}
	}
	return out
}
