// Package demo loads a synthetic inventory so the CLI can run with no cloud credentials.
package demo

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/jakekiernan/nhi-census/internal/model"
)

// ClockNow is the frozen evaluation time used by demo mode so reports stay stable.
var ClockNow = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

// Collector reads identities from a JSON fixture. It never opens a network connection.
type Collector struct {
	Path string
}

type fixtureIdentity struct {
	Platform    model.Platform          `json:"platform"`
	NativeID    string                  `json:"native_id"`
	Type        string                  `json:"type"`
	Name        string                  `json:"name"`
	Account     string                  `json:"account"`
	Created     *time.Time              `json:"created"`
	LastUsed    *time.Time              `json:"last_used"`
	Credentials []model.Credential      `json:"credentials"`
	Permissions model.PermissionSummary `json:"permissions"`
	Tags        map[string]string       `json:"tags"`
	Creator     string                  `json:"creator"`
}

// Name implements collect.Collector.
func (c Collector) Name() string { return "demo" }

// Collect implements collect.Collector.
func (c Collector) Collect(_ context.Context) ([]model.Identity, error) {
	raw, err := os.ReadFile(c.Path)
	if err != nil {
		return nil, fmt.Errorf("read demo fixture: %w", err)
	}
	var fixtures []fixtureIdentity
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		return nil, fmt.Errorf("parse demo fixture: %w", err)
	}
	out := make([]model.Identity, 0, len(fixtures))
	for _, f := range fixtures {
		id := model.Identity{
			Platform:    f.Platform,
			NativeID:    f.NativeID,
			Type:        f.Type,
			Name:        f.Name,
			Account:     f.Account,
			Created:     f.Created,
			LastUsed:    f.LastUsed,
			Credentials: f.Credentials,
			Permissions: f.Permissions,
			Tags:        f.Tags,
			Creator:     f.Creator,
		}
		if id.Tags == nil {
			id.Tags = map[string]string{}
		}
		if id.Credentials == nil {
			id.Credentials = []model.Credential{}
		}
		id.ID = model.MakeID(id.Platform, id.Account, id.Type, id.NativeID)
		out = append(out, id)
	}
	return out, nil
}
