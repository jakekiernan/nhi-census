// Package census orchestrates collection, ownership, risk, and persistence.
package census

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/jakekiernan/nhi-census/internal/collect"
	"github.com/jakekiernan/nhi-census/internal/ingest"
	"github.com/jakekiernan/nhi-census/internal/model"
	"github.com/jakekiernan/nhi-census/internal/owner"
	"github.com/jakekiernan/nhi-census/internal/risk"
	"github.com/jakekiernan/nhi-census/internal/store"
)

// Options control a scan.
type Options struct {
	Collectors       []collect.Collector
	Resolver         *owner.Resolver
	Risk             risk.Config
	ActiontrustSARIF string
	Demo             bool
	Now              time.Time
}

// Scan runs collectors, resolves owners, evaluates risk, and optionally persists.
func Scan(ctx context.Context, db *store.DB, opts Options) (model.Inventory, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	run := model.Run{
		ID:        newRunID(now),
		StartedAt: now,
		Demo:      opts.Demo,
	}
	var identities []model.Identity
	for _, c := range opts.Collectors {
		run.Collectors = append(run.Collectors, c.Name())
		got, err := c.Collect(ctx)
		if err != nil {
			return model.Inventory{}, fmt.Errorf("collect %s: %w", c.Name(), err)
		}
		identities = append(identities, got...)
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = owner.NewResolver(owner.Mapping{})
	}
	identities = resolver.ResolveAll(identities)
	cfg := opts.Risk
	if cfg.Now.IsZero() {
		cfg.Now = now
	}
	findings := risk.Evaluate(identities, cfg)
	if opts.ActiontrustSARIF != "" {
		imported, err := ingest.LoadActiontrustSARIF(opts.ActiontrustSARIF)
		if err != nil {
			return model.Inventory{}, err
		}
		findings = append(findings, ingest.FoldNHI007(identities, imported)...)
	}
	run.FinishedAt = now
	inv := model.Inventory{
		Run:         run,
		Identities:  identities,
		Findings:    findings,
		Scorecard:   risk.Scorecard(findings),
		BlastRadius: ingest.BlastRadius(identities, findings),
	}
	if db != nil {
		if err := db.SaveInventory(ctx, inv); err != nil {
			return model.Inventory{}, err
		}
	}
	return inv, nil
}

func newRunID(now time.Time) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return now.UTC().Format("20060102T150405Z")
	}
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}
