// Package cli implements the nhi-census command line.
package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jakekiernan/nhi-census/internal/census"
	"github.com/jakekiernan/nhi-census/internal/collect"
	awscollect "github.com/jakekiernan/nhi-census/internal/collect/aws"
	"github.com/jakekiernan/nhi-census/internal/collect/demo"
	gcpcollect "github.com/jakekiernan/nhi-census/internal/collect/gcp"
	ghcollect "github.com/jakekiernan/nhi-census/internal/collect/github"
	oktacollect "github.com/jakekiernan/nhi-census/internal/collect/okta"
	"github.com/jakekiernan/nhi-census/internal/diff"
	"github.com/jakekiernan/nhi-census/internal/ingest"
	"github.com/jakekiernan/nhi-census/internal/owner"
	"github.com/jakekiernan/nhi-census/internal/report"
	"github.com/jakekiernan/nhi-census/internal/risk"
	"github.com/jakekiernan/nhi-census/internal/store"
	"github.com/jakekiernan/nhi-census/internal/version"
)

// Execute runs the root command.
func Execute() error {
	return NewRoot().Execute()
}

// NewRoot builds the command tree.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "nhi-census",
		Short:         "Read-only census of non-human identities",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newScanCmd(), newReportCmd(), newDiffCmd(), newVersionCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), version.Version)
			return err
		},
	}
}

func newScanCmd() *cobra.Command {
	var (
		demoMode     bool
		collectors   string
		fixture      string
		ownersPath   string
		leaversPath  string
		sarifPath    string
		dbPath       string
		outDir       string
		staleDays    int
		maxKeyAgeDay int
		gcpProject   string
		githubOrg    string
		oktaOrg      string
	)
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Collect identities, resolve owners, evaluate risk, and write reports",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if demoMode && collectors != "" {
				return fmt.Errorf("use either --demo or --collectors, not both")
			}
			if !demoMode && collectors == "" {
				return fmt.Errorf("specify --demo or --collectors aws,gcp,github,okta")
			}
			if outDir == "" {
				outDir = "out"
			}
			if dbPath == "" {
				dbPath = filepath.Join(outDir, "census.db")
			}
			if err := os.MkdirAll(outDir, 0o750); err != nil {
				return err
			}

			var cols []collect.Collector
			now := time.Now().UTC()
			if demoMode {
				if fixture == "" {
					fixture = defaultFixture("identities.json")
				}
				if ownersPath == "" {
					ownersPath = defaultFixture("owners.yaml")
				}
				if leaversPath == "" {
					leaversPath = existingFixture("leavers.yaml")
				}
				if sarifPath == "" {
					sarifPath = existingFixture("actiontrust.sarif")
				}
				cols = []collect.Collector{demo.Collector{Path: fixture}}
				now = demo.ClockNow
			} else {
				built, err := buildCollectors(cmd.Context(), collectors, gcpProject, githubOrg, oktaOrg)
				if err != nil {
					return err
				}
				cols = built
			}

			mapping, err := owner.LoadMapping(ownersPath)
			if err != nil {
				return err
			}
			leavers, err := owner.LoadLeavers(leaversPath)
			if err != nil {
				return err
			}
			db, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()

			inv, err := census.Scan(cmd.Context(), db, census.Options{
				Collectors: cols,
				Resolver:   owner.NewResolver(mapping),
				Risk: risk.Config{
					Now:          now,
					StaleAfter:   time.Duration(staleDays) * 24 * time.Hour,
					MaxStaticAge: time.Duration(maxKeyAgeDay) * 24 * time.Hour,
					Leavers:      leavers.Keys(),
				},
				ActiontrustSARIF: sarifPath,
				Demo:             demoMode,
				Now:              now,
			})
			if err != nil {
				return err
			}
			if err := report.WriteAll(outDir, inv); err != nil {
				return err
			}
			if err := report.Summary(cmd.OutOrStdout(), inv); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "\nwrote reports to %s\n", outDir)
			return err
		},
	}
	cmd.Flags().BoolVar(&demoMode, "demo", false, "run offline against synthetic fixtures")
	cmd.Flags().StringVar(&collectors, "collectors", "", "comma-separated live collectors (aws,gcp,github,okta)")
	cmd.Flags().StringVar(&fixture, "fixture", "", "path to demo identities JSON")
	cmd.Flags().StringVar(&ownersPath, "owners", "", "path to ownership mapping YAML")
	cmd.Flags().StringVar(&leaversPath, "leavers", "", "path to a local YAML leaver feed")
	cmd.Flags().StringVar(&sarifPath, "actiontrust-sarif", "", "path to a local actiontrust SARIF 2.1.0 file")
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite output path")
	cmd.Flags().StringVar(&outDir, "out-dir", "out", "directory for reports")
	cmd.Flags().IntVar(&staleDays, "stale-days", 90, "unused days before an identity is stale")
	cmd.Flags().IntVar(&maxKeyAgeDay, "max-key-age-days", 90, "age in days before a static credential is long-lived")
	cmd.Flags().StringVar(&gcpProject, "gcp-project", "", "GCP project ID for the gcp collector")
	cmd.Flags().StringVar(&githubOrg, "github-org", "", "GitHub organization for the github collector")
	cmd.Flags().StringVar(&oktaOrg, "okta-org", "", "Okta org URL for the okta collector")
	return cmd
}

func buildCollectors(ctx context.Context, list, gcpProject, githubOrg, oktaOrg string) ([]collect.Collector, error) {
	var out []collect.Collector
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		switch name {
		case "aws":
			client, err := awscollect.NewSDKClient(ctx)
			if err != nil {
				return nil, err
			}
			out = append(out, awscollect.Collector{Client: client})
		case "gcp":
			if gcpProject == "" {
				return nil, fmt.Errorf("--gcp-project is required for the gcp collector")
			}
			out = append(out, gcpcollect.Collector{Project: gcpProject})
		case "github":
			if githubOrg == "" {
				return nil, fmt.Errorf("--github-org is required for the github collector")
			}
			out = append(out, ghcollect.Collector{Org: githubOrg})
		case "okta":
			out = append(out, oktacollect.Collector{OrgURL: oktaOrg})
		default:
			return nil, fmt.Errorf("unknown collector %q (supported: aws, gcp, github, okta)", name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no collectors selected")
	}
	return out, nil
}

func newReportCmd() *cobra.Command {
	var (
		dbPath string
		outDir string
		runID  string
	)
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Rewrite reports from a stored SQLite run",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dbPath == "" {
				return fmt.Errorf("--db is required")
			}
			if outDir == "" {
				outDir = "out"
			}
			db, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer func() { _ = db.Close() }()
			inv, err := db.LoadInventory(context.Background(), runID)
			if err != nil {
				return err
			}
			inv.Scorecard = risk.Scorecard(inv.Findings)
			inv.BlastRadius = ingest.BlastRadius(inv.Identities, inv.Findings)
			if err := report.WriteAll(outDir, inv); err != nil {
				return err
			}
			return report.Summary(cmd.OutOrStdout(), inv)
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite census database")
	cmd.Flags().StringVar(&outDir, "out-dir", "out", "directory for reports")
	cmd.Flags().StringVar(&runID, "run", "", "run ID (default: latest)")
	return cmd
}

func newDiffCmd() *cobra.Command {
	var fromPath, toPath string
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare two census databases and show new risky identities",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if fromPath == "" || toPath == "" {
				return fmt.Errorf("--from and --to are required")
			}
			fromDB, err := store.Open(fromPath)
			if err != nil {
				return err
			}
			defer func() { _ = fromDB.Close() }()
			toDB, err := store.Open(toPath)
			if err != nil {
				return err
			}
			defer func() { _ = toDB.Close() }()
			prev, err := fromDB.LoadInventory(cmd.Context(), "")
			if err != nil {
				return err
			}
			next, err := toDB.LoadInventory(cmd.Context(), "")
			if err != nil {
				return err
			}
			return diff.Write(cmd.OutOrStdout(), diff.Compare(prev, next))
		},
	}
	cmd.Flags().StringVar(&fromPath, "from", "", "baseline census SQLite database")
	cmd.Flags().StringVar(&toPath, "to", "", "newer census SQLite database")
	return cmd
}

func existingFixture(name string) string {
	p := defaultFixture(name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func defaultFixture(name string) string {
	candidates := []string{
		filepath.Join("fixtures", "demo", name),
		filepath.Join("..", "fixtures", "demo", name),
		filepath.Join("..", "..", "fixtures", "demo", name),
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "fixtures", "demo", name))
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return filepath.Join("fixtures", "demo", name)
}
