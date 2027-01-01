// Package store persists census runs in SQLite.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // register the pure-Go sqlite driver

	"github.com/jakekiernan/nhi-census/internal/model"
)

const schema = `
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  demo INTEGER NOT NULL,
  collectors TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS identities (
  run_id TEXT NOT NULL,
  id TEXT NOT NULL,
  platform TEXT NOT NULL,
  native_id TEXT NOT NULL,
  type TEXT NOT NULL,
  name TEXT NOT NULL,
  account TEXT NOT NULL,
  created TEXT,
  last_used TEXT,
  permissions_json TEXT NOT NULL,
  owner TEXT NOT NULL,
  owner_source TEXT NOT NULL,
  tags_json TEXT NOT NULL,
  creator TEXT,
  PRIMARY KEY (run_id, id)
);
CREATE TABLE IF NOT EXISTS credentials (
  run_id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  cred_id TEXT NOT NULL,
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  created TEXT,
  last_used TEXT,
  expires TEXT,
  PRIMARY KEY (run_id, identity_id, cred_id)
);
CREATE TABLE IF NOT EXISTS findings (
  run_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  identity_name TEXT NOT NULL,
  platform TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  remediation TEXT NOT NULL,
  owasp TEXT,
  source TEXT,
  source_rule TEXT,
  role_arn TEXT,
  workflow TEXT,
  job TEXT,
  permission_class TEXT
);
`

var findingColumns = []string{
	"owasp", "source", "source_rule", "role_arn", "workflow", "job", "permission_class",
}

// DB is a census SQLite database.
type DB struct {
	sql *sql.DB
}

// Open opens (and migrates) a SQLite file. Use ":memory:" for tests.
func Open(path string) (*DB, error) {
	dsn := path
	if path != ":memory:" {
		dsn = path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	}
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if _, err := sqlDB.Exec(schema); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	if err := migrateFindingColumns(sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return &DB{sql: sqlDB}, nil
}

func migrateFindingColumns(sqlDB *sql.DB) error {
	rows, err := sqlDB.Query(`PRAGMA table_info(findings)`)
	if err != nil {
		return fmt.Errorf("findings table info: %w", err)
	}
	defer func() { _ = rows.Close() }()
	have := map[string]struct{}{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return fmt.Errorf("scan findings column: %w", err)
		}
		have[name] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("findings columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close findings columns: %w", err)
	}
	for _, col := range findingColumns {
		if _, ok := have[col]; ok {
			continue
		}
		if _, err := sqlDB.Exec(`ALTER TABLE findings ADD COLUMN ` + col + ` TEXT`); err != nil {
			return fmt.Errorf("add findings.%s: %w", col, err)
		}
	}
	return nil
}

// Close closes the database.
func (db *DB) Close() error {
	return db.sql.Close()
}

// SaveInventory writes a run, identities, credentials, and findings in one transaction.
func (db *DB) SaveInventory(ctx context.Context, inv model.Inventory) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	collectors := strings.Join(inv.Run.Collectors, ",")
	demo := 0
	if inv.Run.Demo {
		demo = 1
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO runs (id, started_at, finished_at, demo, collectors) VALUES (?, ?, ?, ?, ?)`,
		inv.Run.ID, formatTime(inv.Run.StartedAt), formatTime(inv.Run.FinishedAt), demo, collectors); err != nil {
		return fmt.Errorf("insert run: %w", err)
	}

	for _, id := range inv.Identities {
		perm, err := json.Marshal(id.Permissions)
		if err != nil {
			return fmt.Errorf("marshal permissions: %w", err)
		}
		tags := id.Tags
		if tags == nil {
			tags = map[string]string{}
		}
		tagJSON, err := json.Marshal(tags)
		if err != nil {
			return fmt.Errorf("marshal tags: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO identities (
			run_id, id, platform, native_id, type, name, account, created, last_used,
			permissions_json, owner, owner_source, tags_json, creator
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			inv.Run.ID, id.ID, string(id.Platform), id.NativeID, id.Type, id.Name, id.Account,
			formatTimePtr(id.Created), formatTimePtr(id.LastUsed), string(perm), id.Owner, id.OwnerSource, string(tagJSON), id.Creator,
		); err != nil {
			return fmt.Errorf("insert identity %s: %w", id.ID, err)
		}
		for _, c := range id.Credentials {
			if _, err := tx.ExecContext(ctx, `INSERT INTO credentials (
				run_id, identity_id, cred_id, type, status, created, last_used, expires
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				inv.Run.ID, id.ID, c.ID, c.Type, c.Status, formatTimePtr(c.Created), formatTimePtr(c.LastUsed), formatTimePtr(c.Expires),
			); err != nil {
				return fmt.Errorf("insert credential %s: %w", c.ID, err)
			}
		}
	}

	for _, f := range inv.Findings {
		if _, err := tx.ExecContext(ctx, `INSERT INTO findings (
			run_id, rule_id, severity, identity_id, identity_name, platform, title, detail, remediation,
			owasp, source, source_rule, role_arn, workflow, job, permission_class
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			inv.Run.ID, f.RuleID, f.Severity, f.IdentityID, f.IdentityName, f.Platform, f.Title, f.Detail, f.Remediation,
			f.OWASP, f.Source, f.SourceRule, f.RoleARN, f.Workflow, f.Job, f.PermissionClass,
		); err != nil {
			return fmt.Errorf("insert finding: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// LoadInventory loads a run by ID. Empty runID loads the latest run.
func (db *DB) LoadInventory(ctx context.Context, runID string) (model.Inventory, error) {
	var inv model.Inventory
	var started, finished, collectors string
	var demo int
	var err error
	if runID == "" {
		err = db.sql.QueryRowContext(ctx, `SELECT id, started_at, finished_at, demo, collectors FROM runs ORDER BY started_at DESC, rowid DESC LIMIT 1`).
			Scan(&inv.Run.ID, &started, &finished, &demo, &collectors)
	} else {
		err = db.sql.QueryRowContext(ctx, `SELECT id, started_at, finished_at, demo, collectors FROM runs WHERE id = ?`, runID).
			Scan(&inv.Run.ID, &started, &finished, &demo, &collectors)
	}
	if err != nil {
		return model.Inventory{}, fmt.Errorf("load run: %w", err)
	}
	inv.Run.StartedAt = parseTime(started)
	inv.Run.FinishedAt = parseTime(finished)
	inv.Run.Demo = demo == 1
	if collectors != "" {
		inv.Run.Collectors = strings.Split(collectors, ",")
	}

	rows, err := db.sql.QueryContext(ctx, `SELECT id, platform, native_id, type, name, account, created, last_used, permissions_json, owner, owner_source, tags_json, creator
		FROM identities WHERE run_id = ? ORDER BY platform, name`, inv.Run.ID)
	if err != nil {
		return model.Inventory{}, fmt.Errorf("query identities: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var id model.Identity
		var platform, created, lastUsed, permJSON, tagsJSON, creator sql.NullString
		if err := rows.Scan(&id.ID, &platform, &id.NativeID, &id.Type, &id.Name, &id.Account, &created, &lastUsed, &permJSON, &id.Owner, &id.OwnerSource, &tagsJSON, &creator); err != nil {
			return model.Inventory{}, fmt.Errorf("scan identity: %w", err)
		}
		id.Platform = model.Platform(platform.String)
		id.Created = parseTimePtr(created)
		id.LastUsed = parseTimePtr(lastUsed)
		id.Creator = creator.String
		if err := json.Unmarshal([]byte(permJSON.String), &id.Permissions); err != nil {
			return model.Inventory{}, fmt.Errorf("unmarshal permissions: %w", err)
		}
		if tagsJSON.String != "" {
			if err := json.Unmarshal([]byte(tagsJSON.String), &id.Tags); err != nil {
				return model.Inventory{}, fmt.Errorf("unmarshal tags: %w", err)
			}
		}
		inv.Identities = append(inv.Identities, id)
	}
	if err := rows.Err(); err != nil {
		return model.Inventory{}, fmt.Errorf("identities rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return model.Inventory{}, fmt.Errorf("close identities: %w", err)
	}
	for i := range inv.Identities {
		creds, err := db.loadCredentials(ctx, inv.Run.ID, inv.Identities[i].ID)
		if err != nil {
			return model.Inventory{}, err
		}
		inv.Identities[i].Credentials = creds
	}

	frows, err := db.sql.QueryContext(ctx, `SELECT rule_id, severity, identity_id, identity_name, platform, title, detail, remediation, owasp, source, source_rule, role_arn, workflow, job, permission_class FROM findings WHERE run_id = ? ORDER BY severity, rule_id`, inv.Run.ID)
	if err != nil {
		return model.Inventory{}, fmt.Errorf("query findings: %w", err)
	}
	defer func() { _ = frows.Close() }()
	for frows.Next() {
		var f model.Finding
		var owasp, source, sourceRule, roleARN, workflow, job, permClass sql.NullString
		if err := frows.Scan(&f.RuleID, &f.Severity, &f.IdentityID, &f.IdentityName, &f.Platform, &f.Title, &f.Detail, &f.Remediation, &owasp, &source, &sourceRule, &roleARN, &workflow, &job, &permClass); err != nil {
			return model.Inventory{}, fmt.Errorf("scan finding: %w", err)
		}
		f.OWASP = owasp.String
		f.Source = source.String
		f.SourceRule = sourceRule.String
		f.RoleARN = roleARN.String
		f.Workflow = workflow.String
		f.Job = job.String
		f.PermissionClass = permClass.String
		inv.Findings = append(inv.Findings, f)
	}
	if err := frows.Err(); err != nil {
		return model.Inventory{}, fmt.Errorf("findings rows: %w", err)
	}
	return inv, nil
}

func (db *DB) loadCredentials(ctx context.Context, runID, identityID string) ([]model.Credential, error) {
	rows, err := db.sql.QueryContext(ctx, `SELECT cred_id, type, status, created, last_used, expires FROM credentials WHERE run_id = ? AND identity_id = ? ORDER BY cred_id`, runID, identityID)
	if err != nil {
		return nil, fmt.Errorf("query credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.Credential
	for rows.Next() {
		var c model.Credential
		var created, lastUsed, expires sql.NullString
		if err := rows.Scan(&c.ID, &c.Type, &c.Status, &created, &lastUsed, &expires); err != nil {
			return nil, fmt.Errorf("scan credential: %w", err)
		}
		c.Created = parseTimePtr(created)
		c.LastUsed = parseTimePtr(lastUsed)
		c.Expires = parseTimePtr(expires)
		out = append(out, c)
	}
	return out, rows.Err()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func formatTimePtr(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func parseTimePtr(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t := parseTime(s.String)
	if t.IsZero() {
		return nil
	}
	return &t
}
