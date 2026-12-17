// Package statickeys tracks static credential usage and protects reserved OAuth services.
package statickeys

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/Infisical/agent-vault/internal/broker"
	"github.com/Infisical/agent-vault/internal/store"
)

var ErrManaged = errors.New("managed OAuth services and credentials must be changed through account endpoints")

type Repository struct {
	db      *sql.DB
	dialect store.Dialect
	mu      sync.Mutex
	touched map[string]time.Time
}

func New(db *sql.DB, d store.Dialect) *Repository {
	return &Repository{db: db, dialect: d, touched: make(map[string]time.Time)}
}

func Managed(name string) bool {
	return strings.HasPrefix(name, "mcp-") || strings.HasPrefix(name, "oauth-")
}

func Protect(before, after []broker.Service) error {
	existing := map[string]string{}
	for _, s := range before {
		if Managed(s.Name) {
			data, err := json.Marshal(s)
			if err != nil {
				return err
			}
			existing[s.Name] = string(data)
		}
	}
	for _, s := range after {
		if Managed(s.Name) {
			data, err := json.Marshal(s)
			if err != nil {
				return err
			}
			if existing[s.Name] != string(data) {
				return ErrManaged
			}
			delete(existing, s.Name)
		}
	}
	if len(existing) != 0 {
		return ErrManaged
	}
	return nil
}

func (r *Repository) Touch(ctx context.Context, c *store.Credential) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	if prior, ok := r.touched[c.ID]; ok && now.Sub(prior) < time.Minute {
		return nil
	}
	if len(r.touched) > 10000 {
		for id, at := range r.touched {
			if now.Sub(at) >= time.Minute {
				delete(r.touched, id)
			}
		}
	}
	_, err := r.db.ExecContext(ctx, r.dialect.Rebind(`INSERT INTO gateway_credential_usage(credential_id,last_used_at) VALUES (?,?)
		ON CONFLICT(credential_id) DO UPDATE SET last_used_at=excluded.last_used_at WHERE gateway_credential_usage.last_used_at<?`), c.ID, now.Unix(), now.Add(-time.Minute).Unix())
	if err == nil {
		r.touched[c.ID] = now
	}
	return err
}

func (r *Repository) Usage(ctx context.Context, vault string) (map[string]*time.Time, error) {
	rows, err := r.db.QueryContext(ctx, r.dialect.Rebind(`SELECT c.key,u.last_used_at FROM credentials c JOIN gateway_credential_usage u ON c.id=u.credential_id WHERE c.vault_id=?`), vault)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]*time.Time{}
	for rows.Next() {
		var key string
		var at int64
		if err := rows.Scan(&key, &at); err != nil {
			return nil, err
		}
		t := time.Unix(at, 0).UTC()
		result[key] = &t
	}
	return result, rows.Err()
}
