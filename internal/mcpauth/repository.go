package mcpauth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/store"
)

type Repository struct {
	db      *sql.DB
	dialect store.Dialect
	key     []byte
}

func NewRepository(db *sql.DB, dialect store.Dialect, key []byte) *Repository {
	return &Repository{db: db, dialect: dialect, key: key}
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (r *Repository) put(ctx context.Context, exec executor, vault, kind, id string, value any, expires int64) error {
	plaintext, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(plaintext)
	ct, nonce, err := crypto.Encrypt(plaintext, r.key)
	if err != nil {
		return err
	}
	accountKey := ""
	if flow, ok := value.(*Flow); ok {
		accountKey = flow.Account.Key
	}
	if client, ok := value.(*Client); ok {
		accountKey = client.ConnectionID
	}
	_, err = exec.ExecContext(ctx, r.dialect.Rebind(`INSERT INTO gateway_oauth_records
		(vault_id,kind,record_key,ciphertext,nonce,expires_at,account_key) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(vault_id,kind,record_key) DO UPDATE SET
		ciphertext=excluded.ciphertext,nonce=excluded.nonce,expires_at=excluded.expires_at,account_key=excluded.account_key`),
		vault, kind, id, ct, nonce, expires, accountKey)
	return err
}

func (r *Repository) decode(ct, nonce []byte, value any) error {
	if len(nonce) != 12 {
		return fmt.Errorf("invalid encrypted MCP record nonce")
	}
	plaintext, err := crypto.Decrypt(ct, nonce, r.key)
	if err != nil {
		return err
	}
	defer crypto.WipeBytes(plaintext)
	return json.Unmarshal(plaintext, value)
}

func (r *Repository) get(ctx context.Context, vault, kind, id string, value any) error {
	var ct, nonce []byte
	err := r.db.QueryRowContext(ctx, r.dialect.Rebind(
		`SELECT ciphertext,nonce FROM gateway_oauth_records WHERE vault_id=? AND kind=? AND record_key=?`),
		vault, kind, id).Scan(&ct, &nonce)
	if err != nil {
		return err
	}
	return r.decode(ct, nonce, value)
}

func (r *Repository) Account(ctx context.Context, vault, key string) (*Account, error) {
	var account Account
	if err := r.get(ctx, vault, "account", key, &account); err != nil {
		return nil, err
	}
	if account.Key != key {
		return nil, fmt.Errorf("MCP account key mismatch")
	}
	return &account, nil
}

func (r *Repository) Accounts(ctx context.Context, vault string) ([]Account, error) {
	rows, err := r.db.QueryContext(ctx, r.dialect.Rebind(
		`SELECT record_key,ciphertext,nonce FROM gateway_oauth_records WHERE vault_id=? AND kind='account' ORDER BY record_key`), vault)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	accounts := make([]Account, 0)
	for rows.Next() {
		var ct, nonce []byte
		var key string
		var account Account
		if err := rows.Scan(&key, &ct, &nonce); err != nil {
			return nil, err
		}
		if err := r.decode(ct, nonce, &account); err != nil {
			return nil, err
		}
		if account.Key != key {
			return nil, fmt.Errorf("MCP account key mismatch")
		}
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

func (r *Repository) Flow(ctx context.Context, state string) (*Flow, error) {
	var flow Flow
	var ct, nonce []byte
	err := r.db.QueryRowContext(ctx, r.dialect.Rebind(
		`SELECT ciphertext,nonce FROM gateway_oauth_records WHERE kind='state' AND record_key=?`), digest(state)).Scan(&ct, &nonce)
	if err != nil {
		return nil, err
	}
	if err := r.decode(ct, nonce, &flow); err != nil {
		return nil, err
	}
	return &flow, nil
}

func (r *Repository) consume(ctx context.Context, vault, state string) error {
	result, err := r.db.ExecContext(ctx, r.dialect.Rebind(
		`DELETE FROM gateway_oauth_records WHERE vault_id=? AND kind='state' AND record_key=?`), vault, digest(state))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return failure("invalid_state", "OAuth state has already been consumed")
	}
	return err
}

func (r *Repository) saveAccount(ctx context.Context, vault string, a *Account, connect bool) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := r.writeAccount(ctx, tx, vault, a, connect); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Repository) writeAccount(ctx context.Context, tx *sql.Tx, vault string, a *Account, connect bool) error {
	if err := r.syncConnectionAccount(ctx, tx, vault, a, connect); err != nil {
		return err
	}
	if err := r.put(ctx, tx, vault, "account", a.Key, a, 0); err != nil {
		return err
	}
	ct, nonce, err := crypto.Encrypt([]byte(a.AccessToken), r.key)
	if err != nil {
		return err
	}
	now := r.dialect.FormatTime(a.UpdatedAt)
	result, err := tx.ExecContext(ctx, r.dialect.Rebind(`INSERT INTO credentials
		(id,vault_id,key,type,ciphertext,nonce,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(vault_id,key) DO UPDATE SET ciphertext=excluded.ciphertext,nonce=excluded.nonce,
		type=excluded.type,updated_at=excluded.updated_at WHERE credentials.type=excluded.type`), rand.Text(), vault, a.Key, accountType(*a), ct, nonce, now, now)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return failure("credential_conflict", "MCP credential key was assigned to another credential while sign-in was pending")
	}
	return r.rememberTokenAuthority(ctx, tx, a.Metadata.TokenEndpoint)
}

func (r *Repository) deleteAccount(ctx context.Context, tx *sql.Tx, vault string, key string) error {
	for _, query := range []string{
		`DELETE FROM credentials WHERE vault_id=? AND key=? AND type IN ('mcp_oauth','oauth_app')`,
		`DELETE FROM gateway_oauth_records WHERE vault_id=? AND kind='account' AND record_key=?`,
		`DELETE FROM gateway_oauth_records WHERE vault_id=? AND kind='state' AND account_key=?`,
	} {
		if _, err := tx.ExecContext(ctx, r.dialect.Rebind(query), vault, key); err != nil {
			return err
		}
	}
	return nil
}

func (r *Repository) removeAccount(ctx context.Context, vault string, account *Account, removeClient bool) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := r.deleteAccount(ctx, tx, vault, account.Key); err != nil {
		return err
	}
	if removeClient {
		if _, err := tx.ExecContext(ctx, r.dialect.Rebind(
			`DELETE FROM gateway_oauth_records WHERE vault_id=? AND kind='client' AND record_key=?`),
			vault, digest(account.Issuer)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
