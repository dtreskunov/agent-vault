package statickeys

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Infisical/agent-vault/internal/crypto"
	"github.com/Infisical/agent-vault/internal/store"
)

func TestUsageTracksCredentialLifecycle(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	vault, err := db.GetVault(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, d := db.GatewaySQL()
	r := New(sqlDB, d)
	ct, nonce, err := crypto.Encrypt([]byte("synthetic"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	cred, err := db.SetCredential(ctx, vault.ID, "TEST_KEY", ct, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Touch(ctx, cred); err != nil {
		t.Fatal(err)
	}
	if err := r.Touch(ctx, cred); err != nil {
		t.Fatal(err)
	}
	usage, err := r.Usage(ctx, vault.ID)
	if err != nil || usage["TEST_KEY"] == nil {
		t.Fatalf("usage not persisted: %v", err)
	}
	if err := db.DeleteCredential(ctx, vault.ID, "TEST_KEY"); err != nil {
		t.Fatal(err)
	}
	usage, err = r.Usage(ctx, vault.ID)
	if err != nil || len(usage) != 0 {
		t.Fatalf("deleted credential usage survived cascade: %v", err)
	}
}
