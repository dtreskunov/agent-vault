package socketsessions

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"testing"

	"github.com/Infisical/agent-vault/internal/store"
)

func TestHostRevocationPreservesOtherHosts(t *testing.T) {
	f := setup(t)
	first := f.create(t)
	entry := f.manager.items[first.ID]
	ctx := context.Background()
	_, token, err := f.db.CreateAgentWithGrantsAndToken(ctx, "other-host", "", "member",
		[]store.AgentVaultGrantSpec{{VaultID: f.vault.ID, Role: "proxy"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.token = token.ID
	second := f.create(t)
	if err := f.db.RevokeVaultAccess(ctx, entry.owner, f.vault.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.RevokeHost(ctx, f.vault.ID, entry.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.GetSession(ctx, entry.token); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("host's scoped token was not revoked: %v", err)
	}
	if _, err := os.Lstat(first.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("host's socket was not removed: %v", err)
	}
	if _, err := os.Lstat(second.SocketPath); err != nil {
		t.Fatalf("other host's socket was removed: %v", err)
	}
}

func TestManagedGroupDeletionRevokesSocketCapabilities(t *testing.T) {
	f := setup(t)
	first := f.create(t)
	second := f.create(t)
	firstToken := f.manager.items[first.ID].token
	if err := f.manager.RevokeVault(context.Background(), f.vault.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.manager.items) != 0 {
		t.Fatal("group socket bindings remained in memory")
	}
	for _, item := range []Item{first, second} {
		if _, err := os.Lstat(item.SocketPath); !os.IsNotExist(err) {
			t.Fatal("group socket path remained", err)
		}
		if conn, err := net.Dial("unix", item.SocketPath); err == nil {
			conn.Close()
			t.Fatal("deleted group socket accepted a new client")
		}
	}
	if _, err := f.db.GetSession(context.Background(), firstToken); err == nil {
		t.Fatal("deleted group socket token remained active")
	}
	w := f.call("GET", "/v1/socket-sessions", "")
	if w.Code != 200 || w.Body.String() != "{\"items\":[]}\n" {
		t.Fatal("deleted socket bindings remained listed", w.Code, w.Body)
	}
}
