package mcpauth

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Infisical/agent-vault/internal/oauthrelay"
)

func TestManagedMCPFreshRegistrationKeepsConnection(t *testing.T) {
	m, db, _ := testManager(t)
	a := newAuthority(t, m)
	ctx := context.Background()
	const id = "CONN_FRESH"
	user, library, _ := managedMCPFixture(t, m, db, id)
	before, oldClient := completeManagedMCP(t, m, a, user, library, id)

	started, err := m.StartConnection(ctx, library, user, id, "mcp_oauth", a.server.URL+"/mcp", "", "BananaClaw (Denis Treskunov)", []string{"read"}, true)
	if err != nil {
		t.Fatal(err)
	}
	current, err := m.ConnectionAccount(ctx, library, id)
	if err != nil || current.Client.ID != oldClient || current.AccessToken != before.AccessToken || current.RefreshToken != before.RefreshToken {
		t.Fatal("restarting sign-in changed the existing account", err)
	}
	code, newClient := a.code(t, started)
	if newClient == oldClient {
		t.Fatal("restarting sign-in reused the old registration")
	}
	result, err := m.Complete(ctx, oauthrelay.Input{State: started.State, Code: code, Issuer: a.server.URL, UserID: user}, func(string) error { return nil })
	if err != nil || result.Status != "connected" || result.ConnectionID != id {
		t.Fatal("fresh registration did not reconnect the same connection", err, result)
	}
	current, err = m.ConnectionAccount(ctx, library, id)
	if err != nil || current.Client.ID != newClient {
		t.Fatal("completed sign-in did not save the new registration", err)
	}
}

func TestManagedMCPClientDisplayNameReuseAndChange(t *testing.T) {
	m, db, _ := testManager(t)
	authority := newAuthority(t, m)
	ctx := context.Background()
	user, library, _ := managedMCPFixture(t, m, db, "CONN_NAMED")
	for _, name := range []string{"BananaClaw (Denis Treskunov)", "BananaClaw (Denis Treskunov)", "Other brand (Denis Treskunov)"} {
		if _, err := m.StartConnection(ctx, library, user, "CONN_NAMED", "mcp_oauth", authority.server.URL+"/mcp", "", name, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	authority.mu.Lock()
	registrations, names := authority.registrations, append([]string(nil), authority.names...)
	authority.mu.Unlock()
	if registrations != 2 || names[0] != "BananaClaw (Denis Treskunov)" || names[1] != "Other brand (Denis Treskunov)" {
		t.Fatal("registration display name was not propagated or reused", registrations, names)
	}
}

func TestManagedMCPNewestConsentAndDraftClientCleanup(t *testing.T) {
	m, db, _ := testManager(t)
	authority := newAuthority(t, m)
	ctx := context.Background()
	user, library, _ := managedMCPFixture(t, m, db, "CONN_DRAFT")
	first, err := m.StartConnection(ctx, library, user, "CONN_DRAFT", "mcp_oauth", authority.server.URL+"/mcp", "", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}

	second, err := m.StartConnection(ctx, library, user, "CONN_DRAFT", "mcp_oauth", authority.server.URL+"/mcp", "", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.ConnectionFlow(ctx, first.State); err != sql.ErrNoRows {
		t.Fatal("superseded consent remained usable", err)
	}
	if _, err = m.ConnectionFlow(ctx, second.State); err != nil {
		t.Fatal("latest consent was not retained", err)
	}
	if err = m.DisconnectConnection(ctx, library, "CONN_DRAFT"); err != nil {
		t.Fatal("draft client cleanup failed", err)
	}
	if _, err = m.ConnectionFlow(ctx, second.State); err != sql.ErrNoRows {
		t.Fatal("deleted draft retained a pending consent", err)
	}
	authority.mu.Lock()
	registrations, deletions, revocations := authority.registrations, authority.deletions, authority.revocations
	authority.mu.Unlock()
	if registrations != 1 || deletions != 1 || revocations != 0 {
		t.Fatal("draft lifecycle duplicated clients or revoked nonexistent tokens", registrations, deletions, revocations)
	}
}

func TestManagedMCPLocalDraftRemovalDoesNotContactProvider(t *testing.T) {
	m, db, _ := testManager(t)
	authority := newAuthority(t, m)
	ctx := context.Background()
	user, library, _ := managedMCPFixture(t, m, db, "CONN_LOCAL")
	start, err := m.StartConnection(ctx, library, user, "CONN_LOCAL", "mcp_oauth", authority.server.URL+"/mcp", "", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ForgetConnection(ctx, library, "CONN_LOCAL"); err != nil {
		t.Fatal(err)
	}
	if _, err = m.ConnectionFlow(ctx, start.State); err != sql.ErrNoRows {
		t.Fatal("removed draft retained pending consent", err)
	}
	authority.mu.Lock()
	defer authority.mu.Unlock()
	if authority.deletions != 0 || authority.revocations != 0 {
		t.Fatal("local draft removal contacted provider", authority.deletions, authority.revocations)
	}
}
