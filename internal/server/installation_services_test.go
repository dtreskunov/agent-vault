package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Infisical/agent-vault/internal/gatewayconfig"
	"github.com/Infisical/agent-vault/internal/notify"
)

const serviceApprovals = `[
  {"id":"shared-api","host":"api.example.test","path":"/v1/submit","header":"x-api-key"},
  {"id":"email","host":"other.example.test","path":"/v2/run","header":"Authorization","prefix":"Bearer "}
]`

func TestInstallationServiceProvisioning(t *testing.T) {
	file := filepath.Join(t.TempDir(), "installation-services.json")
	if err := os.WriteFile(file, []byte(serviceApprovals), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_VAULT_INSTALLATION_SERVICES", "")
	t.Setenv("AGENT_VAULT_INSTALLATION_SERVICES_FILE", file)
	if err := gatewayconfig.Load(""); err != nil {
		t.Fatal(err)
	}
	f := newManagedFixture(t)
	ctx := context.Background()
	const host = "api.example.test"
	const path = "/v1/submit"
	const endpoint = host + path
	const route = "/v1/installation/services/shared-api"
	const body = `{"endpoint":"` + endpoint + `","header":"x-api-key","api_key":"synthetic-first"}`

	if w := f.call("GET", route, "", ""); w.Code != http.StatusNotFound {
		t.Fatal("unconfigured service", w.Code)
	}
	_, other, err := f.db.CreateAgentWithGrantsAndToken(ctx, "another-owner", "", "owner", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("PUT", route, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+other.ID)
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("another owner configured installation service", w.Code)
	}
	for _, mismatch := range []string{
		strings.Replace(body, endpoint, "other.example.test/v2/run", 1),
		strings.Replace(body, "x-api-key", "authorization", 1),
		strings.Replace(body, `"api_key"`, `"provider":"unknown","api_key"`, 1),
	} {
		if w := f.call("PUT", route, mismatch, ""); w.Code != http.StatusBadRequest {
			t.Fatal("caller changed operator-approved configuration", w.Code)
		}
	}
	if w := f.call("PUT", "/v1/installation/services/arbitrary", body, ""); w.Code != http.StatusNotFound {
		t.Fatal("unsupported service was accepted", w.Code)
	}
	if w := f.call("GET", route, "", ""); w.Code != http.StatusNotFound {
		t.Fatal("rejected configuration created a service", w.Code)
	}
	if w := f.call("PUT", route, body, ""); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "synthetic-") {
		t.Fatal("provisioning did not return only safe metadata", w.Code)
	}
	vault, err := f.db.GetVault(ctx, installationServiceVault("shared-api"))
	if err != nil {
		t.Fatal(err)
	}
	provider := f.s.CredentialProvider()
	checkKey := func(want string) {
		t.Helper()
		got, err := provider.Inject(ctx, vault.ID, host, 443, path)
		if err != nil || got == nil || !got.HTTPSOnly || got.Headers["x-api-key"] != want {
			t.Fatal("credential injection failed", err)
		}
	}
	checkKey("synthetic-first")
	for _, target := range []struct {
		host string
		port int
		path string
	}{
		{host: "other.example.test", port: 443, path: path},
		{host: host, port: 80, path: path},
		{host: host, port: 443, path: "/v1/other"},
	} {
		if result, err := provider.Inject(ctx, vault.ID, target.host, target.port, target.path); err == nil || result != nil {
			t.Fatal("injected a credential outside its exact host/path/port", target)
		}
	}
	if w := f.call("PUT", route, strings.Replace(body, "synthetic-first", "synthetic-rotated", 1), ""); w.Code != http.StatusOK {
		t.Fatal("rotation failed", w.Code)
	}
	checkKey("synthetic-rotated")
	if err := New("127.0.0.1:0", f.db, make([]byte, 32), notify.New(nil), true,
		"http://127.0.0.1:14321", slog.New(slog.DiscardHandler)).PrepareGateway(ctx); err != nil {
		t.Fatal("restart rejected a previously provisioned installation key", err)
	}
	if w := f.call("PUT", route, strings.Replace(body, endpoint, "other.example.test/v2/run", 1), ""); w.Code != http.StatusBadRequest {
		t.Fatal("redirected existing credential", w.Code)
	}
	checkKey("synthetic-rotated")
	for _, path := range []string{
		"/v1/credentials?vault=" + vault.Name,
		"/v1/vaults/" + vault.Name + "/services",
		"/v1/vaults/" + vault.Name + "/users",
		route + "/credentials",
	} {
		if w := f.call("GET", path, "", ""); w.Code != http.StatusNotFound {
			t.Fatal("legacy headless API is available", path, w.Code)
		}
	}
	if w := f.call("PUT", "/v1/managed-users", `{"installation_id":"install","subject":"owner","active":true,"role":"no-access","vault_grants":[{"vault":"`+vault.Name+`","role":"proxy"}]}`, ""); w.Code != http.StatusBadRequest {
		t.Fatal("managed user received installation service grant", w.Code)
	}
	if w := f.call("GET", route, "", ""); w.Code != http.StatusOK {
		t.Fatal("could not read configuration", w.Code)
	} else {
		var fields map[string]string
		err := json.Unmarshal(w.Body.Bytes(), &fields)
		if err != nil || len(fields) != 4 || fields["endpoint"] != endpoint || fields["header"] != "x-api-key" ||
			fields["prefix"] != "" || fields["vault"] != vault.Name {
			t.Fatal("configuration read did not return only safe metadata")
		}
	}
	if err := f.db.GrantVaultRole(ctx, f.user, "user", vault.ID, "proxy"); err != nil {
		t.Fatal(err)
	}
	if err := New("127.0.0.1:0", f.db, make([]byte, 32), notify.New(nil), true,
		"http://127.0.0.1:14321", slog.New(slog.DiscardHandler)).PrepareGateway(ctx); err == nil {
		t.Fatal("restart accepted an installation vault with unexpected membership")
	}
	if w := f.call("GET", route, "", ""); w.Code != http.StatusConflict {
		t.Fatal("unexpected grant not rejected", w.Code)
	}
	if result, err := provider.Inject(ctx, vault.ID, host, 443, path); err == nil || result != nil {
		t.Fatal("injected a credential after an unexpected grant")
	}
}

func TestInstallationServiceApprovalChangesFailClosed(t *testing.T) {
	t.Setenv("AGENT_VAULT_INSTALLATION_SERVICES", serviceApprovals)
	f := newManagedFixture(t)
	ctx := context.Background()
	const route = "/v1/installation/services/email"
	const host = "other.example.test"
	const path = "/v2/run"
	const body = `{"endpoint":"` + host + path + `","header":"authorization","prefix":"Bearer ","api_key":"synthetic-key"}`
	if w := f.call("PUT", route, body, ""); w.Code != http.StatusOK {
		t.Fatal("could not provision second approved service", w.Code)
	}
	vault, err := f.db.GetVault(ctx, installationServiceVault("email"))
	if err != nil {
		t.Fatal(err)
	}
	injected, err := f.s.CredentialProvider().Inject(ctx, vault.ID, host, 443, path)
	if err != nil || injected == nil || injected.Headers["authorization"] != "Bearer synthetic-key" {
		t.Fatal("configured authorization prefix was not applied", err)
	}
	t.Setenv("AGENT_VAULT_INSTALLATION_SERVICES", strings.Replace(serviceApprovals, path, "/v2/new", 1))
	f.s.installationServices, err = loadInstallationServices()
	if err != nil {
		t.Fatal(err)
	}
	if w := f.call("GET", route, "", ""); w.Code != http.StatusConflict {
		t.Fatal("changed approval accepted stored configuration", w.Code)
	}
	if w := f.call("PUT", route, strings.Replace(body, path, "/v2/new", 1), ""); w.Code != http.StatusConflict {
		t.Fatal("changed approval silently redirected existing service", w.Code)
	}
	for _, target := range []string{path, "/v2/new"} {
		if result, err := f.s.CredentialProvider().Inject(ctx, vault.ID, host, 443, target); err == nil || result != nil {
			t.Fatal("injected a credential after approval changed", target)
		}
	}
	f.s.installationServices = nil
	if w := f.call("PUT", route, body, ""); w.Code != http.StatusNotFound {
		t.Fatal("service without approval was available", w.Code)
	}
	if result, err := f.s.CredentialProvider().Inject(ctx, vault.ID, host, 443, path); err == nil || result != nil {
		t.Fatal("injected a credential without an approved service")
	}
}

func TestInstallationServiceInvalidApprovalBlocksStartup(t *testing.T) {
	for _, approval := range []string{
		strings.Replace(serviceApprovals, "api.example.test", "*.example.test", 1),
		strings.Replace(serviceApprovals, "/v1/submit", "/v1/*", 1),
		strings.Replace(serviceApprovals, "/v1/submit", "//", 1),
		strings.Replace(serviceApprovals, "x-api-key", "Host", 1),
		strings.Replace(serviceApprovals, `"id":"email"`, `"id":"shared-api"`, 1),
		serviceApprovals + "{}",
	} {
		t.Setenv("AGENT_VAULT_INSTALLATION_SERVICES", approval)
		f := newManagedFixture(t)
		if err := f.s.PrepareGateway(context.Background()); err == nil {
			t.Fatal("invalid operator configuration was accepted")
		}
	}
}

func TestInstallationServicePathTemplateAcceptsOnlyOneSafeSegment(t *testing.T) {
	t.Setenv("AGENT_VAULT_INSTALLATION_SERVICES", `[{"id":"speech","host":"api.example.test","path":"/speech/*/stream","header":"xi-api-key"}]`)
	f := newManagedFixture(t)
	ctx := context.Background()
	const route = "/v1/installation/services/speech"
	if w := f.call("PUT", route, `{"endpoint":"api.example.test/speech/*/stream","header":"xi-api-key","api_key":"synthetic-key"}`, ""); w.Code != http.StatusOK {
		t.Fatal("could not provision operator-approved template", w.Code)
	}
	vault, err := f.db.GetVault(ctx, installationServiceVault("speech"))
	if err != nil {
		t.Fatal(err)
	}
	provider := f.s.CredentialProvider()
	injected, err := provider.Inject(ctx, vault.ID, "api.example.test", 443, "/speech/Voice_12-x/stream")
	if err != nil || injected == nil || injected.Headers["xi-api-key"] != "synthetic-key" {
		t.Fatal("valid dynamic path did not receive authentication", err)
	}
	for _, path := range []string{
		"/speech//stream", "/speech/a/b/stream", "/speech/%2f/stream",
		"/speech/../stream", "/speech/a/stream/timing", "/speech/" + strings.Repeat("x", 81) + "/stream",
	} {
		if got, err := provider.Inject(ctx, vault.ID, "api.example.test", 443, path); got != nil || err == nil {
			t.Fatal("unexpected route allowed", path)
		}
	}
}
