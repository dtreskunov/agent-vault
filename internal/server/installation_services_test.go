package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInstallationServiceProvisioning(t *testing.T) {
	f := newManagedFixture(t)
	ctx := context.Background()
	const body = `{"provider":"minimax","model":"MiniMax-M4","api_key":"synthetic-first"}`
	const endpoint = "api.minimax.io/anthropic/v1/messages"
	const route = "/v1/installation/services/inference"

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
	if w := f.call("PUT", route, strings.Replace(body, "MiniMax-M4", "arbitrary-model", 1), ""); w.Code != http.StatusBadRequest {
		t.Fatal("unsupported model was accepted", w.Code)
	}
	if w := f.call("PUT", route, strings.Replace(body, `"minimax"`, `"unsupported"`, 1), ""); w.Code != http.StatusBadRequest {
		t.Fatal("unsupported provider was accepted", w.Code)
	}
	if w := f.call("PUT", route, strings.Replace(body, `"api_key"`, `"endpoint":"api.other.example/path","api_key"`, 1), ""); w.Code != http.StatusBadRequest {
		t.Fatal("caller-supplied endpoint was accepted", w.Code)
	}
	if w := f.call("PUT", "/v1/installation/services/arbitrary", body, ""); w.Code != http.StatusNotFound {
		t.Fatal("unsupported service was accepted", w.Code)
	}
	if w := f.call("PUT", route, body, ""); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "synthetic-") {
		t.Fatal("provisioning did not return only safe metadata", w.Code)
	}
	vault, err := f.db.GetVault(ctx, installationServiceVault(inferenceServiceID))
	if err != nil {
		t.Fatal(err)
	}
	provider := f.s.CredentialProvider()
	checkKey := func(want string) {
		t.Helper()
		got, err := provider.Inject(ctx, vault.ID, "api.minimax.io", 443, "/anthropic/v1/messages")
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
		{host: "other.example", port: 443, path: "/anthropic/v1/messages"},
		{host: "api.minimax.io", port: 80, path: "/anthropic/v1/messages"},
		{host: "api.minimax.io", port: 443, path: "/anthropic/v1/other"},
	} {
		if result, err := provider.Inject(ctx, vault.ID, target.host, target.port, target.path); err == nil || result != nil {
			t.Fatal("injected a credential outside its exact host/path/port", target)
		}
	}
	if w := f.call("PUT", route, strings.Replace(body, "synthetic-first", "synthetic-rotated", 1), ""); w.Code != http.StatusOK {
		t.Fatal("rotation failed", w.Code)
	}
	checkKey("synthetic-rotated")
	if result, err := provider.Inject(ctx, vault.ID, "api.minimax.io", 443, "/anthropic/v1/other"); err == nil || result != nil {
		t.Fatal("injected credentials on a different path")
	}
	for _, path := range []string{
		"/v1/credentials?vault=" + vault.Name,
		"/v1/vaults/" + vault.Name + "/services",
		"/v1/vaults/" + vault.Name + "/users",
	} {
		if w := f.call("GET", path, "", ""); w.Code != http.StatusNotFound {
			t.Fatal("legacy headless API is available", path, w.Code)
		}
	}
	if w := f.call("PUT", "/v1/managed-users", `{"installation_id":"install","subject":"owner","active":true,"role":"no-access","vault_grants":[{"vault":"`+vault.Name+`","role":"proxy"}]}`, ""); w.Code != http.StatusBadRequest {
		t.Fatal("managed user received installation service grant", w.Code)
	}
	if w := f.call("GET", route, "", ""); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), endpoint) || !strings.Contains(w.Body.String(), `"model":"MiniMax-M4"`) ||
		strings.Contains(w.Body.String(), "synthetic-") {
		t.Fatal("configuration read did not return only safe metadata", w.Code)
	}
	if err := f.db.GrantVaultRole(ctx, f.user, "user", vault.ID, "proxy"); err != nil {
		t.Fatal(err)
	}
	if w := f.call("GET", route, "", ""); w.Code != http.StatusConflict {
		t.Fatal("unexpected grant not rejected", w.Code)
	}
	if result, err := provider.Inject(ctx, vault.ID, "api.minimax.io", 443, "/anthropic/v1/messages"); err == nil || result != nil {
		t.Fatal("injected a credential after an unexpected grant")
	}
}
