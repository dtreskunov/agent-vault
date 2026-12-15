package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"reflect"
	"regexp"
	"strings"

	"github.com/Infisical/agent-vault/internal/blindtunnel"
	"github.com/Infisical/agent-vault/internal/broker"
	"github.com/Infisical/agent-vault/internal/brokercore"
	"github.com/Infisical/agent-vault/internal/gatewayconfig"
	"github.com/Infisical/agent-vault/internal/headless"
	"github.com/Infisical/agent-vault/internal/statickeys"
	"github.com/Infisical/agent-vault/internal/store"
	"golang.org/x/net/http/httpguts"
)

const installationServiceRoute = headless.InstallationServicePrefix + "{service}"
const installationServiceKey = "INSTALLATION_SERVICE_API_KEY"

var errInstallationService = errors.New("installation service vault is not exclusive to the host or has unexpected configuration")
var installationPathSegment = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

func validInstallationPath(pattern string) bool {
	if strings.Contains(pattern, "%") || broker.ValidatePath(pattern) != nil {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return true
	}
	return strings.Count(pattern, "*") == 1 && strings.Contains(pattern, "/*/")
}

func matchInstallationPath(pattern, requested string) bool {
	prefix, suffix, template := strings.Cut(pattern, "*")
	if !template {
		return requested == pattern
	}
	rest, matched := strings.CutPrefix(requested, prefix)
	if !matched {
		return false
	}
	value, matched := strings.CutSuffix(rest, suffix)
	return matched && installationPathSegment.MatchString(value)
}

type installationServiceScope struct {
	Endpoint string `json:"endpoint"`
	Header   string `json:"header"`
	Prefix   string `json:"prefix"`
}

type installationServiceConfig struct {
	installationServiceScope
	Vault string `json:"vault"`
}

func installationServiceVault(serviceID string) string {
	return "hosted-service-" + serviceID
}

func installationScope(service broker.Service) installationServiceScope {
	return installationServiceScope{Endpoint: service.MatcherPattern(), Header: service.Auth.Header, Prefix: service.Auth.Prefix}
}

func loadInstallationServices() (map[string]broker.Service, error) {
	const env = "AGENT_VAULT_INSTALLATION_SERVICES"
	raw := os.Getenv(env)
	if raw == "" || !gatewayconfig.Headless() {
		return nil, nil
	}
	var definitions []struct {
		ID     string `json:"id"`
		Host   string `json:"host"`
		Path   string `json:"path"`
		Header string `json:"header"`
		Prefix string `json:"prefix"`
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&definitions); err != nil || definitions == nil || d.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("%s must be a JSON array of installation service definitions", env)
	}
	services := make(map[string]broker.Service, len(definitions))
	for _, entry := range definitions {
		host := strings.ToLower(entry.Host)
		cleanPath := path.Clean(entry.Path)
		if cleanPath != "/" && strings.HasSuffix(entry.Path, "/") {
			cleanPath += "/"
		}
		if broker.ValidateSlug(entry.ID) != nil || strings.Contains(host, "*") || strings.TrimSpace(host) != host ||
			broker.ValidateHost(host) != nil || entry.Path != cleanPath || !validInstallationPath(entry.Path) ||
			!httpguts.ValidHeaderFieldName(entry.Header) || !httpguts.ValidHeaderFieldValue(entry.Prefix) {
			return nil, fmt.Errorf("%s contains an invalid service ID, exact HTTPS destination or authentication header", env)
		}
		header := strings.ToLower(entry.Header)
		switch header {
		case "host", "content-length", "connection", "transfer-encoding", "proxy-authorization", "upgrade", "te", "trailer":
			return nil, fmt.Errorf("%s cannot use a routing or framing header for authentication", env)
		}
		if _, duplicate := services[entry.ID]; duplicate {
			return nil, fmt.Errorf("%s repeats service %q", env, entry.ID)
		}
		services[entry.ID] = broker.Service{
			Name: entry.ID, Host: host, Path: entry.Path, HTTPSOnly: true,
			Auth: broker.Auth{Type: "api-key", Key: installationServiceKey, Header: header, Prefix: entry.Prefix},
		}
	}
	return services, nil
}

func (s *Server) installationServiceConfig(ctx context.Context, serviceID string, vault *store.Vault) (*installationServiceConfig, *broker.Service, error) {
	definition, approved := s.installationServices[serviceID]
	if !approved {
		return nil, nil, errInstallationService
	}
	host, err := s.store.GetAgentByName(ctx, headless.AgentName)
	if err != nil {
		return nil, nil, err
	}
	grants, err := s.store.ListVaultMembers(ctx, vault.ID)
	if err != nil {
		return nil, nil, err
	}
	if host.Status != "active" || host.Role != "owner" || vault.Name != installationServiceVault(serviceID) ||
		vault.Purpose != "group" || len(grants) != 1 || grants[0].ActorID != host.ID ||
		grants[0].ActorType != "agent" || grants[0].Role != "admin" {
		return nil, nil, errInstallationService
	}
	_, err = s.store.GetVaultCredentialStore(ctx, vault.ID)
	if !errors.Is(err, sql.ErrNoRows) {
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, errInstallationService
	}
	bindings, err := s.loadBindings(ctx, vault.ID)
	if err != nil {
		return nil, nil, err
	}
	if len(bindings) != 0 {
		return nil, nil, errInstallationService
	}
	cfg, err := s.store.GetBrokerConfig(ctx, vault.ID)
	if err != nil {
		return nil, nil, err
	}
	var services []broker.Service
	if err := json.Unmarshal([]byte(cfg.ServicesJSON), &services); err != nil {
		return nil, nil, err
	}
	keys, err := s.store.ListCredentials(ctx, vault.ID)
	if err != nil {
		return nil, nil, err
	}
	if len(services) == 0 && len(keys) == 0 {
		return nil, nil, nil
	}
	if len(services) != 1 || len(keys) != 1 || keys[0].Key != installationServiceKey || keys[0].Type != "static" {
		return nil, nil, errInstallationService
	}
	current := services[0]
	if current.Name != serviceID || current.Path != "" || !current.HTTPSOnly || !current.IsEnabled() ||
		len(current.Substitutions) != 0 || current.Host != definition.MatcherPattern() ||
		!reflect.DeepEqual(current.Auth, definition.Auth) {
		return nil, nil, errInstallationService
	}
	selection := &installationServiceConfig{
		installationServiceScope: installationScope(definition),
		Vault:                    vault.Name,
	}
	return selection, &definition, nil
}

func (s *Server) installationServiceDenied(ctx context.Context, vault string) error {
	mode, err := blindtunnel.Read(ctx, s.store, vault)
	if err != nil {
		return err
	}
	policy, err := readUnmatchedHostPolicy(ctx, s.store, vault)
	if err != nil {
		return err
	}
	if mode != blindtunnel.Deny || policy != brokercore.PolicyDeny {
		return errInstallationService
	}
	return nil
}

func (s *Server) handleInstallationService(w http.ResponseWriter, r *http.Request) {
	if !gatewayconfig.Headless() {
		http.NotFound(w, r)
		return
	}
	host := s.managedTransport(w, r)
	if host == nil {
		return
	}
	if s.staticKeys == nil {
		jsonError(w, http.StatusServiceUnavailable, "Installation service storage unavailable")
		return
	}
	serviceID := r.PathValue("service")
	service, approved := s.installationServices[serviceID]
	if !approved {
		http.NotFound(w, r)
		return
	}
	write := r.Method == http.MethodPut
	var input struct {
		installationServiceScope
		APIKey string `json:"api_key"`
	}
	if write {
		if !decodeManaged(w, r, &input) {
			return
		}
		input.Header = strings.ToLower(input.Header)
		if input.installationServiceScope != installationScope(service) {
			jsonError(w, http.StatusBadRequest, "Expected route does not match the operator-approved installation service")
			return
		}
		if input.APIKey == "" || len(input.APIKey) > 16<<10 || strings.ContainsAny(input.APIKey, "\r\n\x00") {
			jsonError(w, http.StatusBadRequest, "Invalid installation service API key")
			return
		}
	}
	result, err := s.configureInstallationService(r.Context(), host.ID, service, write, input.APIKey)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		jsonError(w, http.StatusNotFound, "Installation service is not configured")
	case errors.Is(err, errInstallationService):
		jsonError(w, http.StatusConflict, errInstallationService.Error())
	case err != nil:
		s.logger.Error("Installation service configuration failed", "service", serviceID, "err", err)
		jsonError(w, http.StatusInternalServerError, "Installation service configuration failed")
	default:
		jsonOK(w, result)
	}
}

func (s *Server) configureInstallationService(ctx context.Context, hostID string, service broker.Service, write bool, key string) (*installationServiceConfig, error) {
	serviceID := service.Name
	vaultName := installationServiceVault(serviceID)
	vault, err := s.store.GetVault(ctx, vaultName)
	if write && errors.Is(err, sql.ErrNoRows) {
		vault, err = s.store.CreateVault(ctx, vaultName)
		if err == nil {
			if err = s.store.GrantVaultRole(ctx, hostID, "agent", vault.ID, "admin"); err != nil {
				return nil, err
			}
			vault.Purpose = "group"
		}
	}
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVault(ctx, vault.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	currentConfig, currentService, err := s.installationServiceConfig(ctx, serviceID, vault)
	if err != nil {
		return nil, err
	}
	if !write {
		if currentConfig == nil {
			return nil, sql.ErrNoRows
		}
		if err := s.installationServiceDenied(ctx, vault.ID); err != nil {
			return nil, err
		}
		return currentConfig, nil
	}
	var revision string
	if currentService != nil {
		set, err := s.staticKeys.GetSet(ctx, vault.ID, serviceID)
		if err != nil {
			return nil, err
		}
		revision = set.Revision
	}
	if _, err := blindtunnel.Update(ctx, s.store, vault.ID, string(blindtunnel.Deny)); err != nil {
		return nil, err
	}
	if err := s.store.SetVaultSetting(ctx, vault.ID, settingUnmatchedHostPolicy, string(brokercore.PolicyDeny)); err != nil {
		return nil, err
	}
	_, err = s.staticKeys.PutSet(ctx, vault.ID, service, map[string]string{installationServiceKey: key}, currentService == nil, revision)
	if errors.Is(err, statickeys.ErrPrecondition) || errors.Is(err, statickeys.ErrConflict) {
		return nil, errInstallationService
	}
	if err != nil {
		return nil, err
	}
	config, _, err := s.installationServiceConfig(ctx, serviceID, vault)
	return config, err
}
