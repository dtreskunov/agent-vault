package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/Infisical/agent-vault/internal/blindtunnel"
	"github.com/Infisical/agent-vault/internal/broker"
	"github.com/Infisical/agent-vault/internal/brokercore"
	"github.com/Infisical/agent-vault/internal/gatewayconfig"
	"github.com/Infisical/agent-vault/internal/headless"
	"github.com/Infisical/agent-vault/internal/statickeys"
	"github.com/Infisical/agent-vault/internal/store"
)

const installationServiceRoute = "/v1/installation/services/{service}"
const inferenceServiceID = "inference"
const inferenceServiceProvider = "minimax"
const inferenceServiceModel = "MiniMax-M4"
const inferenceCredentialKey = "INFERENCE_API_KEY"

var errInstallationService = errors.New("installation service vault is not exclusive to the host or has unexpected configuration")

type installationServiceConfig struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Endpoint string `json:"endpoint"`
	Vault    string `json:"vault"`
}

func installationServiceVault(serviceID string) string {
	return "hosted-service-" + serviceID
}

func installationServiceDefinition(serviceID, provider, model string) (broker.Service, bool) {
	if serviceID != inferenceServiceID || provider != inferenceServiceProvider || model != inferenceServiceModel {
		return broker.Service{}, false
	}
	return broker.Service{
		Name:      inferenceServiceID,
		Host:      "api.minimax.io",
		Path:      "/anthropic/v1/messages",
		HTTPSOnly: true,
		Auth:      broker.Auth{Type: "api-key", Key: inferenceCredentialKey, Header: "x-api-key"},
	}, true
}

func (s *Server) installationServiceConfig(ctx context.Context, serviceID string, vault *store.Vault) (*installationServiceConfig, *broker.Service, error) {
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
	if len(services) != 1 || len(keys) != 1 || keys[0].Key != inferenceCredentialKey || keys[0].Type != "static" {
		return nil, nil, errInstallationService
	}
	current := services[0]
	if current.Name != inferenceServiceID || current.Path != "" || !current.HTTPSOnly || !current.IsEnabled() ||
		len(current.Substitutions) != 0 {
		return nil, nil, errInstallationService
	}
	definition, ok := installationServiceDefinition(serviceID, inferenceServiceProvider, inferenceServiceModel)
	if !ok || definition.Host+definition.Path != current.Host || current.Path != "" ||
		!reflect.DeepEqual(current.Auth, definition.Auth) {
		return nil, nil, errInstallationService
	}
	selection := &installationServiceConfig{
		Provider: inferenceServiceProvider,
		Model:    inferenceServiceModel,
		Endpoint: definition.Host + definition.Path,
		Vault:    vault.Name,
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
	if serviceID != inferenceServiceID {
		http.NotFound(w, r)
		return
	}
	write := r.Method == http.MethodPut
	var input struct {
		Provider string `json:"provider"`
		Model    string `json:"model"`
		APIKey   string `json:"api_key"`
	}
	var service broker.Service
	if write {
		if !decodeManaged(w, r, &input) {
			return
		}
		var ok bool
		service, ok = installationServiceDefinition(serviceID, input.Provider, input.Model)
		if !ok || input.APIKey == "" || len(input.APIKey) > 16<<10 || strings.ContainsAny(input.APIKey, "\r\n\x00") {
			jsonError(w, http.StatusBadRequest, "Unsupported service configuration or invalid API key")
			return
		}
	}
	result, err := s.configureInstallationService(r.Context(), host.ID, serviceID, write, service, input.APIKey)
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

func (s *Server) configureInstallationService(ctx context.Context, hostID, serviceID string, write bool, service broker.Service, key string) (*installationServiceConfig, error) {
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
	_, err = s.staticKeys.PutSet(ctx, vault.ID, service, map[string]string{inferenceCredentialKey: key}, currentService == nil, revision)
	if errors.Is(err, statickeys.ErrPrecondition) || errors.Is(err, statickeys.ErrConflict) {
		return nil, errInstallationService
	}
	if err != nil {
		return nil, err
	}
	config, _, err := s.installationServiceConfig(ctx, serviceID, vault)
	return config, err
}
