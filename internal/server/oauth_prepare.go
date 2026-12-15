package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Infisical/agent-vault/internal/gatewayconfig"
)

func (s *Server) PrepareGateway(ctx context.Context) error {
	if s.installationServicesErr != nil {
		return s.installationServicesErr
	}
	s.oauthPrepare.Do(func() {
		if s.mcpOAuth == nil {
			if db, _ := s.connectionSQL(); db != nil {
				s.oauthPrepareErr = fmt.Errorf("validating gateway before startup: OAuth configuration is invalid")
			}
			return
		}
		approved, err := s.validateInstallationVaults(ctx)
		if err != nil {
			s.oauthPrepareErr = fmt.Errorf("validating installation services before gateway startup: %w", err)
			return
		}
		if err := s.mcpOAuth.ValidateModel(ctx, gatewayconfig.Headless(), approved); err != nil {
			s.oauthPrepareErr = fmt.Errorf("validating OAuth model before gateway startup: %w", err)
		}

	})
	return s.oauthPrepareErr
}

func (s *Server) validateInstallationVaults(ctx context.Context) (map[string]bool, error) {
	approved := make(map[string]bool, len(s.installationServices))
	for id := range s.installationServices {
		vault, err := s.store.GetVault(ctx, installationServiceVault(id))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		config, _, err := s.installationServiceConfig(ctx, id, vault)
		if err != nil {
			return nil, fmt.Errorf("service %q: %w", id, err)
		}
		if config != nil {
			if err := s.installationServiceDenied(ctx, vault.ID); err != nil {
				return nil, fmt.Errorf("service %q: %w", id, err)
			}
			approved[vault.ID] = true
		}
	}
	return approved, nil
}
