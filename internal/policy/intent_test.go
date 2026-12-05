package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServicePolicyValidation(t *testing.T) {
	t.Run("valid service policy with project and per-port override", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, ".lantern.yaml")
		content := `version: 1
policy:
  fail_on_wildcard: true
services:
  postgres:
    match:
      service: postgres
      project: infrastructure
    expected_exposure: container-only
    ports:
      "5432/tcp": container-only
  jellyfin:
    match:
      service: jellyfin
    expected_exposure: lan
`
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadFile(p)
		if err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
		if len(cfg.Services) != 2 {
			t.Fatalf("expected 2 services, got %d", len(cfg.Services))
		}
		if got := cfg.Services["postgres"].ResolveExpectedExposure(5432, "tcp"); got != ExposureContainerOnly {
			t.Errorf("expected container-only, got %s", got)
		}
	})

	t.Run("existing config with no services section", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, ".lantern.yaml")
		content := `version: 1
policy:
  fail_on_wildcard: false
  ignore_ports: [80, 443]
`
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadFile(p)
		if err != nil {
			t.Fatalf("expected valid legacy config, got error: %v", err)
		}
		if len(cfg.Services) != 0 {
			t.Errorf("expected 0 services, got %d", len(cfg.Services))
		}
	})

	t.Run("invalid exposure value", func(t *testing.T) {
		cfg := &Config{
			Version: 1,
			Services: map[string]ServicePolicy{
				"web": {Match: ServiceMatch{Service: "web"}, ExpectedExposure: "internet"},
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for invalid expected_exposure")
		}
	})

	t.Run("missing service match", func(t *testing.T) {
		cfg := &Config{
			Version: 1,
			Services: map[string]ServicePolicy{
				"web": {ExpectedExposure: ExposureLAN},
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for missing match.service")
		}
	})

	t.Run("duplicate match declaration", func(t *testing.T) {
		cfg := &Config{
			Version: 1,
			Services: map[string]ServicePolicy{
				"a": {Match: ServiceMatch{Service: "db"}, ExpectedExposure: ExposureLocalhost},
				"b": {Match: ServiceMatch{Service: "db"}, ExpectedExposure: ExposureLAN},
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for duplicate match")
		}
	})

	t.Run("invalid port key", func(t *testing.T) {
		cfg := &Config{
			Version: 1,
			Services: map[string]ServicePolicy{
				"web": {
					Match:            ServiceMatch{Service: "web"},
					ExpectedExposure: ExposureLAN,
					Ports:            map[string]ExpectedExposure{"8080": ExposureLocalhost},
				},
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for port key without protocol")
		}
	})
}
