package exposure

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
)

func TestBuildRemediationPreviewScenarios(t *testing.T) {
	ctx := context.Background()

	t.Run("1. container-only with published port", func(t *testing.T) {
		p := BuildRemediationPreview(ctx, domain.IntentFinding{
			Service:          "postgres",
			Project:          "infra",
			ExpectedExposure: "container-only",
			ObservedExposure: "LOOPBACK_ONLY",
			Status:           domain.IntentDrift,
			Ports:            []string{"5432/tcp"},
			Reason:           "host-published port violates container-only intent",
		}, &domain.Exposure{
			Config: &domain.ConfigEvidence{File: "docker-compose.yml", Line: 14},
		})
		if !p.Supported || !strings.Contains(p.ProposedCorrection, "Remove") {
			t.Errorf("expected supported removal preview, got %+v", p)
		}
	})

	t.Run("2. LAN-intended with wildcard binding does not blindly convert to localhost", func(t *testing.T) {
		p := BuildRemediationPreview(ctx, domain.IntentFinding{
			Service:          "jellyfin",
			ExpectedExposure: "lan",
			ObservedExposure: "MULTI_INTERFACE",
			Status:           domain.IntentDrift,
			Ports:            []string{"8096/tcp"},
		}, nil)
		if !p.Supported || strings.Contains(p.ProposedCorrection, "127.0.0.1") {
			t.Errorf("expected LAN IP binding recommendation (not 127.0.0.1), got %+v", p)
		}
	})

	t.Run("3. localhost-intended with wildcard binding produces exact YAML diff without modifying file", func(t *testing.T) {
		dir := t.TempDir()
		composePath := filepath.Join(dir, "docker-compose.yml")
		orig := "services:\n  adminer:\n    image: adminer\n    ports:\n      - \"8080:8080\"\n"
		if err := os.WriteFile(composePath, []byte(orig), 0644); err != nil {
			t.Fatal(err)
		}

		exp := &domain.Exposure{
			Port:        8080,
			Protocol:    "tcp",
			BindAddress: "0.0.0.0",
			Config: &domain.ConfigEvidence{
				File: composePath,
				Line: 5,
			},
		}
		p := BuildRemediationPreview(ctx, domain.IntentFinding{
			Service:          "adminer",
			ExpectedExposure: "localhost",
			ObservedExposure: "MULTI_INTERFACE",
			Status:           domain.IntentDrift,
			Ports:            []string{"8080/tcp"},
		}, exp)
		if !p.Supported || !strings.Contains(p.ProposedCorrection, "127.0.0.1") {
			t.Errorf("expected supported 127.0.0.1 preview, got %+v", p)
		}

		// Verify file was not modified
		after, err := os.ReadFile(composePath)
		if err != nil || string(after) != orig {
			t.Errorf("preview modified file on disk!")
		}
	})

	t.Run("4. VPN-intended with incorrect interface binding", func(t *testing.T) {
		p := BuildRemediationPreview(ctx, domain.IntentFinding{
			Service:          "vaultwarden",
			ExpectedExposure: "vpn",
			ObservedExposure: "LAN_REACHABLE",
			Status:           domain.IntentDrift,
			Ports:            []string{"8000/tcp"},
		}, nil)
		if !p.Supported || !strings.Contains(p.ProposedCorrection, "VPN") {
			t.Errorf("expected VPN IP binding recommendation, got %+v", p)
		}
	})

	t.Run("5. public-intended consistent MATCH requires no change", func(t *testing.T) {
		p := BuildRemediationPreview(ctx, domain.IntentFinding{
			Service:          "caddy",
			ExpectedExposure: "public",
			ObservedExposure: "MULTI_INTERFACE",
			Status:           domain.IntentMatch,
		}, nil)
		if p.Supported {
			t.Errorf("expected Supported=false for MATCH, got %+v", p)
		}
	})

	t.Run("6. UNKNOWN does not invent a correction", func(t *testing.T) {
		p := BuildRemediationPreview(ctx, domain.IntentFinding{
			Service:          "redis",
			ExpectedExposure: "localhost",
			ObservedExposure: "unknown",
			Status:           domain.IntentUnknown,
			Reason:           "no matching running container found",
		}, nil)
		if p.Supported || !strings.Contains(p.Reason, "UNKNOWN") {
			t.Errorf("expected Supported=false and UNKNOWN explanation, got %+v", p)
		}
	})
}
