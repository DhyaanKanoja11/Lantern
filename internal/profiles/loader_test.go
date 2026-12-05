package profiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
)

func TestLoadAllInitialProfiles(t *testing.T) {
	root := filepath.Join("..", "..", "profiles")
	list, err := LoadDir(root)
	if err != nil {
		t.Fatalf("LoadDir(%q) error = %v", root, err)
	}
	if len(list) != 15 {
		t.Fatalf("expected 15 initial profiles, got %d", len(list))
	}

	byID := make(map[string]Profile, len(list))
	for _, p := range list {
		byID[p.ID] = p
	}

	expectedIDs := []string{
		"postgresql", "redis", "mariadb",
		"jellyfin", "immich", "plex",
		"nextcloud", "vaultwarden", "syncthing",
		"home-assistant", "grafana", "prometheus",
		"caddy", "traefik", "adguard-home",
	}
	for _, id := range expectedIDs {
		if _, ok := byID[id]; !ok {
			t.Errorf("missing expected profile %q", id)
		}
	}

	t.Run("image-based detection", func(t *testing.T) {
		p, reason := Detect(list, domain.Container{Image: "postgres:16-alpine"})
		if p == nil || p.ID != "postgresql" {
			t.Fatalf("expected postgresql, got %v (%s)", p, reason)
		}

		p2, reason2 := Detect(list, domain.Container{Image: "ghcr.io/immich-app/immich-server:release"})
		if p2 == nil || p2.ID != "immich" {
			t.Fatalf("expected immich, got %v (%s)", p2, reason2)
		}

		// Registry hostname with port + SHA-256 digest
		p3, reason3 := Detect(list, domain.Container{Image: "localhost:5000/postgres@sha256:abcdef123456"})
		if p3 == nil || p3.ID != "postgresql" {
			t.Fatalf("expected postgresql for registry with port+digest, got %v (%s)", p3, reason3)
		}

		// Similar-name false positive must remain unknown
		p4, _ := Detect(list, domain.Container{Image: "prometheuscommunity/postgres-exporter:latest"})
		if p4 != nil {
			t.Errorf("expected nil for similar-name postgres-exporter, got %+v", p4)
		}
	})

	t.Run("embedded profiles match disk profiles", func(t *testing.T) {
		emb, err := LoadEmbedded()
		if err != nil {
			t.Fatalf("LoadEmbedded() error = %v", err)
		}
		if len(emb) != 15 {
			t.Errorf("expected 15 embedded profiles, got %d", len(emb))
		}
	})

	t.Run("unknown application", func(t *testing.T) {
		p, reason := Detect(list, domain.Container{Image: "myorg/custom-app:latest"})
		if p != nil || reason != "unknown application" {
			t.Errorf("expected nil/unknown application, got %v (%s)", p, reason)
		}
	})

	t.Run("ambiguous detection", func(t *testing.T) {
		dup := append([]Profile{}, list...)
		dup = append(dup, Profile{
			Version: 1, ID: "postgres-fork", Name: "Fork", DocsURL: "https://example.com",
			Images: []string{"postgres"}, SuggestedExposure: "container-only",
		})
		p, reason := Detect(dup, domain.Container{Image: "postgres:16"})
		if p != nil || reason == "" {
			t.Errorf("expected ambiguous nil result, got %v (%s)", p, reason)
		}
	})
}

func TestProfileValidationAndDuplicateRejection(t *testing.T) {
	dir := t.TempDir()
	p1 := "version: 1\nid: dup\nname: One\ndocs_url: https://example.com\nimages: [nginx]\nsuggested_exposure: lan\nlast_verified: 2026-12-05\n"
	p2 := "version: 1\nid: dup\nname: Two\ndocs_url: https://example.com\nimages: [caddy]\nsuggested_exposure: public\nlast_verified: 2026-12-05\n"
	_ = os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(p1), 0644)
	_ = os.WriteFile(filepath.Join(dir, "b.yaml"), []byte(p2), 0644)

	if _, err := LoadDir(dir); err == nil {
		t.Fatal("expected duplicate profile id error")
	}

	invalid := Profile{Version: 1, ID: "bad", Name: "Bad", DocsURL: "https://example.com", Images: []string{"x"}, SuggestedExposure: "invalid"}
	if err := invalid.Validate(); err == nil {
		t.Fatal("expected invalid suggested_exposure error")
	}
}
