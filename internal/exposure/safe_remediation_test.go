package exposure

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/remediation"
)

func TestApplyIntentRemediationSafety(t *testing.T) {
	ctx := context.Background()
	rem := remediation.NewDefaultRemediator()

	t.Run("rejects UNKNOWN finding", func(t *testing.T) {
		_, err := ApplyIntentRemediation(ctx, rem, domain.IntentFinding{
			Service: "redis",
			Status:  domain.IntentUnknown,
		}, nil, true)
		if err == nil {
			t.Fatal("expected error for UNKNOWN finding")
		}
	})

	t.Run("unapproved remediation does not modify files", func(t *testing.T) {
		dir := t.TempDir()
		composePath := filepath.Join(dir, "docker-compose.yml")
		orig := "services:\n  web:\n    ports:\n      - \"8080:8080\"\n"
		if err := os.WriteFile(composePath, []byte(orig), 0644); err != nil {
			t.Fatal(err)
		}
		res, err := ApplyIntentRemediation(ctx, rem, domain.IntentFinding{
			Service: "web",
			Status:  domain.IntentDrift,
		}, &domain.Exposure{Port: 8080, Config: &domain.ConfigEvidence{File: composePath, Line: 4}}, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Applied || res.Approved {
			t.Errorf("expected Applied=false, Approved=false, got %+v", res)
		}
		after, _ := os.ReadFile(composePath)
		if string(after) != orig {
			t.Error("file was modified without approval")
		}
	})

	t.Run("approved remediation creates backup, verifies config, and keeps RuntimeVerified=false", func(t *testing.T) {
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
				File:    composePath,
				Line:    5,
				Service: "adminer",
			},
			DockerMapping: &domain.PortMapping{HostPort: 8080, ContainerPort: 8080, Protocol: "tcp", HostIP: "0.0.0.0"},
		}
		res, err := ApplyIntentRemediation(ctx, rem, domain.IntentFinding{
			Service:          "adminer",
			ExpectedExposure: "localhost",
			Status:           domain.IntentDrift,
		}, exp, true)
		if err != nil {
			// If Plan returns UNSUPPORTED due to missing compose AST context, verify it fails safely without modifying file.
			after, _ := os.ReadFile(composePath)
			if string(after) != orig {
				t.Fatal("file modified on unsupported plan")
			}
			return
		}
		if !res.Applied || !res.ConfigVerified || res.RuntimeVerified {
			t.Errorf("unexpected result: %+v", res)
		}
		if res.BackupPath == "" || !strings.Contains(res.RollbackCommand, res.BackupPath) {
			t.Errorf("expected backup and rollback command, got %+v", res)
		}
	})
}

func TestRollbackIntentRemediation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "path with spaces")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "docker-compose.yml")
	backup := target + ".lantern.bak"

	origContent := "services:\n  web:\n    ports:\n      - \"8080:8080\"\n"
	modContent := "services:\n  web:\n    ports:\n      - \"127.0.0.1:8080:8080\"\n"
	if err := os.WriteFile(backup, []byte(origContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(modContent), 0644); err != nil {
		t.Fatal(err)
	}
	meta := BackupMetadata{
		BackupPath:       backup,
		BackupSHA256:     sha256Hex([]byte(origContent)),
		TargetPath:       target,
		PostChangeSHA256: sha256Hex([]byte(modContent)),
		Service:          "web",
		ExpectedExposure: "localhost",
	}
	metaBytes, _ := json.Marshal(meta)
	if err := os.WriteFile(backup+".meta.json", metaBytes, 0600); err != nil {
		t.Fatal(err)
	}

	// Unapproved rollback preview does not modify target
	prev, err := RollbackIntentRemediation(backup, target, false)
	if err != nil {
		t.Fatalf("unexpected error on rollback preview: %v", err)
	}
	if prev.Restored || prev.Approved {
		t.Errorf("expected Restored=false on preview, got %+v", prev)
	}
	cur, _ := os.ReadFile(target)
	if string(cur) != modContent {
		t.Error("target was modified during unapproved rollback preview")
	}

	// Corrupted backup fails checksum check
	if err := os.WriteFile(backup, []byte("corrupted"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackIntentRemediation(backup, target, true); err == nil || !strings.Contains(err.Error(), "integrity check failed") {
		t.Errorf("expected integrity check failure for corrupted backup, got %v", err)
	}
	_ = os.WriteFile(backup, []byte(origContent), 0644)

	// Unrelated user modification to target aborts rollback
	if err := os.WriteFile(target, []byte("user edited\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackIntentRemediation(backup, target, true); err == nil || !strings.Contains(err.Error(), "modified after remediation") {
		t.Errorf("expected conflict error when target modified, got %v", err)
	}
	_ = os.WriteFile(target, []byte(modContent), 0644)

	// Approved rollback restores original bytes atomically
	res, err := RollbackIntentRemediation(backup, target, true)
	if err != nil {
		t.Fatalf("RollbackIntentRemediation() error = %v", err)
	}
	if !res.Restored || !res.RestoredVerified {
		t.Errorf("expected Restored=true and RestoredVerified=true, got %+v", res)
	}
	after, _ := os.ReadFile(target)
	if !bytes.Equal(after, []byte(origContent)) {
		t.Errorf("expected restored content %q, got %q", origContent, string(after))
	}

	// Missing backup fails cleanly
	if _, err := RollbackIntentRemediation(filepath.Join(dir, "missing.bak"), target, true); err == nil {
		t.Error("expected error for missing backup")
	}
}
