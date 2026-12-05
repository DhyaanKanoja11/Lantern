package exposure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/remediation"
	"gopkg.in/yaml.v3"
)

// BackupMetadata stores cryptographic checksums for backup integrity and rollback conflict detection.
type BackupMetadata struct {
	BackupPath       string `json:"backup_path"`
	BackupSHA256     string `json:"backup_sha256"`
	TargetPath       string `json:"target_path"`
	PostChangeSHA256 string `json:"post_change_sha256"`
	Service          string `json:"service"`
	ExpectedExposure string `json:"expected_exposure"`
}

// SafeRemediationResult records the outcome of an approved Exposure Intent remediation.
// ConfigVerified and RuntimeVerified are tracked separately because containers are never restarted automatically.
type SafeRemediationResult struct {
	Approved        bool              `json:"approved"`
	Applied         bool              `json:"applied"`
	ConfigVerified  bool              `json:"config_verified"`
	RuntimeVerified bool              `json:"runtime_verified"`
	BackupPath      string            `json:"backup_path,omitempty"`
	BackupSHA256    string            `json:"backup_sha256,omitempty"`
	RollbackCommand string            `json:"rollback_command,omitempty"`
	FixResult       *domain.FixResult `json:"fix_result,omitempty"`
	Summary         string            `json:"summary"`
}

// ApplyIntentRemediation safely applies a user-approved Exposure Intent correction using Plan -> Apply.
// It never restarts containers, never modifies firewalls, and never applies UNKNOWN findings.
func ApplyIntentRemediation(ctx context.Context, rem remediation.Remediator, f domain.IntentFinding, exp *domain.Exposure, approved bool) (*SafeRemediationResult, error) {
	if f.Status == domain.IntentUnknown {
		return nil, fmt.Errorf("cannot remediate UNKNOWN finding for %s: insufficient evidence", f.Service)
	}
	if f.Status == domain.IntentMatch {
		return &SafeRemediationResult{
			Approved: approved,
			Applied:  false,
			Summary:  fmt.Sprintf("service %s already matches %s intent; no changes needed", f.Service, f.ExpectedExposure),
		}, nil
	}
	if !approved {
		return &SafeRemediationResult{
			Approved: false,
			Applied:  false,
			Summary:  "remediation not approved; no files modified",
		}, nil
	}
	if rem == nil {
		rem = remediation.NewDefaultRemediator()
	}
	if exp == nil {
		return nil, fmt.Errorf("cannot remediate %s: exposure evidence is required", f.Service)
	}

	plan, err := rem.Plan(ctx, exp)
	if err != nil {
		return nil, fmt.Errorf("failed to plan remediation: %w", err)
	}
	if plan.Status != domain.RemediationSupported {
		return nil, fmt.Errorf("automatic remediation unsupported for %s (status: %s): %s", f.Service, plan.Status, plan.Reason)
	}

	fixRes, err := rem.Apply(ctx, plan)
	if err != nil {
		return nil, fmt.Errorf("failed to apply remediation: %w", err)
	}

	// Reopen and parse updated YAML to verify configuration semantically.
	updated, readErr := os.ReadFile(plan.File)
	configVerified := false
	if readErr == nil {
		var parsed any
		if yaml.Unmarshal(updated, &parsed) == nil && strings.Contains(string(updated), strings.TrimSpace(plan.After)) {
			configVerified = true
		}
	}

	// Record cryptographic checksums for backup integrity and rollback conflict protection.
	backupFP, bErr := remediation.ComputeFingerprint(fixRes.BackupPath)
	targetFP, tErr := remediation.ComputeFingerprint(plan.File)
	backupSHA := ""
	if bErr == nil && tErr == nil {
		backupSHA = backupFP.SHA256
		meta := BackupMetadata{
			BackupPath:       fixRes.BackupPath,
			BackupSHA256:     backupFP.SHA256,
			TargetPath:       plan.File,
			PostChangeSHA256: targetFP.SHA256,
			Service:          f.Service,
			ExpectedExposure: f.ExpectedExposure,
		}
		if metaBytes, mErr := json.MarshalIndent(meta, "", "  "); mErr == nil {
			_ = os.WriteFile(fixRes.BackupPath+".meta.json", metaBytes, 0600)
		}
	}

	return &SafeRemediationResult{
		Approved:        true,
		Applied:         true,
		ConfigVerified:  configVerified,
		RuntimeVerified: false,
		BackupPath:      fixRes.BackupPath,
		BackupSHA256:    backupSHA,
		RollbackCommand: fmt.Sprintf("lantern fix --rollback %q", fixRes.BackupPath),
		FixResult:       fixRes,
		Summary:         fmt.Sprintf("updated %s (backup: %s); runtime unchanged until you explicitly redeploy with 'docker compose up -d'", plan.File, fixRes.BackupPath),
	}, nil
}

// RollbackResult records the outcome of a cross-platform backup restoration.
type RollbackResult struct {
	Approved         bool   `json:"approved"`
	Restored         bool   `json:"restored"`
	RestoredVerified bool   `json:"restored_verified"`
	BackupPath       string `json:"backup_path"`
	TargetPath       string `json:"target_path"`
	Summary          string `json:"summary"`
}

// RollbackIntentRemediation atomically restores a checksum-verified backup to targetPath when explicitly approved.
// It aborts if the backup is corrupted or if targetPath was modified or deleted since remediation.
func RollbackIntentRemediation(backupPath, targetPath string, approved bool) (*RollbackResult, error) {
	metaBytes, err := os.ReadFile(backupPath + ".meta.json")
	if err != nil {
		return nil, fmt.Errorf("missing backup metadata %s.meta.json: %w", backupPath, err)
	}
	var meta BackupMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return nil, fmt.Errorf("invalid backup metadata: %w", err)
	}
	if targetPath == "" {
		targetPath = meta.TargetPath
	}

	backupData, err := os.ReadFile(backupPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read backup %s: %w", backupPath, err)
	}
	if len(backupData) == 0 {
		return nil, fmt.Errorf("backup %s is empty; refusing to overwrite %s", backupPath, targetPath)
	}
	actualBackupSum := sha256Hex(backupData)
	if actualBackupSum != meta.BackupSHA256 {
		return nil, fmt.Errorf("backup integrity check failed for %s: expected sha256 %s, got %s", backupPath, meta.BackupSHA256, actualBackupSum)
	}

	targetData, err := os.ReadFile(targetPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read target file %s (may have been deleted): %w", targetPath, err)
	}
	actualTargetSum := sha256Hex(targetData)
	if actualTargetSum != meta.PostChangeSHA256 {
		return nil, fmt.Errorf("target file %s was modified after remediation; refusing to overwrite user changes", targetPath)
	}

	if !approved {
		return &RollbackResult{
			Approved:   false,
			Restored:   false,
			BackupPath: backupPath,
			TargetPath: targetPath,
			Summary:    fmt.Sprintf("rollback preview: would restore %s from %s (not approved; no files modified)", targetPath, backupPath),
		}, nil
	}

	mode := os.FileMode(0644)
	if fi, statErr := os.Stat(targetPath); statErr == nil {
		mode = fi.Mode().Perm()
	}

	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".lantern-rollback-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp file for rollback: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(backupData); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to write rollback temp file: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to set permissions on rollback temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to close rollback temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to atomically restore %s: %w", targetPath, err)
	}

	restoredData, err := os.ReadFile(targetPath)
	verified := err == nil && bytes.Equal(restoredData, backupData) && sha256Hex(restoredData) == meta.BackupSHA256

	return &RollbackResult{
		Approved:         true,
		Restored:         true,
		RestoredVerified: verified,
		BackupPath:       backupPath,
		TargetPath:       targetPath,
		Summary:          fmt.Sprintf("restored %s from %s", targetPath, backupPath),
	}, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
