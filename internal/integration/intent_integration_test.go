//go:build integration

package integration

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/exposure"
	"github.com/DhyaanKanoja11/Lantern/internal/policy"
)

func requireDockerCompose(t *testing.T) {
	t.Helper()
	failOrSkip := func(msg string) {
		if os.Getenv("LANTERN_REQUIRE_DOCKER") == "1" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		failOrSkip("skipping integration test: docker CLI not found in PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "info").Run(); err != nil {
		failOrSkip(fmt.Sprintf("skipping integration test: docker daemon unavailable (%v)", err))
	}
	if err := exec.CommandContext(ctx, "docker", "compose", "version").Run(); err != nil {
		failOrSkip(fmt.Sprintf("skipping integration test: docker compose plugin unavailable (%v)", err))
	}
}

func composeUp(t *testing.T, project, file string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "compose", "-p", project, "-f", file, "up", "-d")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker compose up failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		_ = exec.CommandContext(cctx, "docker", "compose", "-p", project, "-f", file, "down", "-v", "--remove-orphans").Run()
	})
}

func TestExposureIntentLiveDocker(t *testing.T) {
	requireDockerCompose(t)

	dir := t.TempDir()
	project := fmt.Sprintf("lantern-int-%d", time.Now().UnixNano())
	composeFile := filepath.Join(dir, "docker-compose.yml")
	composeYAML := `services:
  internal_only:
    image: busybox:latest
    command: ["sleep", "120"]
  localhost_svc:
    image: busybox:latest
    command: ["nc", "-lk", "-p", "8080", "-e", "echo", "ok"]
    ports:
      - "127.0.0.1::8080"
  wildcard_svc:
    image: busybox:latest
    command: ["nc", "-lk", "-p", "8081", "-e", "echo", "ok"]
    ports:
      - "0.0.0.0::8081"
`
	if err := os.WriteFile(composeFile, []byte(composeYAML), 0644); err != nil {
		t.Fatal(err)
	}

	composeUp(t, project, composeFile)

	cfg := &policy.Config{
		Version: 1,
		Services: map[string]policy.ServicePolicy{
			"internal_only": {
				Match:            policy.ServiceMatch{Service: "internal_only", Project: project},
				ExpectedExposure: policy.ExposureContainerOnly,
			},
			"localhost_svc": {
				Match:            policy.ServiceMatch{Service: "localhost_svc", Project: project},
				ExpectedExposure: policy.ExposureLocalhost,
			},
			"wildcard_svc": {
				Match:            policy.ServiceMatch{Service: "wildcard_svc", Project: project},
				ExpectedExposure: policy.ExposureLAN,
			},
		},
	}

	analyzer := exposure.NewDefaultAnalyzer()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report, err := analyzer.ScanReportWithPolicy(ctx, cfg)
	if err != nil {
		t.Fatalf("ScanReportWithPolicy() error = %v", err)
	}
	if len(report.IntentFindings) != 3 {
		t.Fatalf("expected 3 intent findings, got %d", len(report.IntentFindings))
	}

	byService := make(map[string]domain.IntentFinding)
	for _, f := range report.IntentFindings {
		byService[f.Service] = f
	}
	if byService["internal_only"].Status != domain.IntentMatch || byService["internal_only"].ObservedExposure != "container-only" {
		t.Errorf("internal_only: expected MATCH/container-only, got %+v", byService["internal_only"])
	}
	if byService["localhost_svc"].Status != domain.IntentMatch || len(byService["localhost_svc"].Ports) == 0 {
		t.Errorf("localhost_svc: expected MATCH with published port, got %+v", byService["localhost_svc"])
	}
	if byService["wildcard_svc"].Status != domain.IntentDrift || len(byService["wildcard_svc"].Ports) == 0 {
		t.Errorf("wildcard_svc: expected DRIFT with published port, got %+v", byService["wildcard_svc"])
	}

	// Stopped container & missing service checks
	stopCmd := exec.CommandContext(ctx, "docker", "compose", "-p", project, "-f", composeFile, "stop", "internal_only")
	if out, err := stopCmd.CombinedOutput(); err != nil {
		t.Fatalf("docker compose stop failed: %v\n%s", err, string(out))
	}
	cfgStopped := &policy.Config{
		Version: 1,
		Services: map[string]policy.ServicePolicy{
			"internal_only": {Match: policy.ServiceMatch{Service: "internal_only", Project: project}, ExpectedExposure: policy.ExposureContainerOnly},
			"missing_svc":   {Match: policy.ServiceMatch{Service: "nonexistent", Project: project}, ExpectedExposure: policy.ExposureLocalhost},
		},
	}
	rep2, err := analyzer.ScanReportWithPolicy(ctx, cfgStopped)
	if err != nil {
		t.Fatalf("ScanReportWithPolicy(stopped) error = %v", err)
	}
	for _, f := range rep2.IntentFindings {
		if f.Status != domain.IntentUnknown {
			t.Errorf("expected UNKNOWN for %s, got %+v", f.Service, f)
		}
	}
}
