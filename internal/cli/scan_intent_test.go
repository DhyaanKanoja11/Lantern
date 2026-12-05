package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/exposure"
	"github.com/DhyaanKanoja11/Lantern/internal/output"
	"github.com/DhyaanKanoja11/Lantern/internal/policy"
	"github.com/spf13/cobra"
)

type mockPolicyAnalyzer struct {
	report *domain.ScanReport
}

func (m *mockPolicyAnalyzer) Why(ctx context.Context, port uint16, projectDir string) (*domain.Exposure, error) {
	return nil, nil
}
func (m *mockPolicyAnalyzer) WhyWithProto(ctx context.Context, port uint16, proto string, projectDir string) (*domain.Exposure, error) {
	return nil, nil
}
func (m *mockPolicyAnalyzer) Scan(ctx context.Context) ([]domain.ExposureSummary, error) {
	return m.report.Summaries, nil
}
func (m *mockPolicyAnalyzer) ScanReport(ctx context.Context) (*domain.ScanReport, error) {
	return m.report, nil
}
func (m *mockPolicyAnalyzer) ScanReportWithPolicy(ctx context.Context, cfg *policy.Config) (*domain.ScanReport, error) {
	containers := []domain.Container{
		{
			ID:      "c1",
			Name:    "infra-postgres-1",
			Running: true,
			Labels:  map[string]string{"com.docker.compose.project": "infrastructure", "com.docker.compose.service": "postgres"},
		},
		{
			ID:      "c2",
			Name:    "media-jellyfin-1",
			Running: true,
			Labels:  map[string]string{"com.docker.compose.project": "media", "com.docker.compose.service": "jellyfin"},
		},
	}
	exposures := []domain.Exposure{
		{
			Port:         8096,
			Protocol:     "tcp",
			Container:    &domain.Container{ID: "c2"},
			Reachability: domain.Reachability{State: "MULTI_INTERFACE", Internet: "unknown"},
		},
	}
	cp := *m.report
	cp.IntentFindings = exposure.EvaluateIntent(cfg, containers, exposures)
	return &cp, nil
}

func TestScanOnceWithPolicy(t *testing.T) {
	baseReport := &domain.ScanReport{
		Summaries: []domain.ExposureSummary{
			{Port: 8096, Protocol: "tcp", Address: "0.0.0.0", ProcessName: "docker-proxy", ContainerName: "media-jellyfin-1", Reachability: "multi-interface"},
		},
	}
	analyzer := &mockPolicyAnalyzer{report: baseReport}

	t.Run("no policy file omits intent section in text and JSON", func(t *testing.T) {
		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&buf)
		if err := runScanOnceWithPolicy(context.Background(), cmd, analyzer, output.NewTextFormatter(), nil, false, nil); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "Exposure Intent") {
			t.Errorf("unexpected Exposure Intent section when cfg is nil:\n%s", buf.String())
		}

		buf.Reset()
		if err := runScanOnceWithPolicy(context.Background(), cmd, analyzer, output.NewJSONFormatter(), nil, false, nil); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "intent_findings") {
			t.Errorf("unexpected intent_findings in JSON when cfg is nil:\n%s", buf.String())
		}
	})

	t.Run("policy without services omits intent section", func(t *testing.T) {
		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&buf)
		cfg := &policy.Config{Version: 1, Policy: policy.PolicyConfig{FailOnWildcard: false}}
		if err := runScanOnceWithPolicy(context.Background(), cmd, analyzer, output.NewJSONFormatter(), cfg, false, nil); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "intent_findings") {
			t.Errorf("unexpected intent_findings when services is empty:\n%s", buf.String())
		}
	})

	t.Run("valid service policies render MATCH, DRIFT, UNKNOWN in text and JSON", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"postgres": {Match: policy.ServiceMatch{Service: "postgres", Project: "infrastructure"}, ExpectedExposure: policy.ExposureContainerOnly},
				"jellyfin": {Match: policy.ServiceMatch{Service: "jellyfin"}, ExpectedExposure: policy.ExposureLAN},
				"missing":  {Match: policy.ServiceMatch{Service: "redis"}, ExpectedExposure: policy.ExposureLocalhost},
			},
		}

		var textBuf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&textBuf)
		if err := runScanOnceWithPolicy(context.Background(), cmd, analyzer, output.NewTextFormatter(), cfg, false, nil); err != nil {
			t.Fatal(err)
		}
		out := textBuf.String()
		for _, want := range []string{"Exposure Intent:", "[MATCH] infrastructure/postgres", "[DRIFT] media/jellyfin", "[UNKNOWN] redis"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected %q in text output, got:\n%s", want, out)
			}
		}

		var jsonBuf bytes.Buffer
		cmd.SetOut(&jsonBuf)
		if err := runScanOnceWithPolicy(context.Background(), cmd, analyzer, output.NewJSONFormatter(), cfg, false, nil); err != nil {
			t.Fatal(err)
		}
		var parsed domain.ScanReport
		if err := json.Unmarshal(jsonBuf.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, jsonBuf.String())
		}
		if len(parsed.IntentFindings) != 3 {
			t.Fatalf("expected 3 intent_findings in JSON, got %d", len(parsed.IntentFindings))
		}
	})
}

func TestScanWatchWithPolicy(t *testing.T) {
	baseReport := &domain.ScanReport{
		Summaries: []domain.ExposureSummary{
			{Port: 8096, Protocol: "tcp", Address: "0.0.0.0", ProcessName: "docker-proxy", ContainerName: "media-jellyfin-1", Reachability: "multi-interface"},
		},
	}
	analyzer := &mockPolicyAnalyzer{report: baseReport}

	t.Run("watch mode with policy renders intent", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()

		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&buf)
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"jellyfin": {Match: policy.ServiceMatch{Service: "jellyfin"}, ExpectedExposure: policy.ExposureLAN},
			},
		}
		if err := runScanWatchWithPolicy(ctx, cmd, analyzer, output.NewTextFormatter(), cfg, 100*time.Millisecond, false, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "Exposure Intent:") || !strings.Contains(buf.String(), "[DRIFT] media/jellyfin") {
			t.Errorf("expected Exposure Intent in watch output, got:\n%s", buf.String())
		}
	})

	t.Run("watch mode without policy omits intent", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()

		var buf bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&buf)
		if err := runScanWatchWithPolicy(ctx, cmd, analyzer, output.NewTextFormatter(), nil, 100*time.Millisecond, false, nil); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "Exposure Intent:") {
			t.Errorf("unexpected Exposure Intent in watch output without policy:\n%s", buf.String())
		}
	})
}
