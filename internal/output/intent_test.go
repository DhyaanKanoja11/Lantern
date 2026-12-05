package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
)

func TestIntentOutputTextAndJSON(t *testing.T) {
	findings := []domain.IntentFinding{
		{
			Service:          "postgres",
			Project:          "infrastructure",
			ExpectedExposure: "container-only",
			ObservedExposure: "container-only",
			Status:           domain.IntentMatch,
			Reason:           "no host-published ports detected",
		},
		{
			Service:          "jellyfin",
			ExpectedExposure: "lan",
			ObservedExposure: "MULTI_INTERFACE",
			Status:           domain.IntentDrift,
			Ports:            []string{"8096/tcp"},
			Reason:           "8096/tcp: expected LAN-only, observed MULTI_INTERFACE",
			Evidence:         []string{"docker-compose.yml:14"},
		},
		{
			Service:          "redis",
			ExpectedExposure: "localhost",
			ObservedExposure: "unknown",
			Status:           domain.IntentUnknown,
			Reason:           "no matching running container found",
		},
	}

	t.Run("RenderIntentFindingsText renders all statuses, ports, evidence, and omits empty", func(t *testing.T) {
		var empty bytes.Buffer
		if err := RenderIntentFindingsText(&empty, nil); err != nil {
			t.Fatal(err)
		}
		if empty.Len() != 0 {
			t.Errorf("expected empty output for nil findings, got %q", empty.String())
		}

		var buf bytes.Buffer
		if err := RenderIntentFindingsText(&buf, findings); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		for _, want := range []string{
			"Exposure Intent:",
			"[MATCH] infrastructure/postgres",
			"[DRIFT] jellyfin",
			"ports: 8096/tcp",
			"Evidence:",
			"docker-compose.yml:14",
			"[UNKNOWN] redis",
			"ports: -",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("expected %q in text output, got:\n%s", want, out)
			}
		}
	})

	t.Run("RenderIntentFindingsJSON", func(t *testing.T) {
		var buf bytes.Buffer
		if err := RenderIntentFindingsJSON(&buf, findings); err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			IntentFindings []domain.IntentFinding `json:"intent_findings"`
		}
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		if len(decoded.IntentFindings) != 3 {
			t.Fatalf("expected 3 findings, got %d", len(decoded.IntentFindings))
		}
	})

	t.Run("TextFormatter and JSONFormatter RenderScanReport", func(t *testing.T) {
		report := &domain.ScanReport{
			Summaries: []domain.ExposureSummary{
				{Port: 8096, Protocol: "tcp", Address: "0.0.0.0", ProcessName: "docker-proxy", ContainerName: "jellyfin", Reachability: "multi-interface"},
			},
			IntentFindings: findings,
		}

		var tBuf bytes.Buffer
		if err := NewTextFormatter().RenderScanReport(&tBuf, report); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(tBuf.String(), "Exposure Intent:") {
			t.Errorf("expected Exposure Intent in TextFormatter.RenderScanReport:\n%s", tBuf.String())
		}

		var jBuf bytes.Buffer
		if err := NewJSONFormatter().RenderScanReport(&jBuf, report); err != nil {
			t.Fatal(err)
		}
		var parsed domain.ScanReport
		if err := json.Unmarshal(jBuf.Bytes(), &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.IntentFindings) != 3 || len(parsed.Summaries) != 1 {
			t.Errorf("unexpected JSON report: %+v", parsed)
		}

		// Empty intent_findings omitted
		var jEmpty bytes.Buffer
		if err := NewJSONFormatter().RenderScanReport(&jEmpty, &domain.ScanReport{Summaries: report.Summaries}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(jEmpty.String(), "intent_findings") {
			t.Errorf("expected intent_findings to be omitted when empty:\n%s", jEmpty.String())
		}
	})
}
