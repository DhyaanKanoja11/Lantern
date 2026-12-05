package exposure

import (
	"context"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/policy"
)

func TestEvaluateSingleExposureEdgeCases(t *testing.T) {
	cases := []struct {
		name     string
		expected policy.ExpectedExposure
		state    string
		want     domain.IntentStatus
	}{
		{"localhost unresolved", policy.ExposureLocalhost, "UNRESOLVED", domain.IntentUnknown},
		{"localhost drift", policy.ExposureLocalhost, "LAN_REACHABLE", domain.IntentDrift},
		{"lan unresolved", policy.ExposureLAN, "UNRESOLVED", domain.IntentUnknown},
		{"vpn drift", policy.ExposureVPN, "LAN_REACHABLE", domain.IntentDrift},
		{"public loopback drift", policy.ExposurePublic, "LOOPBACK_ONLY", domain.IntentDrift},
		{"public unresolved", policy.ExposurePublic, "UNRESOLVED", domain.IntentUnknown},
		{"unknown expected", policy.ExpectedExposure("bogus"), "LOOPBACK_ONLY", domain.IntentUnknown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, _, _ := evaluateSingleExposure(tc.expected, domain.Exposure{
				Reachability: domain.Reachability{State: tc.state},
			})
			if st != tc.want {
				t.Errorf("%s: expected %s, got %s", tc.name, tc.want, st)
			}
		})
	}
}

func TestAnalyzerScanReportWithPolicy(t *testing.T) {
	c2 := domain.Container{
		ID:      "c2",
		Name:    "media-jellyfin-1",
		Running: true,
		Labels: map[string]string{
			"com.docker.compose.project": "media",
			"com.docker.compose.service": "jellyfin",
		},
	}

	analyzer := NewAnalyzerWithDeps(
		&mockCollector{
			listeners: []domain.Listener{
				{Port: 8096, Protocol: "tcp", Address: "0.0.0.0", PID: 100, ProcessName: "docker-proxy"},
			},
		},
		&mockInspector{
			procs: map[int]*domain.Process{100: {PID: 100, Name: "docker-proxy"}},
		},
		&mockDocker{
			containers: map[uint16]*domain.Container{8096: &c2},
		},
		&mockCompose{
			evidences: map[uint16]*domain.ConfigEvidence{
				8096: {File: "docker-compose.yml", Line: 14},
			},
		},
		nil,
		nil,
	)

	cfg := &policy.Config{
		Version: 1,
		Services: map[string]policy.ServicePolicy{
			"postgres": {Match: policy.ServiceMatch{Service: "postgres", Project: "infra"}, ExpectedExposure: policy.ExposureContainerOnly},
			"jellyfin": {Match: policy.ServiceMatch{Service: "jellyfin", Project: "media"}, ExpectedExposure: policy.ExposureLAN},
		},
	}

	report, err := analyzer.ScanReportWithPolicy(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ScanReportWithPolicy() error = %v", err)
	}
	if len(report.IntentFindings) != 2 {
		t.Fatalf("expected 2 intent findings, got %d", len(report.IntentFindings))
	}
}
