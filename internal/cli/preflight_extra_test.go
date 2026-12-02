package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/preflight"
	"github.com/spf13/cobra"
)

func TestRenderPreflightReport(t *testing.T) {
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)

	report := &preflight.Report{
		Files:      []string{"compose.yaml", "compose.prod.yaml"},
		TotalPorts: 2,
		Passed:     false,
		Collisions: []preflight.Collision{
			{
				Port:          5432,
				Service:       "db",
				File:          "compose.yaml",
				Line:          14,
				OccupiedBy:    "postgres (pid 1234)",
				SuggestedPort: 5433,
			},
		},
		Wildcards: []preflight.WildcardExposure{
			{
				Service:      "web",
				File:         "compose.prod.yaml",
				Line:         8,
				Original:     "8080:80",
				SuggestedFix: "127.0.0.1:8080:80",
			},
		},
	}

	renderPreflightReport(cmd, report)
	out := buf.String()
	for _, want := range []string{"compose.yaml, compose.prod.yaml", "COLLISION DETECTED", "EXPOSURE WARNING", "ABORT", "5433"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, out)
		}
	}

	buf.Reset()
	renderPreflightReport(cmd, &preflight.Report{
		FilePath:   "compose.yaml",
		TotalPorts: 1,
		Passed:     true,
	})
	if !strings.Contains(buf.String(), "[OK]") {
		t.Errorf("expected [OK] in output, got:\n%s", buf.String())
	}
}

func TestExecuteHelp(t *testing.T) {
	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetArgs([]string{"--help"})
	if err := Execute(); err != nil {
		t.Fatalf("Execute(--help) error = %v", err)
	}
	if !strings.Contains(buf.String(), "Lantern") {
		t.Errorf("expected help output to contain Lantern, got:\n%s", buf.String())
	}
}
