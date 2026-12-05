package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
)

// ReportRenderer is an optional interface for formatters that render a full ScanReport (including IntentFindings).
type ReportRenderer interface {
	RenderScanReport(w io.Writer, report *domain.ScanReport) error
}

// RenderScanReport formats a full ScanReport (summaries, notices, and optional intent findings) as indented JSON.
func (j *JSONFormatter) RenderScanReport(w io.Writer, report *domain.ScanReport) error {
	if report == nil {
		report = &domain.ScanReport{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// RenderScanReport formats a full ScanReport (summaries, notices, and optional intent findings) as text.
func (t *TextFormatter) RenderScanReport(w io.Writer, report *domain.ScanReport) error {
	if report == nil {
		return nil
	}
	if err := t.RenderScan(w, report.Summaries, report.Notices...); err != nil {
		return err
	}
	if len(report.IntentFindings) > 0 {
		return RenderIntentFindingsText(w, report.IntentFindings)
	}
	return nil
}

// RenderIntentFindingsText renders exposure intent findings in human-readable terminal format.
func RenderIntentFindingsText(w io.Writer, findings []domain.IntentFinding) error {
	if len(findings) == 0 {
		return nil
	}
	fmt.Fprintln(w, "\nExposure Intent:")
	for _, f := range findings {
		target := f.Service
		if f.Project != "" {
			target = f.Project + "/" + f.Service
		}
		ports := "-"
		if len(f.Ports) > 0 {
			ports = strings.Join(f.Ports, ", ")
		}
		fmt.Fprintf(w, "  [%s] %s (expected: %s, observed: %s, ports: %s)\n",
			f.Status, target, f.ExpectedExposure, f.ObservedExposure, ports)
		if f.Reason != "" {
			fmt.Fprintf(w, "    Reason: %s\n", f.Reason)
		}
		if len(f.Evidence) > 0 {
			fmt.Fprintf(w, "    Evidence: %s\n", strings.Join(f.Evidence, ", "))
		}
	}
	return nil
}

// RenderIntentFindingsJSON renders exposure intent findings as indented JSON.
func RenderIntentFindingsJSON(w io.Writer, findings []domain.IntentFinding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"intent_findings": findings,
	})
}
