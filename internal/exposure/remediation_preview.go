package exposure

import (
	"context"
	"fmt"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/remediation"
)

// RemediationPreview describes a read-only, evidence-based correction preview for an IntentFinding.
type RemediationPreview struct {
	AffectedService    string   `json:"affected_service"`
	ExpectedExposure   string   `json:"expected_exposure"`
	ObservedExposure   string   `json:"observed_exposure"`
	Cause              string   `json:"cause"`
	Evidence           []string `json:"evidence,omitempty"`
	ProposedCorrection string   `json:"proposed_correction"`
	Reason             string   `json:"reason"`
	PotentialImpact    string   `json:"potential_impact"`
	Assumptions        string   `json:"assumptions"`
	Limitations        string   `json:"limitations"`
	Supported          bool     `json:"supported"`
	File               string   `json:"file,omitempty"`
	OriginalYAML       string   `json:"original_yaml,omitempty"`
	ProposedYAML       string   `json:"proposed_yaml,omitempty"`
	Diff               string   `json:"diff,omitempty"`
}

// BuildRemediationPreview generates a deterministic, preview-only remediation recommendation.
// It never modifies files, containers, or firewall rules.
func BuildRemediationPreview(ctx context.Context, f domain.IntentFinding, exp *domain.Exposure) RemediationPreview {
	target := f.Service
	if f.Project != "" {
		target = f.Project + "/" + f.Service
	}

	p := RemediationPreview{
		AffectedService:  target,
		ExpectedExposure: f.ExpectedExposure,
		ObservedExposure: f.ObservedExposure,
		Cause:            f.Reason,
		Evidence:         f.Evidence,
		Assumptions:      "Assumes Docker Compose is the source of truth and containers will be recreated with 'docker compose up -d' after any manual edit.",
		Limitations:      "Preview-only: no files, containers, or firewall rules are modified. External router/NAT reachability is not verified.",
	}

	if f.Status == domain.IntentUnknown {
		p.Supported = false
		p.ProposedCorrection = "No correction generated."
		p.Reason = "Exposure could not be verified; Lantern does not invent fixes for UNKNOWN findings."
		p.PotentialImpact = "None."
		return p
	}

	if f.Status == domain.IntentMatch {
		p.Supported = false
		p.ProposedCorrection = "No change required."
		p.Reason = fmt.Sprintf("Observed exposure (%s) already matches your declared %s intent.", f.ObservedExposure, f.ExpectedExposure)
		p.PotentialImpact = "None."
		return p
	}

	// DRIFT cases
	switch f.ExpectedExposure {
	case "localhost":
		p.Supported = true
		p.ProposedCorrection = "Bind the published port explicitly to 127.0.0.1 in docker-compose.yml."
		p.Reason = "Restricts the host listener to loopback so LAN/VPN devices cannot reach it."
		p.PotentialImpact = "Remote LAN/VPN clients and other hosts will lose access; only local host processes and reverse proxies on this machine can connect."
		if exp != nil {
			rem := remediation.NewDefaultRemediator()
			if plan, err := rem.Plan(ctx, exp); err == nil && plan != nil && plan.Status == domain.RemediationSupported {
				p.File = plan.File
				p.OriginalYAML = plan.Before
				p.ProposedYAML = plan.After
				if diff, dErr := rem.Diff(ctx, plan); dErr == nil {
					p.Diff = diff
				}
			}
		}

	case "container-only":
		p.Supported = true
		p.ProposedCorrection = "Remove the host 'ports:' mapping in docker-compose.yml (use 'expose:' if internal documentation is desired)."
		p.Reason = "Eliminates host-level port publishing while keeping container-to-container communication on the Compose network."
		p.PotentialImpact = "Host-local tools and external clients will no longer reach this port directly; dependent containers on the same Docker network are unaffected."
		if exp != nil && exp.Config != nil {
			p.File = exp.Config.File
			p.OriginalYAML = fmt.Sprintf("%s:%d", exp.Config.File, exp.Config.Line)
			p.ProposedYAML = "# Remove host port mapping (container-only)"
		}

	case "lan":
		p.Supported = true
		p.ProposedCorrection = "Bind the published port to your specific LAN interface IP (e.g., <LAN_IP>:port:containerPort) instead of 0.0.0.0."
		p.Reason = "Prevents unintended exposure on VPN or additional host interfaces while keeping LAN access working."
		p.PotentialImpact = "Clients connecting over VPN or loopback (127.0.0.1) will not reach the LAN-bound IP; dependent services must use the LAN IP."

	case "vpn":
		p.Supported = true
		p.ProposedCorrection = "Bind the published port to your specific VPN interface IP (e.g., <VPN_IP>:port:containerPort)."
		p.Reason = "Restricts access to peers on the VPN interface rather than LAN or wildcard interfaces."
		p.PotentialImpact = "Local LAN clients without VPN access will lose connectivity to this port."

	default:
		p.Supported = false
		p.ProposedCorrection = "Review the service's ports and network_mode in docker-compose.yml."
		p.Reason = "Manual review required for this exposure expectation."
		p.PotentialImpact = "Depends on the chosen network binding."
	}

	return p
}
