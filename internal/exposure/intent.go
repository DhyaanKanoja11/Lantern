package exposure

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/policy"
	"github.com/DhyaanKanoja11/Lantern/internal/profiles"
)

// PolicyAnalyzer is an optional extension of Analyzer that evaluates exposure intent policies.
type PolicyAnalyzer interface {
	ScanReportWithPolicy(ctx context.Context, cfg *policy.Config) (*domain.ScanReport, error)
}

// EvaluateIntent compares declared service exposure policies against observed containers and exposures.
func EvaluateIntent(cfg *policy.Config, containers []domain.Container, exposures []domain.Exposure) []domain.IntentFinding {
	if cfg == nil || len(cfg.Services) == 0 {
		return nil
	}

	// Index exposures by container ID for fast lookup.
	expByContainer := make(map[string][]domain.Exposure)
	for _, exp := range exposures {
		if exp.Container != nil && exp.Container.ID != "" {
			expByContainer[exp.Container.ID] = append(expByContainer[exp.Container.ID], exp)
		}
	}

	// Deterministic order over policy keys.
	keys := make([]string, 0, len(cfg.Services))
	for k := range cfg.Services {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	appProfiles, _ := profiles.LoadEmbedded()

	var findings []domain.IntentFinding
	for _, key := range keys {
		sp := cfg.Services[key]
		f := evaluateServicePolicy(sp, containers, expByContainer)
		if len(appProfiles) > 0 {
			for _, c := range containers {
				if c.Labels["com.docker.compose.service"] == sp.Match.Service && (sp.Match.Project == "" || c.Labels["com.docker.compose.project"] == sp.Match.Project) {
					if prof, reason := profiles.Detect(appProfiles, c); prof != nil {
						f.Application = &domain.ApplicationInfo{
							ID:                prof.ID,
							Name:              prof.Name,
							Evidence:          reason,
							SuggestedExposure: prof.SuggestedExposure,
							DocsURL:           prof.DocsURL,
							LastVerified:      prof.LastVerified,
						}
					}
					break
				}
			}
		}
		findings = append(findings, EnrichIntentFinding(f))
	}

	return findings
}

func evaluateServicePolicy(sp policy.ServicePolicy, containers []domain.Container, expByContainer map[string][]domain.Exposure) domain.IntentFinding {
	var matched []domain.Container
	for _, c := range containers {
		svc := c.Labels["com.docker.compose.service"]
		proj := c.Labels["com.docker.compose.project"]
		if svc != sp.Match.Service {
			continue
		}
		if sp.Match.Project != "" && proj != sp.Match.Project {
			continue
		}
		matched = append(matched, c)
	}

	if len(matched) == 0 {
		return domain.IntentFinding{
			Service:          sp.Match.Service,
			Project:          sp.Match.Project,
			ExpectedExposure: string(sp.ExpectedExposure),
			ObservedExposure: "unknown",
			Status:           domain.IntentUnknown,
			Reason:           "no matching running container found",
		}
	}

	if len(matched) > 1 && sp.Match.Project == "" {
		return domain.IntentFinding{
			Service:          sp.Match.Service,
			ExpectedExposure: string(sp.ExpectedExposure),
			ObservedExposure: "ambiguous",
			Status:           domain.IntentUnknown,
			Reason:           fmt.Sprintf("multiple containers (%d) match service %q across projects; specify match.project", len(matched), sp.Match.Service),
		}
	}

	c := matched[0]
	proj := sp.Match.Project
	if proj == "" {
		proj = c.Labels["com.docker.compose.project"]
	}

	if !c.Running {
		return domain.IntentFinding{
			Service:          sp.Match.Service,
			Project:          proj,
			ExpectedExposure: string(sp.ExpectedExposure),
			ObservedExposure: "stopped",
			Status:           domain.IntentUnknown,
			Reason:           "container is stopped; live exposure cannot be verified",
		}
	}

	exps := expByContainer[c.ID]
	isHostNet := false
	for _, n := range c.Networks {
		if n == "host" {
			isHostNet = true
			break
		}
	}

	if isHostNet && len(exps) == 0 {
		if sp.ExpectedExposure == policy.ExposureContainerOnly {
			return domain.IntentFinding{
				Service:          sp.Match.Service,
				Project:          proj,
				ExpectedExposure: string(sp.ExpectedExposure),
				ObservedExposure: "host-network",
				Status:           domain.IntentDrift,
				Reason:           "container uses host networking, bypassing container network isolation",
			}
		}
		return domain.IntentFinding{
			Service:          sp.Match.Service,
			Project:          proj,
			ExpectedExposure: string(sp.ExpectedExposure),
			ObservedExposure: "host-network",
			Status:           domain.IntentUnknown,
			Reason:           "container uses host networking but no active host listeners were attributed",
		}
	}

	if len(exps) == 0 && len(c.Ports) == 0 {
		if sp.ExpectedExposure == policy.ExposureContainerOnly {
			return domain.IntentFinding{
				Service:          sp.Match.Service,
				Project:          proj,
				ExpectedExposure: string(sp.ExpectedExposure),
				ObservedExposure: "container-only",
				Status:           domain.IntentMatch,
				Reason:           "no host-published ports detected",
			}
		}
		return domain.IntentFinding{
			Service:          sp.Match.Service,
			Project:          proj,
			ExpectedExposure: string(sp.ExpectedExposure),
			ObservedExposure: "container-only",
			Status:           domain.IntentUnknown,
			Reason:           "no host-published ports observed for non-isolated expectation",
		}
	}

	// Evaluate all published exposures (falling back to container port mappings if no live listener matched).
	var ports []string
	var evidence []string
	worstStatus := domain.IntentMatch
	var reasons []string
	observedStates := make(map[string]bool)
	extReach := ""

	for _, exp := range exps {
		targetPort := exp.Port
		if exp.DockerMapping != nil && exp.DockerMapping.ContainerPort > 0 {
			targetPort = exp.DockerMapping.ContainerPort
		}
		proto := strings.ToLower(exp.Protocol)
		if proto == "" {
			proto = "tcp"
		}
		ports = append(ports, fmt.Sprintf("%d/%s", exp.Port, proto))
		if exp.Config != nil && exp.Config.File != "" {
			evidence = append(evidence, fmt.Sprintf("%s:%d", exp.Config.File, exp.Config.Line))
		}
		if exp.Reachability.Internet != "" {
			extReach = exp.Reachability.Internet
		}

		expected := sp.ResolveExpectedExposure(targetPort, proto)
		st, obs, reason := evaluateSingleExposure(expected, exp)
		observedStates[obs] = true
		if reason != "" {
			reasons = append(reasons, fmt.Sprintf("%d/%s: %s", exp.Port, proto, reason))
		}
		worstStatus = combineIntentStatus(worstStatus, st)
	}

	// If container has published ports in Docker metadata but no live listener was attributed.
	if len(exps) == 0 && len(c.Ports) > 0 {
		for _, pm := range c.Ports {
			proto := strings.ToLower(pm.Protocol)
			if proto == "" {
				proto = "tcp"
			}
			ports = append(ports, fmt.Sprintf("%d/%s", pm.HostPort, proto))
			expected := sp.ResolveExpectedExposure(pm.ContainerPort, proto)
			if expected == policy.ExposureContainerOnly {
				worstStatus = combineIntentStatus(worstStatus, domain.IntentDrift)
				reasons = append(reasons, fmt.Sprintf("%d/%s: host port published in container config", pm.HostPort, proto))
			} else {
				worstStatus = combineIntentStatus(worstStatus, domain.IntentUnknown)
				reasons = append(reasons, fmt.Sprintf("%d/%s: published in container config but no live listener attributed", pm.HostPort, proto))
			}
		}
		observedStates["published-unattributed"] = true
	}

	obsList := make([]string, 0, len(observedStates))
	for k := range observedStates {
		obsList = append(obsList, k)
	}
	sort.Strings(obsList)

	reasonStr := strings.Join(reasons, "; ")
	if reasonStr == "" {
		reasonStr = "observed exposure matches declared intent"
	}

	return EnrichIntentFinding(domain.IntentFinding{
		Service:              sp.Match.Service,
		Project:              proj,
		ExpectedExposure:     string(sp.ExpectedExposure),
		ObservedExposure:     strings.Join(obsList, ", "),
		Status:               worstStatus,
		Ports:                ports,
		Reason:               reasonStr,
		Evidence:             evidence,
		ExternalReachability: extReach,
	})
}

func evaluateSingleExposure(expected policy.ExpectedExposure, exp domain.Exposure) (domain.IntentStatus, string, string) {
	state := exp.Reachability.State
	switch expected {
	case policy.ExposureContainerOnly:
		return domain.IntentDrift, state, "host-published port violates container-only intent"
	case policy.ExposureLocalhost:
		if state == "LOOPBACK_ONLY" {
			return domain.IntentMatch, state, ""
		}
		if state == "UNRESOLVED" || state == "" {
			return domain.IntentUnknown, state, "reachability could not be resolved"
		}
		return domain.IntentDrift, state, fmt.Sprintf("expected loopback-only, observed %s", state)
	case policy.ExposureLAN:
		if state == "LAN_REACHABLE" {
			return domain.IntentMatch, state, ""
		}
		if state == "UNRESOLVED" || state == "" {
			return domain.IntentUnknown, state, "reachability could not be resolved"
		}
		return domain.IntentDrift, state, fmt.Sprintf("expected LAN-only, observed %s (wildcard bindings do not qualify as LAN-only)", state)
	case policy.ExposureVPN:
		if state == "VPN_REACHABLE" {
			return domain.IntentMatch, state, ""
		}
		if state == "UNRESOLVED" || state == "" {
			return domain.IntentUnknown, state, "VPN interface could not be confirmed"
		}
		return domain.IntentDrift, state, fmt.Sprintf("expected VPN-only, observed %s", state)
	case policy.ExposurePublic:
		if state == "LOOPBACK_ONLY" {
			return domain.IntentDrift, state, "bound to loopback only; not externally reachable"
		}
		if state == "UNRESOLVED" || state == "" {
			return domain.IntentUnknown, state, "reachability could not be resolved"
		}
		return domain.IntentMatch, state, "non-loopback host exposure permitted by policy (external reachability unknown)"
	default:
		return domain.IntentUnknown, state, "unsupported expected exposure"
	}
}

func combineIntentStatus(a, b domain.IntentStatus) domain.IntentStatus {
	rank := func(s domain.IntentStatus) int {
		switch s {
		case domain.IntentDrift:
			return 3
		case domain.IntentUnknown:
			return 2
		case domain.IntentUnspecified:
			return 1
		case domain.IntentMatch:
			return 0
		default:
			return 2
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}
