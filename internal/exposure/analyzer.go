package exposure

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/DhyaanKanoja11/Lantern/internal/collector"
	"github.com/DhyaanKanoja11/Lantern/internal/compose"
	"github.com/DhyaanKanoja11/Lantern/internal/docker"
	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/explain"
	"github.com/DhyaanKanoja11/Lantern/internal/network"
	"github.com/DhyaanKanoja11/Lantern/internal/policy"
	"github.com/DhyaanKanoja11/Lantern/internal/process"
)

var (
	// ErrNoListener indicates no active listening socket was found on the requested port.
	ErrNoListener = errors.New("no listening service found")
	// ErrAmbiguousListener indicates multiple conflicting listeners were found on the requested port.
	ErrAmbiguousListener = errors.New("ambiguous listener: multiple listeners found on requested port")
)

// DefaultAnalyzer orchestrates discovery, attribution, and reachability analysis.
type DefaultAnalyzer struct {
	collector collector.ListenerCollector
	inspector process.ProcessInspector
	docker    docker.DockerCorrelator
	compose   compose.ComposeResolver
	network   network.InterfaceClassifier
	explainer explain.Explainer
}

// NewDefaultAnalyzer creates an Analyzer with default production dependencies.
func NewDefaultAnalyzer() *DefaultAnalyzer {
	return &DefaultAnalyzer{
		collector: collector.NewDefaultCollector(),
		inspector: process.NewDefaultInspector(),
		docker:    docker.NewDefaultCorrelator(),
		compose:   compose.NewDefaultResolver(),
		network:   network.NewDefaultClassifier(),
		explainer: explain.NewDefaultExplainer(),
	}
}

// NewAnalyzerWithDeps creates an Analyzer with explicit dependencies for testing.
func NewAnalyzerWithDeps(
	col collector.ListenerCollector,
	insp process.ProcessInspector,
	doc docker.DockerCorrelator,
	comp compose.ComposeResolver,
	net network.InterfaceClassifier,
	exp explain.Explainer,
) *DefaultAnalyzer {
	return &DefaultAnalyzer{
		collector: col,
		inspector: insp,
		docker:    doc,
		compose:   comp,
		network:   net,
		explainer: exp,
	}
}

// Why investigates the exposure path and causal origin for a specific port.
func (a *DefaultAnalyzer) Why(ctx context.Context, port uint16, projectDir string) (*domain.Exposure, error) {
	return a.WhyWithProto(ctx, port, "", projectDir)
}

// WhyWithProto investigates the exposure path and causal origin for a specific port and protocol.
func (a *DefaultAnalyzer) WhyWithProto(ctx context.Context, port uint16, protoFilter string, projectDir string) (*domain.Exposure, error) {
	if a.collector == nil {
		return nil, errors.New("listener collector unavailable")
	}

	listeners, err := a.collector.CollectListeners(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to collect listening sockets: %w", err)
	}

	var matched []domain.Listener
	for _, l := range listeners {
		if l.Port == port {
			if protoFilter != "" && !strings.EqualFold(l.Protocol, protoFilter) {
				continue
			}
			matched = append(matched, l)
		}
	}

	if len(matched) == 0 {
		if protoFilter != "" {
			return nil, fmt.Errorf("%w on %s port %d", ErrNoListener, strings.ToUpper(protoFilter), port)
		}
		return nil, fmt.Errorf("%w on port %d", ErrNoListener, port)
	}

	if isAmbiguousListeners(matched) {
		var addrs []string
		for _, m := range matched {
			addrs = append(addrs, fmt.Sprintf("%s/%s (PID %d)", m.Address, m.Protocol, m.PID))
		}
		return nil, fmt.Errorf("%w on port %d across addresses: %s", ErrAmbiguousListener, port, strings.Join(addrs, ", "))
	}

	targetListener := selectTargetListener(matched)

	// Process inspection
	var proc *domain.Process
	if targetListener.PID > 0 && a.inspector != nil {
		if p, err := a.inspector.Inspect(ctx, targetListener.PID); err == nil && p != nil {
			proc = p
		}
	}

	// Docker correlation
	var container *domain.Container
	var mapping *domain.PortMapping
	if a.docker != nil {
		if c, m, err := a.docker.CorrelateListener(ctx, targetListener); err == nil && c != nil {
			container = c
			mapping = m
		}
	}

	// Compose resolution
	var configEvidence *domain.ConfigEvidence
	var warnings []string
	if container != nil && a.compose != nil {
		ce, err := a.compose.ResolveAttribution(ctx, container, port)
		switch {
		case err == nil && ce != nil:
			configEvidence = ce
			if ce.Interpolated {
				warnings = append(warnings, fmt.Sprintf("%s:%d uses variable interpolation (%s); the port was resolved from the current environment and .env, and 'lantern fix' won't edit this line automatically.", ce.File, ce.Line, ce.Original))
			}
		case errors.Is(err, compose.ErrUnresolvedInterpolation):
			warnings = append(warnings, "A Compose port declaration for this service uses a variable that isn't set here (e.g. ${PORT}), so it can't be matched to this port. Set the variable or check the file by hand.")
		}
	}

	// Network reachability assessment
	var reach domain.Reachability
	var ifaces []domain.NetworkInterface
	if a.network != nil {
		r, infs, err := a.network.Assess(ctx, targetListener.Address)
		if err == nil {
			reach = r
			ifaces = infs
		}
	}

	proto := targetListener.Protocol
	if proto == "" {
		proto = "tcp"
	}

	exp := &domain.Exposure{
		Port:          port,
		Protocol:      proto,
		BindAddress:   targetListener.Address,
		Listener:      targetListener,
		Process:       proc,
		Container:     container,
		DockerMapping: mapping,
		Config:        configEvidence,
		Interfaces:    ifaces,
		Reachability:  reach,
		Warnings:      warnings,
	}

	// Recommendation generation
	rc := explain.ClassifyRootCause(targetListener, proc, container, mapping, configEvidence, reach)
	exp.Recommendation = GenerateRecommendation(exp, rc)

	return exp, nil
}

// ScanReport discovers all listening services, enriches them with process, container,
// and reachability metadata, and collects platform diagnostic notices.
func (a *DefaultAnalyzer) ScanReport(ctx context.Context) (*domain.ScanReport, error) {
	return a.scanReportWithPolicy(ctx, nil)
}

// ScanReportWithPolicy runs a single-snapshot scan and evaluates service exposure intent when policies are configured.
func (a *DefaultAnalyzer) ScanReportWithPolicy(ctx context.Context, cfg *policy.Config) (*domain.ScanReport, error) {
	return a.scanReportWithPolicy(ctx, cfg)
}

func (a *DefaultAnalyzer) scanReportWithPolicy(ctx context.Context, cfg *policy.Config) (*domain.ScanReport, error) {
	if a.collector == nil {
		return nil, errors.New("listener collector unavailable")
	}

	listeners, err := a.collector.CollectListeners(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to collect listening sockets: %w", err)
	}

	var notices []string
	var dockerErr error
	if a.docker != nil {
		dockerErr = a.docker.CheckDaemon(ctx)
		if dockerErr != nil {
			switch {
			case errors.Is(dockerErr, docker.ErrDaemonStopped):
				notices = append(notices, "Docker daemon is not running. Sockets were collected from the host, but container correlation was skipped.")
			case errors.Is(dockerErr, docker.ErrDockerPermissionDenied):
				notices = append(notices, "Permission denied connecting to Docker daemon socket. Run with sudo or join the 'docker' group to enable container correlation.")
			case errors.Is(dockerErr, docker.ErrDockerSocketMissing):
				notices = append(notices, "Docker daemon socket not found. Ensure Docker is running.")
			case errors.Is(dockerErr, docker.ErrDockerNotAvailable):
				notices = append(notices, "Docker CLI is not available in PATH. Container correlation was skipped.")
			default:
				notices = append(notices, fmt.Sprintf("Docker daemon is unreachable (%v). Container correlation was skipped.", dockerErr))
			}
		}
	}

	if len(listeners) == 0 {
		return &domain.ScanReport{
			Summaries: nil,
			Notices:   notices,
		}, nil
	}

	var ifaces []domain.NetworkInterface
	if a.network != nil {
		if infs, err := a.network.DiscoverInterfaces(ctx); err == nil {
			ifaces = infs
		}
	}

	var summaries []domain.ExposureSummary
	var exposures []domain.Exposure
	needIntent := cfg != nil && len(cfg.Services) > 0
	for _, l := range listeners {
		var proc *domain.Process
		if l.PID > 0 && a.inspector != nil {
			if p, err := a.inspector.Inspect(ctx, l.PID); err == nil && p != nil {
				proc = p
			}
		}

		procName := "unknown"
		if proc != nil && proc.Name != "" {
			procName = proc.Name
		} else if l.ProcessName != "" {
			procName = l.ProcessName
		}

		var container *domain.Container
		var mapping *domain.PortMapping
		if a.docker != nil && dockerErr == nil {
			if c, m, err := a.docker.CorrelateListener(ctx, l); err == nil && c != nil {
				container = c
				mapping = m
			}
		}

		containerName := "-"
		targetType := "native"
		if container != nil && container.Name != "" {
			containerName = container.Name
			if container.AttributionMode == domain.AttributionInferred {
				containerName = container.Name + " (inferred)"
				targetType = "Docker (inferred)"
			} else {
				targetType = "Docker"
			}
		} else if strings.EqualFold(procName, "docker-proxy") {
			targetType = "Docker (unattributed)"
		} else if proc == nil && l.PID == 0 {
			targetType = "-"
		}

		reachStr := "unknown"
		var reach domain.Reachability
		if a.network != nil {
			reach = a.network.ClassifyReachability(l.Address, ifaces)
			reachStr = formatScanReachability(reach)
		}

		if needIntent {
			var cfgEvidence *domain.ConfigEvidence
			if container != nil && a.compose != nil {
				if ev, err := a.compose.ResolveAttribution(ctx, container, l.Port); err == nil && ev != nil {
					cfgEvidence = ev
				}
			}
			exposures = append(exposures, domain.Exposure{
				Port:          l.Port,
				Protocol:      l.Protocol,
				BindAddress:   l.Address,
				Listener:      l,
				Process:       proc,
				Container:     container,
				DockerMapping: mapping,
				Config:        cfgEvidence,
				Reachability:  reach,
			})
		}

		summaries = append(summaries, domain.ExposureSummary{
			Port:          l.Port,
			Protocol:      l.Protocol,
			Address:       l.Address,
			ProcessName:   procName,
			PID:           l.PID,
			ContainerName: containerName,
			TargetType:    targetType,
			Reachability:  reachStr,
		})
	}

	var intentFindings []domain.IntentFinding
	if needIntent {
		var containers []domain.Container
		if a.docker != nil && dockerErr == nil {
			if cList, err := a.docker.ListContainers(ctx); err == nil {
				containers = cList
			}
		}
		intentFindings = EvaluateIntent(cfg, containers, exposures)
	}

	return &domain.ScanReport{
		Summaries:      summaries,
		Notices:        notices,
		IntentFindings: intentFindings,
	}, nil
}

// Scan discovers all listening services and enriches them with process, container, and reachability metadata.
func (a *DefaultAnalyzer) Scan(ctx context.Context) ([]domain.ExposureSummary, error) {
	report, err := a.ScanReport(ctx)
	if err != nil {
		return nil, err
	}
	return report.Summaries, nil
}

func isAmbiguousListeners(listeners []domain.Listener) bool {
	if len(listeners) <= 1 {
		return false
	}
	// Check for conflicting listeners within each protocol
	byProto := make(map[string][]domain.Listener)
	for _, l := range listeners {
		p := strings.ToLower(l.Protocol)
		byProto[p] = append(byProto[p], l)
	}

	for _, list := range byProto {
		if len(list) <= 1 {
			continue
		}
		firstAddr := list[0].Address
		firstPID := list[0].PID
		for _, l := range list[1:] {
			if l.Address != firstAddr && firstPID > 0 && l.PID > 0 && l.PID != firstPID {
				return true
			}
		}
	}
	return false
}

// selectTargetListener picks the most exposed listener on the port. When the
// same port is bound on loopback and on a LAN address, the LAN one is what
// matters; reporting "localhost only" there would be wrong. On tie, TCP is preferred.
func selectTargetListener(listeners []domain.Listener) domain.Listener {
	if len(listeners) == 1 {
		return listeners[0]
	}
	var tcps, udps []domain.Listener
	for _, l := range listeners {
		if strings.EqualFold(l.Protocol, "tcp") {
			tcps = append(tcps, l)
		} else {
			udps = append(udps, l)
		}
	}
	if len(tcps) > 0 && len(udps) > 0 {
		tcpBest := collector.MostExposed(tcps)
		udpBest := collector.MostExposed(udps)
		if collector.ExposureRank(udpBest.Address) > collector.ExposureRank(tcpBest.Address) {
			return udpBest
		}
		return tcpBest
	}
	return collector.MostExposed(listeners)
}

func formatScanReachability(reach domain.Reachability) string {
	switch reach.State {
	case "LOOPBACK_ONLY":
		return "localhost only"
	case "LAN_REACHABLE":
		return "LAN reachable"
	case "VPN_REACHABLE":
		return "VPN reachable"
	case "MULTI_INTERFACE":
		return "multi-interface"
	case "UNRESOLVED":
		return "unresolved"
	default:
		if reach.LAN == "yes" || reach.LAN == "possible" {
			return "LAN reachable"
		}
		if reach.Local {
			return "localhost only"
		}
		return "unknown"
	}
}
