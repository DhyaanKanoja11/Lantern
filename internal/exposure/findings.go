package exposure

import (
	"fmt"
	"strings"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
)

// EnrichIntentFinding populates deterministic, plain-language presentation fields on an IntentFinding.
func EnrichIntentFinding(f domain.IntentFinding) domain.IntentFinding {
	target := f.Service
	if f.Project != "" {
		target = f.Project + "/" + f.Service
	}
	portList := "none"
	if len(f.Ports) > 0 {
		portList = strings.Join(f.Ports, ", ")
	}

	switch f.Status {
	case domain.IntentMatch:
		f.Title = fmt.Sprintf("%s matches %s intent", target, f.ExpectedExposure)
		switch f.ExpectedExposure {
		case "container-only":
			f.WhatHappened = fmt.Sprintf("Service %s has no host-published ports.", target)
			f.WhyItMatters = "Other devices on your network cannot reach this service through a host port."
			f.RecommendedAction = "No action needed."
			f.Limitations = "Host socket inspection cannot confirm full isolation if macvlan, ipvlan, or custom Docker network drivers are used."
		case "public":
			f.WhatHappened = fmt.Sprintf("Service %s is bound to a non-loopback host address (%s) as allowed by policy.", target, portList)
			f.WhyItMatters = "Your policy permits non-loopback exposure, though external internet reachability depends on your router, firewall, and NAT."
			f.RecommendedAction = "Verify your firewall or reverse proxy rules if this service should be reachable from the internet."
			f.Limitations = "External internet reachability is unconfirmed (unknown) from host inspection alone."
		default:
			f.WhatHappened = fmt.Sprintf("Service %s (%s) matches your declared %s exposure.", target, portList, f.ExpectedExposure)
			f.WhyItMatters = "Observed host bindings align with your .lantern.yaml policy."
			f.RecommendedAction = "No action needed."
			f.Limitations = "Local socket and interface checks do not inspect external firewall or router rules."
		}

	case domain.IntentDrift:
		f.Title = fmt.Sprintf("%s is more exposed than expected (%s vs %s)", target, f.ObservedExposure, f.ExpectedExposure)
		if strings.Contains(f.ObservedExposure, "MULTI_INTERFACE") {
			f.WhatHappened = fmt.Sprintf("Service %s publishes %s on a wildcard address (0.0.0.0 or ::), while your policy expects %s.", target, portList, f.ExpectedExposure)
			f.WhyItMatters = "Wildcard bindings listen on all host interfaces (including LAN/VPN). This does not prove public internet reachability, but it exposes the port beyond your intended boundary."
		} else {
			f.WhatHappened = fmt.Sprintf("Service %s publishes %s (%s), which conflicts with your %s policy.", target, portList, f.ObservedExposure, f.ExpectedExposure)
			f.WhyItMatters = "The service is reachable on a broader host interface than you intended in .lantern.yaml."
		}
		if len(f.Ports) > 0 {
			firstPort := strings.Split(f.Ports[0], "/")[0]
			f.RecommendedAction = fmt.Sprintf("Run 'lantern why %s' to trace the Compose binding, or preview a fix with 'lantern fix %s --dry-run'. If this exposure is intentional, update .lantern.yaml.", firstPort, firstPort)
		} else {
			f.RecommendedAction = "Inspect the service's Docker Compose network_mode and ports configuration, or update .lantern.yaml if this exposure is intentional."
		}
		f.Limitations = "A published Docker port or wildcard bind does not prove external internet access; firewall and router rules are not inspected."

	case domain.IntentUnknown:
		f.Title = fmt.Sprintf("%s exposure could not be verified", target)
		f.WhatHappened = fmt.Sprintf("Lantern could not confirm exposure for %s (%s).", target, f.Reason)
		f.WhyItMatters = "An unverified service must not be assumed safe — a stopped container or ambiguous configuration may behave differently once started."
		f.RecommendedAction = "Ensure the container is running, specify match.project in .lantern.yaml if multiple projects share the service name, and re-run 'lantern scan'."
		f.Limitations = "Observation is incomplete; no assumptions were made about network isolation."

	default:
		f.Title = fmt.Sprintf("%s has no exposure intent policy", target)
		f.WhatHappened = fmt.Sprintf("Service %s (%s) is not covered by a rule in .lantern.yaml.", target, portList)
		f.WhyItMatters = "Adding an expected_exposure rule lets Lantern alert you if a Compose update changes how this service is exposed."
		f.RecommendedAction = "Add a service entry under services: in .lantern.yaml if you want to track this service."
	}

	return f
}
