package exposure

import (
	"strings"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
)

func TestEnrichIntentFindingRules(t *testing.T) {
	t.Run("container-only MATCH notes isolation limitations", func(t *testing.T) {
		f := EnrichIntentFinding(domain.IntentFinding{
			Service:          "postgres",
			Project:          "infra",
			ExpectedExposure: "container-only",
			ObservedExposure: "container-only",
			Status:           domain.IntentMatch,
			Reason:           "no host-published ports detected",
		})
		if f.Title == "" || f.WhatHappened == "" || f.RecommendedAction == "" {
			t.Fatalf("expected enriched fields, got %+v", f)
		}
		if !strings.Contains(f.Limitations, "macvlan") {
			t.Errorf("expected macvlan/ipvlan limitation note, got %q", f.Limitations)
		}
	})

	t.Run("wildcard DRIFT does not claim public internet reachability", func(t *testing.T) {
		f := EnrichIntentFinding(domain.IntentFinding{
			Service:          "jellyfin",
			ExpectedExposure: "lan",
			ObservedExposure: "MULTI_INTERFACE",
			Status:           domain.IntentDrift,
			Ports:            []string{"8096/tcp"},
			Reason:           "wildcard bind",
		})
		if !strings.Contains(f.WhyItMatters, "does not prove public internet reachability") {
			t.Errorf("expected explicit disclaimer against public internet claim, got %q", f.WhyItMatters)
		}
		if !strings.Contains(f.RecommendedAction, "lantern why 8096") {
			t.Errorf("expected lantern why 8096 recommendation, got %q", f.RecommendedAction)
		}
	})

	t.Run("UNKNOWN is never described as safe", func(t *testing.T) {
		f := EnrichIntentFinding(domain.IntentFinding{
			Service:          "redis",
			ExpectedExposure: "localhost",
			ObservedExposure: "stopped",
			Status:           domain.IntentUnknown,
			Reason:           "container is stopped",
		})
		if !strings.Contains(f.WhyItMatters, "must not be assumed safe") {
			t.Errorf("expected explicit warning that UNKNOWN is not safe, got %q", f.WhyItMatters)
		}
	})
}
