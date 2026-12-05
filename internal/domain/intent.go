package domain

// IntentStatus classifies how observed exposure compares to user-declared intent.
type IntentStatus string

const (
	IntentMatch       IntentStatus = "MATCH"
	IntentDrift       IntentStatus = "DRIFT"
	IntentUnspecified IntentStatus = "UNSPECIFIED"
	IntentUnknown     IntentStatus = "UNKNOWN"
)

// ApplicationInfo summarizes a detected community application profile (guidance only).
type ApplicationInfo struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Evidence          string `json:"evidence"`
	SuggestedExposure string `json:"suggested_exposure"`
	DocsURL           string `json:"docs_url,omitempty"`
	LastVerified      string `json:"last_verified,omitempty"`
}

// IntentFinding represents the exposure intent evaluation for a service/port.
type IntentFinding struct {
	Service              string           `json:"service"`
	Project              string           `json:"project,omitempty"`
	ExpectedExposure     string           `json:"expected_exposure,omitempty"`
	ObservedExposure     string           `json:"observed_exposure"`
	Status               IntentStatus     `json:"status"`
	Ports                []string         `json:"ports,omitempty"`
	Reason               string           `json:"reason"`
	Evidence             []string         `json:"evidence,omitempty"`
	ExternalReachability string           `json:"external_reachability,omitempty"`
	Title                string           `json:"title,omitempty"`
	WhatHappened         string           `json:"what_happened,omitempty"`
	WhyItMatters         string           `json:"why_it_matters,omitempty"`
	RecommendedAction    string           `json:"recommended_action,omitempty"`
	Limitations          string           `json:"limitations,omitempty"`
	Application          *ApplicationInfo `json:"application,omitempty"`
}
