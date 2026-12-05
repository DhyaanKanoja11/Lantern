package domain

// IntentStatus classifies how observed exposure compares to user-declared intent.
type IntentStatus string

const (
	IntentMatch       IntentStatus = "MATCH"
	IntentDrift       IntentStatus = "DRIFT"
	IntentUnspecified IntentStatus = "UNSPECIFIED"
	IntentUnknown     IntentStatus = "UNKNOWN"
)

// IntentFinding represents the exposure intent evaluation for a service/port.
type IntentFinding struct {
	Service              string       `json:"service"`
	Project              string       `json:"project,omitempty"`
	ExpectedExposure     string       `json:"expected_exposure,omitempty"`
	ObservedExposure     string       `json:"observed_exposure"`
	Status               IntentStatus `json:"status"`
	Ports                []string     `json:"ports,omitempty"`
	Reason               string       `json:"reason"`
	Evidence             []string     `json:"evidence,omitempty"`
	ExternalReachability string       `json:"external_reachability,omitempty"`
}
