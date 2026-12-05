package policy

import "testing"

func TestValidatePortKeyEdgeCases(t *testing.T) {
	if err := validatePortKey("0/tcp"); err == nil {
		t.Error("expected error for port 0")
	}
	if err := validatePortKey("70000/tcp"); err == nil {
		t.Error("expected error for port > 65535")
	}
	if err := validatePortKey("80/icmp"); err == nil {
		t.Error("expected error for unsupported protocol")
	}

	cfg := &Config{
		Version: 1,
		Services: map[string]ServicePolicy{
			"web": {
				Match:            ServiceMatch{Service: "web"},
				ExpectedExposure: ExposureLAN,
				Ports:            map[string]ExpectedExposure{"80/tcp": "invalid"},
			},
		},
	}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for invalid per-port expected_exposure")
	}
}
