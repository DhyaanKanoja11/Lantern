package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ExpectedExposure defines the user-declared exposure intent for a service or port.
type ExpectedExposure string

const (
	ExposureContainerOnly ExpectedExposure = "container-only"
	ExposureLocalhost     ExpectedExposure = "localhost"
	ExposureLAN           ExpectedExposure = "lan"
	ExposureVPN           ExpectedExposure = "vpn"
	ExposurePublic        ExpectedExposure = "public"
)

// IsValid reports whether e is a supported exposure intent value.
func (e ExpectedExposure) IsValid() bool {
	switch e {
	case ExposureContainerOnly, ExposureLocalhost, ExposureLAN, ExposureVPN, ExposurePublic:
		return true
	default:
		return false
	}
}

// ServiceMatch identifies a Docker Compose service (and optional project).
type ServiceMatch struct {
	Service string `yaml:"service"`
	Project string `yaml:"project,omitempty"`
}

// ServicePolicy defines exposure intent for a service and optional per-port overrides.
type ServicePolicy struct {
	Match            ServiceMatch                `yaml:"match"`
	ExpectedExposure ExpectedExposure            `yaml:"expected_exposure"`
	Ports            map[string]ExpectedExposure `yaml:"ports,omitempty"`
}

// ResolveExpectedExposure returns the effective exposure intent for a container target port/protocol.
// Per-port rules override the service-level expected_exposure.
func (sp ServicePolicy) ResolveExpectedExposure(port uint16, proto string) ExpectedExposure {
	if len(sp.Ports) > 0 && port > 0 && proto != "" {
		key := fmt.Sprintf("%d/%s", port, strings.ToLower(proto))
		if exp, ok := sp.Ports[key]; ok {
			return exp
		}
	}
	return sp.ExpectedExposure
}

// Config represents the top-level .lantern.yaml schema.
type Config struct {
	Version  int                      `yaml:"version"`
	Policy   PolicyConfig             `yaml:"policy"`
	Services map[string]ServicePolicy `yaml:"services,omitempty"`
}

// PolicyConfig defines security rules for port exposures.
type PolicyConfig struct {
	FailOnWildcard bool  `yaml:"fail_on_wildcard"`
	IgnorePorts    []int `yaml:"ignore_ports"`
}

// LoadFile reads and parses a specific policy file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("invalid policy file %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy file %s: %w", path, err)
	}
	return &cfg, nil
}

// Validate checks that the policy configuration is well-formed and unambiguous.
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	seenMatches := make(map[string]string)
	for name, sp := range c.Services {
		svc := strings.TrimSpace(sp.Match.Service)
		if svc == "" {
			return fmt.Errorf("service %q: match.service is required", name)
		}
		if !sp.ExpectedExposure.IsValid() {
			return fmt.Errorf("service %q: invalid expected_exposure %q (must be container-only, localhost, lan, vpn, or public)", name, sp.ExpectedExposure)
		}
		matchKey := strings.TrimSpace(sp.Match.Project) + "/" + svc
		if prev, exists := seenMatches[matchKey]; exists {
			return fmt.Errorf("service %q: duplicate match (%s) already declared by %q", name, matchKey, prev)
		}
		seenMatches[matchKey] = name

		for portKey, exp := range sp.Ports {
			if err := validatePortKey(portKey); err != nil {
				return fmt.Errorf("service %q: invalid port key %q: %w", name, portKey, err)
			}
			if !exp.IsValid() {
				return fmt.Errorf("service %q: port %q has invalid expected_exposure %q", name, portKey, exp)
			}
		}
	}
	return nil
}

func validatePortKey(key string) error {
	parts := strings.Split(key, "/")
	if len(parts) != 2 {
		return fmt.Errorf("expected <port>/<proto> (e.g. 5432/tcp)")
	}
	p, err := strconv.Atoi(parts[0])
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	proto := strings.ToLower(parts[1])
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("protocol must be tcp or udp")
	}
	return nil
}

// FindAndLoad looks for .lantern.yaml or .lantern.yml in dir (or current directory if dir is empty).
// If no policy file exists, returns nil, "", nil without error.
func FindAndLoad(dir string) (*Config, string, error) {
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return nil, "", err
		}
	}

	candidates := []string{
		filepath.Join(dir, ".lantern.yaml"),
		filepath.Join(dir, ".lantern.yml"),
	}

	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			cfg, err := LoadFile(path)
			if err != nil {
				return nil, path, err
			}
			return cfg, path, nil
		}
	}

	return nil, "", nil
}

// MergeWithFlags combines policy configuration with explicit CLI flags.
func (c *Config) MergeWithFlags(flagFailOnWildcard bool, flagFailChanged bool, flagIgnorePorts []int) (bool, []int) {
	effectiveFail := flagFailOnWildcard
	if !flagFailChanged && c != nil {
		effectiveFail = c.Policy.FailOnWildcard
	}

	seen := make(map[int]bool)
	var mergedPorts []int

	// Add policy ignore ports first
	if c != nil {
		for _, p := range c.Policy.IgnorePorts {
			if !seen[p] && p > 0 && p <= 65535 {
				seen[p] = true
				mergedPorts = append(mergedPorts, p)
			}
		}
	}

	// Add CLI flag ignore ports
	for _, p := range flagIgnorePorts {
		if !seen[p] && p > 0 && p <= 65535 {
			seen[p] = true
			mergedPorts = append(mergedPorts, p)
		}
	}

	return effectiveFail, mergedPorts
}
