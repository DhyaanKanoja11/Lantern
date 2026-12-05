package exposure

import (
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
	"github.com/DhyaanKanoja11/Lantern/internal/policy"
)

func makeContainer(id, project, service string, running bool, networks []string, ports []domain.PortMapping) domain.Container {
	return domain.Container{
		ID:       id,
		Name:     project + "-" + service + "-1",
		Running:  running,
		Networks: networks,
		Ports:    ports,
		Labels: map[string]string{
			"com.docker.compose.project": project,
			"com.docker.compose.service": service,
		},
	}
}

func makeExposure(cid string, port, containerPort uint16, proto, state, internet string) domain.Exposure {
	return domain.Exposure{
		Port:     port,
		Protocol: proto,
		Container: &domain.Container{
			ID: cid,
		},
		DockerMapping: &domain.PortMapping{
			HostPort:      port,
			ContainerPort: containerPort,
			Protocol:      proto,
		},
		Reachability: domain.Reachability{
			State:    state,
			Internet: internet,
		},
	}
}

func TestEvaluateIntentScenarios(t *testing.T) {
	t.Run("empty services returns nil", func(t *testing.T) {
		if got := EvaluateIntent(&policy.Config{Version: 1}, nil, nil); got != nil {
			t.Errorf("expected nil, got %+v", got)
		}
	})

	t.Run("container-only with no published ports -> MATCH", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"pg": {Match: policy.ServiceMatch{Service: "postgres"}, ExpectedExposure: policy.ExposureContainerOnly},
			},
		}
		containers := []domain.Container{makeContainer("c1", "infra", "postgres", true, []string{"backend"}, nil)}
		got := EvaluateIntent(cfg, containers, nil)
		if len(got) != 1 || got[0].Status != domain.IntentMatch {
			t.Fatalf("expected MATCH, got %+v", got)
		}
	})

	t.Run("container-only with published port -> DRIFT", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"pg": {Match: policy.ServiceMatch{Service: "postgres"}, ExpectedExposure: policy.ExposureContainerOnly},
			},
		}
		containers := []domain.Container{makeContainer("c1", "infra", "postgres", true, []string{"backend"}, nil)}
		exps := []domain.Exposure{makeExposure("c1", 5432, 5432, "tcp", "LOOPBACK_ONLY", "unknown")}
		got := EvaluateIntent(cfg, containers, exps)
		if len(got) != 1 || got[0].Status != domain.IntentDrift {
			t.Fatalf("expected DRIFT, got %+v", got)
		}
	})

	t.Run("duplicate service names across projects without match.project -> UNKNOWN", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"pg": {Match: policy.ServiceMatch{Service: "postgres"}, ExpectedExposure: policy.ExposureContainerOnly},
			},
		}
		containers := []domain.Container{
			makeContainer("c1", "app1", "postgres", true, []string{"net"}, nil),
			makeContainer("c2", "app2", "postgres", true, []string{"net"}, nil),
		}
		got := EvaluateIntent(cfg, containers, nil)
		if len(got) != 1 || got[0].Status != domain.IntentUnknown {
			t.Fatalf("expected UNKNOWN for ambiguous service, got %+v", got)
		}
	})

	t.Run("optional project matching disambiguates", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"pg": {Match: policy.ServiceMatch{Service: "postgres", Project: "app1"}, ExpectedExposure: policy.ExposureContainerOnly},
			},
		}
		containers := []domain.Container{
			makeContainer("c1", "app1", "postgres", true, []string{"net"}, nil),
			makeContainer("c2", "app2", "postgres", true, []string{"net"}, nil),
		}
		got := EvaluateIntent(cfg, containers, nil)
		if len(got) != 1 || got[0].Status != domain.IntentMatch || got[0].Project != "app1" {
			t.Fatalf("expected MATCH for app1, got %+v", got)
		}
	})

	t.Run("per-port override precedence and multiple ports", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"caddy": {
					Match:            policy.ServiceMatch{Service: "caddy"},
					ExpectedExposure: policy.ExposurePublic,
					Ports: map[string]policy.ExpectedExposure{
						"2019/tcp": policy.ExposureLocalhost,
					},
				},
			},
		}
		containers := []domain.Container{makeContainer("c1", "infra", "caddy", true, []string{"web"}, nil)}
		exps := []domain.Exposure{
			makeExposure("c1", 443, 443, "tcp", "MULTI_INTERFACE", "unknown"),
			makeExposure("c1", 2019, 2019, "tcp", "LOOPBACK_ONLY", "unknown"),
		}
		got := EvaluateIntent(cfg, containers, exps)
		if len(got) != 1 || got[0].Status != domain.IntentMatch {
			t.Fatalf("expected MATCH, got %+v", got)
		}
	})

	t.Run("localhost, lan, wildcard-vs-lan, vpn, public, udp", func(t *testing.T) {
		cases := []struct {
			name     string
			expected policy.ExpectedExposure
			proto    string
			state    string
			want     domain.IntentStatus
		}{
			{"localhost match", policy.ExposureLocalhost, "tcp", "LOOPBACK_ONLY", domain.IntentMatch},
			{"lan match", policy.ExposureLAN, "udp", "LAN_REACHABLE", domain.IntentMatch},
			{"wildcard vs lan drift", policy.ExposureLAN, "tcp", "MULTI_INTERFACE", domain.IntentDrift},
			{"vpn match", policy.ExposureVPN, "tcp", "VPN_REACHABLE", domain.IntentMatch},
			{"vpn unknown interface", policy.ExposureVPN, "tcp", "UNRESOLVED", domain.IntentUnknown},
			{"public match with unknown internet", policy.ExposurePublic, "tcp", "MULTI_INTERFACE", domain.IntentMatch},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &policy.Config{
					Version: 1,
					Services: map[string]policy.ServicePolicy{
						"svc": {Match: policy.ServiceMatch{Service: "svc"}, ExpectedExposure: tc.expected},
					},
				}
				containers := []domain.Container{makeContainer("c1", "proj", "svc", true, []string{"net"}, nil)}
				exps := []domain.Exposure{makeExposure("c1", 8080, 8080, tc.proto, tc.state, "unknown")}
				got := EvaluateIntent(cfg, containers, exps)
				if len(got) != 1 || got[0].Status != tc.want {
					t.Errorf("%s: expected %s, got %+v", tc.name, tc.want, got)
				}
				if tc.expected == policy.ExposurePublic && got[0].ExternalReachability != "unknown" {
					t.Errorf("expected ExternalReachability=unknown, got %q", got[0].ExternalReachability)
				}
			})
		}
	})

	t.Run("stopped container -> UNKNOWN", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"svc": {Match: policy.ServiceMatch{Service: "svc"}, ExpectedExposure: policy.ExposureContainerOnly},
			},
		}
		containers := []domain.Container{makeContainer("c1", "proj", "svc", false, []string{"net"}, nil)}
		got := EvaluateIntent(cfg, containers, nil)
		if len(got) != 1 || got[0].Status != domain.IntentUnknown {
			t.Fatalf("expected UNKNOWN for stopped container, got %+v", got)
		}
	})

	t.Run("host networking with container-only -> DRIFT", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"svc": {Match: policy.ServiceMatch{Service: "svc"}, ExpectedExposure: policy.ExposureContainerOnly},
			},
		}
		containers := []domain.Container{makeContainer("c1", "proj", "svc", true, []string{"host"}, nil)}
		got := EvaluateIntent(cfg, containers, nil)
		if len(got) != 1 || got[0].Status != domain.IntentDrift {
			t.Fatalf("expected DRIFT for host networking, got %+v", got)
		}
	})

	t.Run("published in container config without live listener -> UNKNOWN", func(t *testing.T) {
		cfg := &policy.Config{
			Version: 1,
			Services: map[string]policy.ServicePolicy{
				"svc": {Match: policy.ServiceMatch{Service: "svc"}, ExpectedExposure: policy.ExposureLAN},
			},
		}
		containers := []domain.Container{makeContainer("c1", "proj", "svc", true, []string{"net"}, []domain.PortMapping{
			{HostPort: 8096, ContainerPort: 8096, Protocol: "tcp"},
		})}
		got := EvaluateIntent(cfg, containers, nil)
		if len(got) != 1 || got[0].Status != domain.IntentUnknown {
			t.Fatalf("expected UNKNOWN for unattributed published port, got %+v", got)
		}
	})
}
