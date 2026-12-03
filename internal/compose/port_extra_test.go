package compose

import "testing"

func TestBindToLoopback(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"5432:5432", "127.0.0.1:5432:5432", false},
		{"0.0.0.0:5432:5432/tcp", "127.0.0.1:5432:5432/tcp", false},
		{"[::]:8080:80", "127.0.0.1:8080:80", false},
		{"80", "127.0.0.1::80", false},
		{"invalid", "", true},
	}

	for _, tc := range tests {
		got, err := BindToLoopback(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("BindToLoopback(%q) error = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("BindToLoopback(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParsePortShortPublic(t *testing.T) {
	p, err := ParsePortShort("127.0.0.1:5432:5432/tcp")
	if err != nil {
		t.Fatalf("ParsePortShort() error = %v", err)
	}
	if p.HostIP != "127.0.0.1" || p.HostPortStart != 5432 || p.ContainerPort != 5432 {
		t.Errorf("unexpected parsed port: %+v", p)
	}
}
