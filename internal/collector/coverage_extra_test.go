package collector

import (
	"strings"
	"testing"

	"github.com/DhyaanKanoja11/Lantern/internal/domain"
)

func TestFindMostExposedOnPort(t *testing.T) {
	listeners := []domain.Listener{
		{Port: 5432},
		{Port: 8080},
	}

	got := findMostExposedOnPort(listeners, 5432)
	if got == nil {
		t.Fatal("expected listener for port 5432, got nil")
	}
	if got.Port != 5432 {
		t.Errorf("expected port 5432, got %d", got.Port)
	}

	if missing := findMostExposedOnPort(listeners, 9999); missing != nil {
		t.Errorf("expected nil for missing port, got %+v", missing)
	}
}

func TestParseProcNetUDP6(t *testing.T) {
	sample := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 12345 2 0000000000000000 0
   1: 00000000000000000000000000000001:0035 00000000000000000000000000000001:0035 01 00000000:00000000 00:00000000 00000000  1000        0 12346 2 0000000000000000 0
`
	listeners, err := ParseProcNetUDP6(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseProcNetUDP6() error = %v", err)
	}
	if len(listeners) != 1 {
		t.Fatalf("expected 1 listening udp6 socket, got %d", len(listeners))
	}
	if listeners[0].Port != 5353 {
		t.Errorf("unexpected listener port: %d", listeners[0].Port)
	}
}
