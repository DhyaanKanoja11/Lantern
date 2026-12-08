package network

import (
	"strings"
	"testing"
)

func TestParseNetshPortProxy(t *testing.T) {
	sample := `
Listen on ipv4:             Connect to ipv4:

Address         Port        Address         Port
--------------- ----------  --------------- ----------
0.0.0.0         8080        172.25.10.2     8080
127.0.0.1       5432        172.25.10.2     5432
`
	rules := ParseNetshPortProxy(sample, 8080)
	if len(rules) != 1 {
		t.Fatalf("expected 1 rule for port 8080, got %d", len(rules))
	}
	if rules[0].ListenAddress != "0.0.0.0" || rules[0].ConnectAddress != "172.25.10.2" {
		t.Errorf("unexpected rule: %+v", rules[0])
	}
	hint := FormatPortProxyHint(rules)
	if !strings.Contains(hint, "WSL2/Hyper-V") {
		t.Errorf("expected WSL2/Hyper-V hint, got %q", hint)
	}
	if empty := FormatPortProxyHint(nil); empty != "" {
		t.Errorf("expected empty hint for nil rules, got %q", empty)
	}
}
