package network

import (
	"fmt"
	"strconv"
	"strings"
)

// PortProxyRule represents a Windows netsh v4tov4 portproxy forwarding rule (commonly used for WSL2).
type PortProxyRule struct {
	ListenAddress  string
	ListenPort     uint16
	ConnectAddress string
	ConnectPort    uint16
}

// ParseNetshPortProxy parses `netsh interface portproxy show v4tov4` output and returns rules matching listenPort.
func ParseNetshPortProxy(output string, listenPort uint16) []PortProxyRule {
	var rules []PortProxyRule
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 4 {
			continue
		}
		lp, err1 := strconv.ParseUint(fields[1], 10, 16)
		cp, err2 := strconv.ParseUint(fields[3], 10, 16)
		if err1 != nil || err2 != nil {
			continue
		}
		if uint16(lp) == listenPort {
			rules = append(rules, PortProxyRule{
				ListenAddress:  fields[0],
				ListenPort:     uint16(lp),
				ConnectAddress: fields[2],
				ConnectPort:    uint16(cp),
			})
		}
	}
	return rules
}

// FormatPortProxyHint returns a human-readable hint if a Windows portproxy rule forwards the port.
func FormatPortProxyHint(rules []PortProxyRule) string {
	if len(rules) == 0 {
		return ""
	}
	r := rules[0]
	return fmt.Sprintf("Windows portproxy forwards %s:%d -> %s:%d (WSL2/Hyper-V)", r.ListenAddress, r.ListenPort, r.ConnectAddress, r.ConnectPort)
}
