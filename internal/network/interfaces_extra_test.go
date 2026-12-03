package network

import (
	"context"
	"testing"
)

func TestNewDefaultClassifierAndSystemInterfaces(t *testing.T) {
	c := NewDefaultClassifier()
	if c == nil {
		t.Fatal("expected non-nil default classifier")
	}

	ifaces, err := c.DiscoverInterfaces(context.Background())
	if err != nil {
		t.Fatalf("DiscoverInterfaces() error = %v", err)
	}
	if len(ifaces) == 0 {
		t.Fatal("expected at least one local network interface")
	}

	reach := c.ClassifyReachability("127.0.0.1", ifaces)
	if !reach.Local {
		t.Errorf("expected 127.0.0.1 to be Local=true, got %+v", reach)
	}

	wild := c.ClassifyReachability("0.0.0.0", ifaces)
	_ = wild
}
