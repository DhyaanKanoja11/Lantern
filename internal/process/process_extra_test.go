package process

import "testing"

func TestNewDefaultInspectorAndLinuxInspector(t *testing.T) {
	if NewDefaultInspector() == nil {
		t.Fatal("expected non-nil NewDefaultInspector()")
	}
	if NewLinuxInspector("/proc") == nil {
		t.Fatal("expected non-nil NewLinuxInspector()")
	}
}
