package engagement

import (
	"errors"
	"testing"
)

// TestOSINTAllowedIsOptionalAndDefaultsFalse pins ADR-0018's custody rule: the
// flag is optional so every engagement file already written keeps loading, and
// absence is the restrictive value — forbidden.
func TestOSINTAllowedIsOptionalAndDefaultsFalse(t *testing.T) {
	eng, err := gate(t, baseFile)
	if err != nil {
		t.Fatalf("gate(baseFile) = %v, want an existing file to keep loading", err)
	}
	if eng.ROE().OSINTAllowed {
		t.Error("absent osint_allowed = true, want forbidden")
	}
}

// TestOSINTAllowedIsCarriedOntoTheROE pins the wiring: what the file declares
// is what the policy engine sees.
func TestOSINTAllowedIsCarriedOntoTheROE(t *testing.T) {
	for _, tt := range []struct {
		value string
		want  bool
	}{
		{value: "true", want: true},
		{value: "false", want: false},
	} {
		t.Run(tt.value, func(t *testing.T) {
			src := replaceLine(baseFile, "  destructive_forbidden: true",
				"  destructive_forbidden: true\n  osint_allowed: "+tt.value)
			eng, err := gate(t, src)
			if err != nil {
				t.Fatalf("gate() = %v", err)
			}
			if got := eng.ROE().OSINTAllowed; got != tt.want {
				t.Errorf("OSINTAllowed = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestOSINTAllowedRefusesNonBooleans: a truthy string must not read as a
// permission the file did not declare.
func TestOSINTAllowedRefusesNonBooleans(t *testing.T) {
	src := replaceLine(baseFile, "  destructive_forbidden: true",
		"  destructive_forbidden: true\n  osint_allowed: maybe")
	eng, err := gate(t, src)
	if err == nil {
		t.Fatal("gate() accepted a non-boolean osint_allowed")
	}
	if !errors.Is(err, ErrParse) {
		t.Errorf("error = %v, want it to wrap ErrParse", err)
	}
	if eng != nil {
		t.Error("a refused file yielded an engagement")
	}
}
