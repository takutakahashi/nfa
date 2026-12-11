package policy

import "testing"

func TestFingerprintDistinguishesEveryAppliedField(t *testing.T) {
	base := Policy{Allowed: []string{"example.com"}}
	baseFingerprint := Fingerprint(base)
	for name, changed := range map[string]Policy{
		"allowed":    {Allowed: []string{"other.example"}},
		"denied":     {Allowed: []string{"example.com"}, Denied: []string{"bad.example"}},
		"count-mode": {Allowed: []string{"example.com"}, CountMode: true},
	} {
		t.Run(name, func(t *testing.T) {
			if Fingerprint(changed) == baseFingerprint {
				t.Fatal("changed policy produced the same fingerprint")
			}
		})
	}
}

func TestFingerprintWireContract(t *testing.T) {
	pol := Policy{Allowed: []string{"example.com"}, CountMode: true}
	const want = "sha256:5f4c90061680729e96aa7acb7122c385fa20fc54b03a35d166d87bfa9ad45b4c"
	if got := Fingerprint(pol); got != want {
		t.Fatalf("fingerprint = %q, want %q", got, want)
	}
}

func TestFingerprintTreatsNilAndEmptySlicesEqually(t *testing.T) {
	if Fingerprint(Policy{}) != Fingerprint(Policy{Allowed: []string{}, Denied: []string{}}) {
		t.Fatal("nil and empty policy slices must have the same wire fingerprint")
	}
}
