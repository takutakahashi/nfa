package policy

import "testing"

func TestFingerprintDistinguishesEveryAppliedField(t *testing.T) {
	base := Policy{Allowed: []string{"example.com"}, CanaryDomain: CanaryDomain}
	baseFingerprint := Fingerprint(base)
	for name, changed := range map[string]Policy{
		"allowed":    {Allowed: []string{"other.example"}, CanaryDomain: CanaryDomain},
		"denied":     {Allowed: []string{"example.com"}, Denied: []string{"bad.example"}, CanaryDomain: CanaryDomain},
		"count-mode": {Allowed: []string{"example.com"}, CountMode: true, CanaryDomain: CanaryDomain},
		"canary":     {Allowed: []string{"example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			if Fingerprint(changed) == baseFingerprint {
				t.Fatal("changed policy produced the same fingerprint")
			}
		})
	}
}

func TestFingerprintWireContract(t *testing.T) {
	pol := Policy{Allowed: []string{"example.com"}, CountMode: true, CanaryDomain: CanaryDomain}
	const want = "sha256:8aaafa2692bf8f153946b1e82049c8a60041925ecf2b4509620ccce26e3e48c7"
	if got := Fingerprint(pol); got != want {
		t.Fatalf("fingerprint = %q, want %q", got, want)
	}
}

func TestFingerprintTreatsNilAndEmptySlicesEqually(t *testing.T) {
	if Fingerprint(Policy{}) != Fingerprint(Policy{Allowed: []string{}, Denied: []string{}}) {
		t.Fatal("nil and empty policy slices must have the same wire fingerprint")
	}
}
