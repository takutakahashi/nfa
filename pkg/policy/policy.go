package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Policy is the domain filtering policy accepted by the control API.
type Policy struct {
	Allowed   []string `json:"allowed,omitempty"`
	Denied    []string `json:"denied,omitempty"`
	CountMode bool     `json:"count_mode,omitempty"`
}

// ApplyResponse confirms the exact policy accepted by the running proxy.
type ApplyResponse struct {
	Fingerprint string `json:"fingerprint"`
}

// Fingerprint returns the SHA-256 of a stable, fully populated JSON encoding.
// Callers in other repositories intentionally duplicate this small wire-level
// algorithm so an accidental field loss in transit is detectable.
func Fingerprint(p Policy) string {
	canonical, _ := json.Marshal(struct {
		Allowed   []string `json:"allowed"`
		Denied    []string `json:"denied"`
		CountMode bool     `json:"count_mode"`
	}{
		Allowed:   nonNil(p.Allowed),
		Denied:    nonNil(p.Denied),
		CountMode: p.CountMode,
	})
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

// Store persists policy updates made through the control API.
type Store interface {
	Save(Policy) error
}
