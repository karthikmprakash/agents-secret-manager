package applock

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A damaged or edited verifier must be reported as invalid. It must never
// accept a passphrase, panic inside argon2, or allocate attacker-chosen memory.
func TestTamperedVerifierIsRejected(t *testing.T) {
	const passphrase = "correct horse battery staple"
	tests := map[string]func(*verifier){
		"empty hash":        func(v *verifier) { v.Hash = "" },
		"short hash":        func(v *verifier) { v.Hash = base64.StdEncoding.EncodeToString([]byte{1}) },
		"empty salt":        func(v *verifier) { v.Salt = "" },
		"undecodable hash":  func(v *verifier) { v.Hash = "!!!" },
		"zero time":         func(v *verifier) { v.Time = 0 },
		"zero threads":      func(v *verifier) { v.Threads = 0 },
		"excessive time":    func(v *verifier) { v.Time = 1 << 30 },
		"excessive memory":  func(v *verifier) { v.Memory = 1<<32 - 1 },
		"wrong key length":  func(v *verifier) { v.KeyLen = 1 },
		"unknown version":   func(v *verifier) { v.Version = 2 },
		"everything zeroed": func(v *verifier) { *v = verifier{Version: 1} },
	}
	for name, tamper := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(fixture(t), fileName)
			if err := Set(passphrase, false); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var v verifier
			if err := json.Unmarshal(data, &v); err != nil {
				t.Fatal(err)
			}
			tamper(&v)
			if data, err = json.Marshal(v); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			for _, attempt := range []string{passphrase, "anything", ""} {
				if ok, err := Verify(attempt); ok || err == nil {
					t.Fatalf("Verify = %v %v, want false and an error", ok, err)
				}
			}
			if configured, err := Configured(); !configured || err == nil {
				t.Fatalf("Configured = %v %v, want true and an error", configured, err)
			}
			if err := Set("another passphrase", false); err == nil {
				t.Fatal("damaged lock was replaced without force")
			}
		})
	}
}
