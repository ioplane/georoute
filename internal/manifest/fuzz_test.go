package manifest

import (
	"errors"
	"testing"
)

func FuzzManifestCanonicalRoundTrip(f *testing.F) {
	f.Add([]byte(`{"b":2,"a":[1,3],"s":"geo"}`))
	f.Add([]byte(`{"nested":{"x":-42,"y":0}}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`1`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`"x"`))

	keyHex := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f.Fuzz(func(t *testing.T, payload []byte) {
		canon, err := Canonical(payload)
		if err != nil {
			return
		}
		k, err := ParseKey(keyHex)
		if err != nil {
			t.Fatal(err)
		}
		defer k.Zero()

		sig, err := k.Sign(canon)
		if !isJSONObject(canon) {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Sign on non-object JSON returned %v, want ErrInvalid", err)
			}
			return
		}
		if err != nil {
			t.Fatalf("Sign failed on canonical JSON object: %v", err)
		}
		if err := k.Verify(payload, sig); err != nil {
			t.Fatalf("Verify failed on original payload after Canonical succeeded: %v", err)
		}
	})
}
