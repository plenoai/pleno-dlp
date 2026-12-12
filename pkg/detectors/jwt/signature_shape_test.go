package jwt

import (
	"context"
	"encoding/base64"
	"testing"
)

func TestSignatureShapeMinimumByte(tests *testing.T) {
	encoding := base64.RawURLEncoding
	payload := encoding.EncodeToString([]byte(`{"sub":"offline-shape"}`))
	for _, test := range []struct {
		name      string
		algorithm string
		signature string
		wantMatch bool
	}{
		{"empty signed", "HS256", "", false},
		{"empty unsecured", "NoNe", "", true},
		{"fragment signed", "HS256", "A", false},
		{"fragment unsecured", "none", "_", false},
		{"one byte", "HS256", encoding.EncodeToString([]byte{0xff}), true},
		{"opaque signed", "HS256", "ab-c_", true},
		{"opaque unsecured", "none", "ab-c_", true},
	} {
		tests.Run(test.name, func(subtest *testing.T) {
			header := encoding.EncodeToString([]byte(`{"alg":"` + test.algorithm + `","typ":"JWT"}`))
			token := header + "." + payload + "." + test.signature
			results, err := (Scanner{}).FromData(context.Background(), false, []byte("["+token+"]"))
			if err != nil {
				subtest.Fatal(err)
			}
			if !test.wantMatch {
				if len(results) != 0 {
					subtest.Fatalf("got %d matches, want none", len(results))
				}
				return
			}
			if len(results) != 1 || string(results[0].Raw) != token {
				subtest.Fatalf("want one exact token match, got %d matches", len(results))
			}
		})
	}
}
