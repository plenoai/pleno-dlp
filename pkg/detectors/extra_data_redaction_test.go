package detectors

import (
	"maps"
	"testing"
)

func TestSafeExtraData(test *testing.T) {
	const raw, rawV2 = "voyageCreek.47Az", "cedarValley.83Jt"
	for _, tc := range []struct {
		name      string
		raw       string
		rawV2     string
		extraData map[string]string
		want      map[string]string
	}{
		{
			name:  "both secrets",
			raw:   raw,
			rawV2: rawV2,
			extraData: map[string]string{
				"username":         raw,
				"account":          "tenant-" + rawV2,
				"attribute-" + raw: "enabled",
				rawV2:              "enabled",
				"host":             "sample.invalid",
				"region":           "",
			},
			want: map[string]string{"host": "sample.invalid", "region": ""},
		},
		{
			name:      "secondary only",
			rawV2:     rawV2,
			extraData: map[string]string{"username": rawV2, "host": "sample.invalid"},
			want:      map[string]string{"host": "sample.invalid"},
		},
		{
			name:      "empty secrets",
			extraData: map[string]string{"": "", "host": "sample.invalid"},
			want:      map[string]string{"": "", "host": "sample.invalid"},
		},
		{name: "no metadata", raw: raw},
	} {
		test.Run(tc.name, func(test *testing.T) {
			result := Result{Raw: []byte(tc.raw), RawV2: []byte(tc.rawV2), ExtraData: tc.extraData}
			before := maps.Clone(result.ExtraData)
			got := result.SafeExtraData()
			if !maps.Equal(got, tc.want) {
				test.Fatalf("SafeExtraData = %v, want %v", got, tc.want)
			}
			if got != nil {
				got["host"] = "changed"
			}
			if !maps.Equal(result.ExtraData, before) {
				test.Error("changing the projection mutated internal metadata")
			}
		})
	}
}
