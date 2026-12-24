package jwt

import (
	"encoding/base64"
	"strings"
	"testing"
)

func offlineToken(subject string) string {
	encode := base64.RawURLEncoding.EncodeToString
	return encode([]byte(`{"alg":"HS256"}`)) + "." + encode([]byte(`{"sub":"`+subject+`"}`)) + "." + encode([]byte("offline-signature"))
}

func TestPositionsKeepEveryOccurrence(test *testing.T) {
	first, second := offlineToken("sample-one"), offlineToken("sample-two")
	want := []string{first, first, second, first}
	input := "a=" + first + "," + first + "\nb=" + second + "\nlabel-" + first + "\n"
	data := []byte(input)

	distinct, err := (Scanner{}).FromData(test.Context(), false, data)
	if err != nil || len(distinct) != 2 || string(distinct[0].Raw) != first || string(distinct[1].Raw) != second {
		test.Fatalf("FromData returned %d results (%v), want the two distinct values", len(distinct), err)
	}
	results, positions, err := (Scanner{}).FromDataWithPositions(test.Context(), false, data)
	if err != nil || len(results) != len(want) || len(positions) != len(want) {
		test.Fatalf("got %d results and %d positions (%v), want %d", len(results), len(positions), err, len(want))
	}
	cursor := 0
	for index, token := range want {
		start := cursor + strings.Index(input[cursor:], token)
		cursor = start + len(token)
		if string(results[index].Raw) != token || positions[index].Start != int64(start) || positions[index].End != int64(cursor) {
			test.Errorf("occurrence %d has span %+v, want [%d,%d)", index, positions[index], start, cursor)
		}
		if results[index].Verified || strings.Contains(results[index].Redacted, token) {
			test.Errorf("occurrence %d is verified or shows its value", index)
		}
	}
	results[0].ExtraData["sub"] = "changed"
	if results[1].ExtraData["sub"] != "sample-one" {
		test.Error("occurrences share their metadata map")
	}
}
