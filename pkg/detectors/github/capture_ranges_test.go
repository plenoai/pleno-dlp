package github

import (
	"bytes"
	"context"
	"hash/crc32"
	"reflect"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
)

func TestIndependentCaptureRanges(test *testing.T) {
	const payload = "FakeOffsetCapture9a2B7c5D3e4F6"
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	checksum := crc32.ChecksumIEEE([]byte(payload))
	var suffix [6]byte
	for index := len(suffix) - 1; index >= 0; index-- {
		suffix[index] = alphabet[checksum%62]
		checksum /= 62
	}
	classic := "ghp_" + payload + string(suffix[:])
	oauth := "gho_" + payload + string(suffix[:])
	userToServer := "ghu_" + payload + string(suffix[:])
	fine := "github_pat_" + strings.Repeat("Q3_W6pR1yK", 8) + "Z4"
	legacy := "fab98726deadbeef1234567890aabbccdefe0392"
	invalid := classic[:len(classic)-1] + string(alphabet[(strings.IndexByte(alphabet, suffix[5])+1)%len(alphabet)])

	var input strings.Builder
	writeCapture := func(prefix, value string) detectors.ResultPosition {
		input.WriteString(prefix)
		start := input.Len()
		input.WriteString(value)
		return detectors.ResultPosition{Start: int64(start), End: int64(input.Len())}
	}
	input.WriteString("先頭 " + legacy + " ordinary=" + legacy)
	firstLegacy := writeCapture("\n\"GiThUb.secret\" : \t'", legacy)
	input.WriteString("' " + invalid)
	oauthPosition := writeCapture("\né ", oauth)
	finePosition := writeCapture("\n", fine)
	firstClassic := writeCapture("\n", classic)
	userPosition := writeCapture("\n", userToServer)
	secondClassic := writeCapture("\n", classic)
	secondLegacy := writeCapture("\ngithub_key=", legacy)
	input.WriteByte('\n')

	want := []struct {
		position detectors.ResultPosition
		value    string
	}{
		{firstClassic, classic},
		{secondClassic, classic},
		{finePosition, fine},
		{oauthPosition, oauth},
		{userPosition, userToServer},
		{firstLegacy, legacy},
		{secondLegacy, legacy},
	}
	data := []byte(input.String())
	plain, err := (Scanner{}).FromData(context.Background(), false, data)
	if err != nil {
		test.Fatal(err)
	}
	results, positions, err := (Scanner{}).FromDataWithPositions(context.Background(), false, data)
	if err != nil {
		test.Fatal(err)
	}
	if !reflect.DeepEqual(plain, results) || len(results) != len(want) || len(positions) != len(want) {
		test.Fatalf("plain=%d positioned=%d spans=%d want=%d", len(plain), len(results), len(positions), len(want))
	}
	for index, expected := range want {
		position := positions[index]
		if position.Start != expected.position.Start || position.End != expected.position.End {
			test.Fatalf("position %d = [%d,%d), want [%d,%d)", index, position.Start, position.End, expected.position.Start, expected.position.End)
		}
		if results[index].DetectorType != detectors.GitHub || string(results[index].Raw) != expected.value || !bytes.Equal(data[position.Start:position.End], results[index].Raw) {
			test.Fatalf("result %d does not contain its original capture", index)
		}
	}
	clear(data)
	for index, expected := range want {
		if string(plain[index].Raw) != expected.value || string(results[index].Raw) != expected.value {
			test.Fatalf("result %d changed when its input was overwritten", index)
		}
	}
}
