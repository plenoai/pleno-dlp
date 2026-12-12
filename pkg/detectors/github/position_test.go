//go:build detector_unit

package github

import (
	"hash/crc32"
	"reflect"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
)

func TestGitHubSyntheticMatchPositions(test *testing.T) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	payload := strings.Repeat("A", 30)
	checksum := crc32.ChecksumIEEE([]byte(payload))
	var suffix [6]byte
	for index := len(suffix) - 1; index >= 0; index-- {
		suffix[index] = alphabet[checksum%62]
		checksum /= 62
	}
	body := payload + string(suffix[:])
	classic := "ghp_" + body
	fine := "github_pat_" + strings.Repeat("A", 82)
	oauth := "gho_" + body
	user := "ghu_" + body
	legacy := strings.Repeat("ab", 20)
	lines := []struct {
		text, raw, kind string
	}{
		{text: "OTHER_TOKEN=" + legacy},
		{text: "GitHub.Token: '" + legacy + "'", raw: legacy, kind: "legacy"},
		{text: "x" + classic + " " + fine + "_"},
		{text: user, raw: user, kind: "user-to-server"},
		{text: fine, raw: fine, kind: "fine-grained"},
		{text: "ghp_" + payload + strings.Repeat("0", 6)},
		{text: classic, raw: classic, kind: "classic"},
		{text: oauth, raw: oauth, kind: "oauth"},
		{text: "GITHUB_TOKEN=" + legacy + "f"},
		{text: classic, raw: classic, kind: "classic"},
		{text: "GITHUB_TOKEN=" + legacy, raw: legacy, kind: "legacy"},
	}
	var input strings.Builder
	expectedPositions := make([]detectors.ResultPosition, len(lines))
	for index, line := range lines {
		if line.raw != "" {
			start := input.Len() + strings.Index(line.text, line.raw)
			expectedPositions[index] = detectors.ResultPosition{Start: int64(start), End: int64(start + len(line.raw))}
		}
		input.WriteString(line.text + "\n")
	}
	data := []byte(input.String())
	scanner := Scanner{}
	plain, err := scanner.FromData(test.Context(), false, data)
	if err != nil {
		test.Fatal(err)
	}
	results, positions, err := scanner.FromDataWithPositions(test.Context(), false, data)
	if err != nil {
		test.Fatal(err)
	}
	if !reflect.DeepEqual(results, plain) {
		test.Fatal("positioned and direct detection returned different results")
	}
	wantOrder := []int{6, 9, 4, 3, 7, 1, 10}
	if len(results) != len(wantOrder) || len(positions) != len(wantOrder) {
		test.Fatalf("got %d results and %d positions, want %d each", len(results), len(positions), len(wantOrder))
	}
	for index, lineIndex := range wantOrder {
		line := lines[lineIndex]
		result, position := results[index], positions[index]
		if string(result.Raw) != line.raw || result.ExtraData["github_token_type"] != line.kind || result.Verified || result.VerificationErr != nil {
			test.Fatalf("unexpected result at index %d for %s", index, line.kind)
		}
		expected := expectedPositions[lineIndex]
		if position.Start != expected.Start || position.End != expected.End || len(position.Source) != 0 {
			test.Fatalf("result %d has span [%d,%d), want [%d,%d)", index, position.Start, position.End, expected.Start, expected.End)
		}
	}
	clear(data)
	for index, lineIndex := range wantOrder {
		if string(results[index].Raw) != lines[lineIndex].raw || string(plain[index].Raw) != lines[lineIndex].raw {
			test.Fatalf("result %d borrowed its raw bytes from the input", index)
		}
	}
}
