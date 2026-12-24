package cmd

import (
	"encoding/json"
	"testing"
)

func TestBuiltinCLIOneWordLatinName(t *testing.T) {
	output := runOfflineScan(t, "Name: Alice\n", 1, "--pii-engine=builtin", "--include-detectors=PIIAnonymize", "--format=json", "stdin")
	var records []builtinRecord
	if err := json.Unmarshal(output, &records); err != nil || len(records) != 1 || records[0].Extra["pii_kind"] != "PERSON" {
		t.Fatalf("one-word name: %v, %s", err, output)
	}
}
