package output

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/engine"
	"github.com/plenoai/pleno-dlp/pkg/sources"
)

// sample builds a deterministic Finding for golden tests. Centralised so the
// JSON / SARIF / Table assertions all share the same input shape.
func sample() engine.Finding {
	finding := engine.Finding{
		Detector: detectors.AWS,
		Result: detectors.Result{
			DetectorType: detectors.AWS,
			Verified:     true,
			Severity:     detectors.SeverityCritical,
			Raw:          []byte("AKIAIOSFODNN7EXAMPLE"),
			Redacted:     "AKIA…AMPLE",
			ExtraData:    map[string]string{"account": "123456789012"},
		},
		Chunk: &sources.Chunk{
			SourceType: sources.SourceFilesystem,
			SourceName: "cli",
			SourceMetadata: sources.Metadata{
				Filesystem: &sources.FilesystemMeta{
					Path: "/tmp/leak.txt",
					Line: 42,
				},
			},
		},
	}
	finding.Result.VerificationAssurance = detectors.AssuranceProviderConfirmed
	return finding
}

func TestNewSinkRejectsUnknownFormat(t *testing.T) {
	if _, err := NewSink("yaml", &bytes.Buffer{}, "test"); err == nil {
		t.Fatal("expected error for unknown format")
	}
}

func TestJSONSinkEmitsArray(t *testing.T) {
	var buf bytes.Buffer
	s, err := NewSink("json", &buf, "test")
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	s.Emit(sample())
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var got []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not a JSON array: %v\n%s", err, buf.String())
	}
	if len(got) != 1 {
		t.Fatalf("want 1 record, got %d", len(got))
	}
	rec := got[0]
	if rec["detector"] != "AWS" {
		t.Errorf("detector: %v", rec["detector"])
	}
	if rec["verified"] != true {
		t.Errorf("verified: %v", rec["verified"])
	}
	if rec["verification_assurance"] != "provider-confirmed" {
		t.Errorf("verification_assurance: %v", rec["verification_assurance"])
	}
	if rec["severity"] != "critical" {
		t.Errorf("severity: %v", rec["severity"])
	}
	if rec["redacted"] != "AKIA…AMPLE" {
		t.Errorf("redacted: %v", rec["redacted"])
	}
	wantHash := sha256Hex("AKIAIOSFODNN7EXAMPLE")
	if rec["secret_hash"] != wantHash {
		t.Errorf("secret_hash: %v, want %s", rec["secret_hash"], wantHash)
	}
	if _, ok := rec["secret_hash_v2"]; ok {
		t.Errorf("secret_hash_v2 should be omitted when RawV2 is empty: %v", rec)
	}
	src, _ := rec["source"].(map[string]any)
	if src["type"] != "filesystem" {
		t.Errorf("source.type: %v", src["type"])
	}
	md, _ := src["metadata"].(map[string]any)
	if md["path"] != "/tmp/leak.txt" {
		t.Errorf("metadata.path: %v", md["path"])
	}
}

func TestJSONSinkEmitsRawV2Hash(t *testing.T) {
	f := sample()
	f.Result.RawV2 = []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYqWERTY1KEY")

	var buf bytes.Buffer
	s, err := NewSink("json", &buf, "test")
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var got []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not a JSON array: %v\n%s", err, buf.String())
	}
	if got[0]["secret_hash_v2"] != sha256Hex(string(f.Result.RawV2)) {
		t.Errorf("secret_hash_v2: %v", got[0]["secret_hash_v2"])
	}
}

func TestSinksSanitizeRedactedAgainstRawPair(t *testing.T) {
	raw := []byte("fixtureRawSecret9")
	rawV2 := []byte("fixtureRawV2Secret9")
	for _, format := range []string{"json", "table", "sarif"} {
		t.Run(format, func(t *testing.T) {
			for _, candidate := range []string{string(raw), string(rawV2)} {
				var buf bytes.Buffer
				sink, err := NewSink(format, &buf, "test")
				if err != nil {
					t.Fatalf("NewSink(%q): %v", format, err)
				}
				f := sample()
				f.Result.Raw = append([]byte(nil), raw...)
				f.Result.RawV2 = append([]byte(nil), rawV2...)
				f.Result.Redacted = candidate
				sink.Emit(f)
				if err := sink.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				if bytes.Contains(buf.Bytes(), raw) || bytes.Contains(buf.Bytes(), rawV2) {
					t.Fatalf("%s output contains Raw or RawV2: %s", format, buf.String())
				}
			}
		})
	}
}

func TestMachineSinksExcludeSecretsFromExtraData(test *testing.T) {
	for _, format := range []string{"json", "jsonl", "sarif"} {
		test.Run(format, func(test *testing.T) {
			const raw, rawV2 = "voyageCreek.47Az", "cedarValley.83Jt"
			finding := sample()
			finding.Result.Raw = []byte(raw)
			finding.Result.RawV2 = []byte(rawV2)
			finding.Result.ExtraData = map[string]string{
				"username":         raw,
				"account":          "tenant-" + rawV2,
				"attribute-" + raw: "enabled",
				"finding_class":    "pii",
				"pii_kind":         "OPF_SECRET",
			}
			var buf bytes.Buffer
			sink, err := NewSink(format, &buf, "test")
			if err != nil {
				test.Fatal(err)
			}
			sink.Emit(finding)
			if err := sink.Close(); err != nil {
				test.Fatal(err)
			}
			output := buf.String()
			if strings.Contains(output, raw) || strings.Contains(output, rawV2) {
				test.Errorf("%s includes a complete secret in the output", format)
			}
			if !strings.Contains(output, `"finding_class"`) || !strings.Contains(output, `"pii"`) ||
				!strings.Contains(output, `"pii_kind"`) || !strings.Contains(output, `"OPF_SECRET"`) {
				test.Errorf("%s omitted classification metadata", format)
			}
			if finding.Result.ExtraData["username"] != raw || finding.Result.ExtraData["account"] != "tenant-"+rawV2 ||
				finding.Result.ExtraData["attribute-"+raw] != "enabled" {
				test.Errorf("%s mutated the internal metadata", format)
			}
		})
	}
}

func TestJSONSinkEmitsGitHubLink(t *testing.T) {
	f := sample()
	f.Chunk.SourceType = sources.SourceGitHub
	f.Chunk.SourceMetadata = sources.Metadata{
		GitHub: &sources.GitHubMeta{
			Repository: "owner/repo",
			Link:       "https://github.com/owner/repo/pull/1#discussion_r1",
			File:       "app/config.go",
			Line:       12,
			Entity:     "pull_request",
			Number:     1,
			Part:       "body",
		},
	}

	var buf bytes.Buffer
	s, err := NewSink("json", &buf, "test")
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var got []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not a JSON array: %v\n%s", err, buf.String())
	}
	src, _ := got[0]["source"].(map[string]any)
	md, _ := src["metadata"].(map[string]any)
	if md["link"] != "https://github.com/owner/repo/pull/1#discussion_r1" {
		t.Errorf("metadata.link: %v", md["link"])
	}
	if md["entity"] != "pull_request" || md["number"] != float64(1) || md["part"] != "body" {
		t.Errorf("collaboration metadata: %v", md)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestJSONSinkEmptyIsArrayNotNull(t *testing.T) {
	var buf bytes.Buffer
	s, _ := NewSink("json", &buf, "test")
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := strings.TrimSpace(buf.String()); got != "[]" {
		t.Fatalf("want []\\n, got %q", buf.String())
	}
}

func TestJSONSinkVerificationError(t *testing.T) {
	f := sample()
	f.Result.Verified = false
	f.Result.VerificationErr = errors.New("network down")

	var buf bytes.Buffer
	s, _ := NewSink("json", &buf, "test")
	s.Emit(f)
	_ = s.Close()

	var got []map[string]any
	_ = json.Unmarshal(buf.Bytes(), &got)
	if got[0]["verification_error"] != "network down" {
		t.Errorf("verification_error not propagated: %v", got[0])
	}
	// A failed verification attempt (VerificationErr set, Verified false)
	// must surface as "indeterminate", not collapse into the same shape as
	// a confirmed-dead secret — that collapse is issue #246.
	if got[0]["verdict"] != "indeterminate" {
		t.Errorf("verdict = %v, want indeterminate", got[0]["verdict"])
	}
}

// TestJSONSinkVerdictField pins the verdict/verified pair for the other two
// states so a JSON consumer can rely on verdict without re-deriving it from
// verified + verification_error.
func TestJSONSinkVerdictField(t *testing.T) {
	tests := []struct {
		name        string
		verified    bool
		wantVerdict string
	}{
		{"verified", true, "verified"},
		{"unverified", false, "unverified"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := sample()
			f.Result.Verified = tc.verified
			f.Result.VerificationErr = nil

			var buf bytes.Buffer
			s, _ := NewSink("json", &buf, "test")
			s.Emit(f)
			_ = s.Close()

			var got []map[string]any
			_ = json.Unmarshal(buf.Bytes(), &got)
			if got[0]["verdict"] != tc.wantVerdict {
				t.Errorf("verdict = %v, want %s", got[0]["verdict"], tc.wantVerdict)
			}
			if got[0]["verified"] != tc.verified {
				t.Errorf("verified = %v, want %v (backward-compat field)", got[0]["verified"], tc.verified)
			}
		})
	}
}

func TestSARIFSinkShape(t *testing.T) {
	var buf bytes.Buffer
	s, _ := NewSink("sarif", &buf, "test")
	s.Emit(sample())
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, buf.String())
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("version: %v", doc["version"])
	}
	runs, _ := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("want 1 run, got %d", len(runs))
	}
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "pleno-dlp" {
		t.Errorf("driver.name: %v", driver["name"])
	}
	results := run["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("want 1 result, got %d", len(results))
	}
	r := results[0].(map[string]any)
	if r["ruleId"] != "AWS" {
		t.Errorf("ruleId: %v", r["ruleId"])
	}
	if r["level"] != "error" {
		t.Errorf("level: %v", r["level"])
	}
	locs := r["locations"].([]any)
	pl := locs[0].(map[string]any)["physicalLocation"].(map[string]any)
	uri := pl["artifactLocation"].(map[string]any)["uri"]
	if uri != "file:///tmp/leak.txt" {
		t.Errorf("uri: %v", uri)
	}
	if pl["region"].(map[string]any)["startLine"].(float64) != 42 {
		t.Errorf("startLine: %v", pl["region"])
	}
	props, ok := r["properties"].(map[string]any)
	if !ok {
		t.Fatalf("properties missing: %v", r)
	}
	if props["verdict"] != "verified" {
		t.Errorf("properties.verdict = %v, want verified", props["verdict"])
	}
	if props["verification_assurance"] != "provider-confirmed" {
		t.Errorf("properties.verification_assurance = %v, want provider-confirmed", props["verification_assurance"])
	}
	if props["severity"] != "critical" {
		t.Errorf("properties.severity = %v, want critical", props["severity"])
	}
}

// TestSARIFSink_IndeterminateVerdict pins that a failed verification
// attempt surfaces distinctly from a confirmed-dead secret in the SARIF
// properties bag (#246) — GitHub Code Scanning and other SARIF consumers
// would otherwise have no way to tell the two apart.
func TestSARIFSink_IndeterminateVerdict(t *testing.T) {
	f := sample()
	f.Result.Verified = false
	f.Result.VerificationErr = errors.New("dial tcp: connection refused")

	var buf bytes.Buffer
	s, _ := NewSink("sarif", &buf, "test")
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not valid JSON: %v", err)
	}
	results := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)
	props := results[0].(map[string]any)["properties"].(map[string]any)
	if props["verdict"] != "indeterminate" {
		t.Errorf("verdict = %v, want indeterminate", props["verdict"])
	}
	if props["verified"] != false {
		t.Errorf("verified = %v, want false (backward-compat field)", props["verified"])
	}
}

func TestSARIFSink_BlastRadiusBumpsSecuritySeverity(t *testing.T) {
	f := sample()
	if f.Result.ExtraData == nil {
		f.Result.ExtraData = map[string]string{}
	}
	f.Result.ExtraData["blast_radius"] = "true"
	f.Result.ExtraData["aws_privileged"] = "true"

	var buf bytes.Buffer
	s, _ := NewSink("sarif", &buf, "test")
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not valid JSON: %v", err)
	}
	results := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)
	props := results[0].(map[string]any)["properties"].(map[string]any)
	if got := props["security-severity"]; got != "9.5" {
		t.Errorf("security-severity = %v, want 9.5 for blast_radius=true", got)
	}
	if got := props["blast_radius"]; got != "true" {
		t.Errorf("blast_radius prop missing or wrong: %v", got)
	}
}

func TestSARIFSink_NoBlastRadiusNoSecuritySeverity(t *testing.T) {
	f := sample() // sample() has no blast_radius flag
	var buf bytes.Buffer
	s, _ := NewSink("sarif", &buf, "test")
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("not valid JSON: %v", err)
	}
	results := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)
	props := results[0].(map[string]any)["properties"].(map[string]any)
	if _, ok := props["security-severity"]; ok {
		t.Errorf("security-severity must be absent without blast_radius (rule-level 9.0 applies)")
	}
}

func TestTableSinkColumns(t *testing.T) {
	var buf bytes.Buffer
	s, _ := NewSink("table", &buf, "test")
	s.Emit(sample())
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "DETECTOR") || !strings.Contains(out, "VERDICT") ||
		!strings.Contains(out, "LOCATION") || !strings.Contains(out, "REDACTED") {
		t.Errorf("missing header: %q", out)
	}
	if !strings.Contains(out, "AWS") {
		t.Errorf("missing detector row: %q", out)
	}
	if !strings.Contains(out, "/tmp/leak.txt:42") {
		t.Errorf("missing location: %q", out)
	}
	if !strings.Contains(out, "✓") {
		t.Errorf("expected verified glyph: %q", out)
	}
}

// TestTableSinkVerdictGlyph pins that the table renders three distinct
// glyphs for the three verdicts (#246) — a confirmed-dead secret
// (Verified=false, no VerificationErr) must not render identically to one
// whose verification attempt merely failed to complete.
func TestTableSinkVerdictGlyph(t *testing.T) {
	tests := []struct {
		name    string
		verify  func(f *detectors.Result)
		want    string
		notWant string
	}{
		{"verified", func(r *detectors.Result) { r.Verified = true }, "✓", ""},
		{"unverified", func(r *detectors.Result) { r.Verified = false }, "✗", ""},
		{
			"indeterminate",
			func(r *detectors.Result) {
				r.Verified = false
				r.VerificationErr = errors.New("network down")
			},
			"?", "✗",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := sample()
			f.Result.VerificationErr = nil
			tc.verify(&f.Result)
			var buf bytes.Buffer
			s, _ := NewSink("table", &buf, "test")
			s.Emit(f)
			_ = s.Close()
			out := buf.String()
			if !strings.Contains(out, tc.want) {
				t.Errorf("want %q in %q", tc.want, out)
			}
			if tc.notWant != "" && strings.Contains(out, tc.notWant) {
				t.Errorf("did not want %q in %q", tc.notWant, out)
			}
		})
	}
}

func TestJSONSinkEmitsRawSpanOffsets(t *testing.T) {
	f := sample()
	f.Chunk.Data = []byte("prefix AKIAIOSFODNN7EXAMPLE suffix")
	var buf bytes.Buffer
	s, err := NewSink("json", &buf, "test")
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var got []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, buf.String())
	}
	if len(got) != 1 {
		t.Fatalf("want 1 record, got %d", len(got))
	}
	if got[0]["start"] != float64(7) || got[0]["end"] != float64(27) {
		t.Errorf("start/end: got %v/%v, want 7/28", got[0]["start"], got[0]["end"])
	}
}

func TestJSONSinkOmitsSpanWhenRawNotInChunk(t *testing.T) {
	f := sample()
	f.Chunk.Data = []byte("no secret here")
	var buf bytes.Buffer
	s, err := NewSink("json", &buf, "test")
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if strings.Contains(buf.String(), "\"start\"") || strings.Contains(buf.String(), "\"end\"") {
		t.Errorf("start/end must be omitted when Raw is not locatable: %s", buf.String())
	}
}

func TestJSONRecordUsesAbsoluteStreamSpan(t *testing.T) {
	f := sample()
	f.Chunk.Data = nil
	f.RawSpan = &[2]int{70000, 70020}
	record := toJSONRecord(f)
	if record.Start == nil || record.End == nil || *record.Start != 70000 || *record.End != 70020 {
		t.Fatalf("replayable-input location lost: %v/%v", record.Start, record.End)
	}
}

func TestTableSinkEmptyOutput(t *testing.T) {
	var buf bytes.Buffer
	s, _ := NewSink("table", &buf, "test")
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("zero findings should produce no output, got %q", buf.String())
	}
}

// TestTableSinkEscapesTerminalControls pins that source-controlled table
// fields can't inject terminal controls or extra rows, while JSON keeps the
// original bytes.
func TestTableSinkEscapesTerminalControls(t *testing.T) {
	f := sample()
	f.Chunk.SourceMetadata.Filesystem.Path = "/tmp/a\x1b[2J\x1b]8;;http://x\x07b\u202e.txt\nFAKE ROW"
	f.Result.Redacted = "AKIA\r…日本"
	f.SuppressedBy = "inline\tlabel"

	var buf bytes.Buffer
	s, _ := NewSink("table", &buf, "test")
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	out := buf.String()
	if strings.ContainsAny(out, "\x1b\x07\r\u202e") {
		t.Errorf("raw control leaked into table: %q", out)
	}
	if n := strings.Count(out, "\n"); n != 2 {
		t.Errorf("want header + 1 row, got %d lines: %q", n, out)
	}
	for _, want := range []string{`\x1b[2J`, `\x07b`, `\u202e.txt\nFAKE ROW`, `AKIA\r…日本`, `inline\tlabel`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing escaped %q in %q", want, out)
		}
	}

	var jbuf bytes.Buffer
	js, _ := NewSink("json", &jbuf, "test")
	js.Emit(f)
	_ = js.Close()
	var recs []map[string]any
	if err := json.Unmarshal(jbuf.Bytes(), &recs); err != nil {
		t.Fatalf("json: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("want one JSON record, got %d", len(recs))
	}
	source := recs[0]["source"].(map[string]any)
	metadata := source["metadata"].(map[string]any)
	if metadata["path"] != f.Chunk.SourceMetadata.Filesystem.Path ||
		recs[0]["redacted"] != f.Result.Redacted || recs[0]["suppressed_by"] != f.SuppressedBy {
		t.Errorf("JSON changed untrusted values: %s", jbuf.Bytes())
	}
}

func TestJSONSinkEmitsDockerImageMetadata(t *testing.T) {
	f := sample()
	f.Chunk.SourceType = sources.SourceDockerImage
	f.Chunk.SourceMetadata = sources.Metadata{
		DockerImage: &sources.DockerImageMeta{
			Image:  "example:latest",
			Digest: "sha256:img",
			Layer:  "sha256:layer",
			File:   "(layer paths)",
		},
	}
	var buf bytes.Buffer
	s, err := NewSink("json", &buf, "test")
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	s.Emit(f)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var got []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	src, _ := got[0]["source"].(map[string]any)
	md, _ := src["metadata"].(map[string]any)
	if md["image"] != "example:latest" || md["digest"] != "sha256:img" || md["layer"] != "sha256:layer" || md["file"] != "(layer paths)" {
		t.Errorf("docker-image metadata: %v", md)
	}
}
