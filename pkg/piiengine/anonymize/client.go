package anonymize

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// errorBodyScanLimit bounds how much of a failed response is read to
// classify it.
const errorBodyScanLimit = 8192

// alreadyBorrowedMarker is the message of the error a legacy Japanese
// pipeline raises when two threads enter its tokenizer at once.
const alreadyBorrowedMarker = "Already borrowed"

// analyzeOnce posts text to {baseURL}/api/analyze and decodes findings.
//
// Decoupled from Supervisor so it can be unit-tested against a
// httptest.Server without lifecycle entanglement, and so Supervisor's
// shutdown logic doesn't have to know the wire format. The caller is
// responsible for picking up errors and matching them against the
// sentinel set in types.go.
func analyzeOnce(ctx context.Context, hc *http.Client, baseURL, text, language string) ([]Finding, error) {
	body, err := json.Marshal(analyzeRequest{
		Text:     text,
		Language: language,
	})
	if err != nil {
		// json.Marshal of a struct with only string/[]string fields
		// can only fail under absurd circumstances (unsupported
		// type via reflection); we still return the error so a
		// future change to analyzeRequest doesn't silently swallow.
		return nil, fmt.Errorf("anonymize: marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/analyze", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("anonymize: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		// Context cancellation (scan aborted) and connection refused
		// (engine died mid-scan) both arrive here. The engine wiring
		// layer surfaces these per-call rather than tearing down the
		// supervisor — a transient blip on one chunk shouldn't cost
		// the whole scan.
		return nil, fmt.Errorf("anonymize: do request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		// The response body is never copied into the error. A legacy
		// engine can echo the request text there (validation errors
		// do), and this error reaches the scan log. Only the status,
		// the body size and a fixed failure class are reported.
		preview, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyScanLimit))
		detail := "status=" + strconv.Itoa(resp.StatusCode) + " body_bytes=" + strconv.Itoa(len(preview))
		if bytes.Contains(preview, []byte(alreadyBorrowedMarker)) {
			return nil, fmt.Errorf("%w: %w: %s", ErrEngineFailed, ErrEngineConcurrency, detail)
		}
		return nil, fmt.Errorf("%w: %s", ErrEngineFailed, detail)
	}

	var findings []Finding
	if err := json.NewDecoder(resp.Body).Decode(&findings); err != nil {
		return nil, fmt.Errorf("anonymize: decode response: %w", err)
	}
	return findings, nil
}
