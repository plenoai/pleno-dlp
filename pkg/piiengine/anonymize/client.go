package anonymize

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

func analysisLanguages(text, language string) []string {
	if language != "" && !strings.EqualFold(language, "auto") {
		return []string{language}
	}
	var japanese, latin bool
	for _, char := range text {
		if !latin && unicode.Is(unicode.Latin, char) {
			latin = true
		}
		if !japanese && char >= utf8.RuneSelf && unicode.In(char, unicode.Han, unicode.Hiragana, unicode.Katakana) {
			japanese = true
		}
		if japanese && latin {
			return []string{"ja", "en"}
		}
	}
	if latin {
		return []string{"en"}
	}
	return []string{"ja"}
}

func analyzeOnce(ctx context.Context, hc *http.Client, baseURL, text, language string) ([]Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	languages := analysisLanguages(text, language)
	if len(languages) == 1 {
		return analyzeLanguage(ctx, hc, baseURL, text, languages[0])
	}

	type span struct {
		entity     string
		start, end int
	}
	seen := make(map[span]int)
	var findings []Finding
	var failures []error
	var failedLanguage string
	for _, lang := range languages {
		matches, err := analyzeLanguage(ctx, hc, baseURL, text, lang)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			failedLanguage = lang
			failures = append(failures, fmt.Errorf("anonymize: %s: %w", lang, err))
			continue
		}
		for _, match := range matches {
			key := span{match.EntityType, match.Start, match.End}
			if index, ok := seen[key]; ok {
				if match.Score > findings[index].Score {
					findings[index] = match
				}
				continue
			}
			seen[key] = len(findings)
			findings = append(findings, match)
		}
	}
	if len(findings) == 0 {
		return nil, errors.Join(failures...)
	}
	if len(failures) != 0 {
		slog.WarnContext(ctx, "anonymize: incomplete PII analysis; returning partial findings", "failed_language", failedLanguage)
	}
	return findings, nil
}

func analyzeLanguage(ctx context.Context, hc *http.Client, baseURL, text, language string) ([]Finding, error) {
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
		// Truncate the body to keep log lines bounded; 512 bytes is
		// enough to surface a Python traceback summary without
		// flooding the log on a misbehaving engine.
		preview, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("%w: status=%d body=%q", ErrEngineFailed, resp.StatusCode, string(preview))
	}

	var findings []Finding
	if err := json.NewDecoder(resp.Body).Decode(&findings); err != nil {
		return nil, fmt.Errorf("anonymize: decode response: %w", err)
	}
	return findings, nil
}
