// Package jwt detects JSON Web Tokens (header.payload.signature, base64url
// encoded) and surfaces decoded claims in ExtraData.
//
// Severity model (overrides DefaultSeverity for PrivateKeyPEM/JWT/Generic
// which would otherwise pin to Medium):
//
//   - alg=none                  → Critical, jwt_alg_none=true. The header
//     opts the token out of signing entirely; anyone can forge claims.
//     This is a vulnerability finding, not "an unverified credential."
//   - exp claim, in the past    → Low, jwt_status=expired. Still a leak
//     (refresh-token semantics, audit trail) but not a live credential.
//   - exp claim, in the future  → High, jwt_status=active.
//   - no exp claim              → Medium (default). Could be a long-lived
//     opaque token; could be a JSON-shaped payload that happens to look
//     like a JWT.
//
// Issuer tagging covers the well-known providers whose JWTs grant broad
// access:
//
//   - GitHub Actions OIDC (`token.actions.githubusercontent.com`) — repo
//     scope; can mint deploy creds via STS trust policies.
//   - Google (`accounts.google.com`, `*.googleapis.com`) — OAuth refresh
//     token equivalent.
//   - Auth0, Okta, Firebase, AWS Cognito — IdP tokens.
package jwt

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
)

// nowFunc is the time source for expiration checks. Overridable from tests
// so we can pin "now" without leaking time mocks across the codebase.
var nowFunc = time.Now

type Scanner struct{}

func (Scanner) Type() detectors.DetectorType { return detectors.JWT }

func (Scanner) Keywords() []string {
	return []string{
		"eyJ", ".e3", ".ew", ".ey",
		".CQ", ".CSA", ".CSB", ".CX", ".Cg", ".CiA", ".CiB", ".Cn",
		".DQ", ".DSA", ".DSB", ".DX",
		".IA", ".ICA", ".ICB", ".IH",
	}
}

// FromData returns one result per distinct token value.
func (Scanner) FromData(_ context.Context, _ bool, data []byte) ([]detectors.Result, error) {
	results, _ := scan(data, false)
	return results, nil
}

// FromDataWithPositions returns one result per occurrence with its byte range,
// so a policy applied to one occurrence does not hide the others.
func (Scanner) FromDataWithPositions(_ context.Context, _ bool, data []byte) ([]detectors.Result, []detectors.ResultPosition, error) {
	results, positions := scan(data, true)
	return results, positions, nil
}

func scan(data []byte, everyOccurrence bool) ([]detectors.Result, []detectors.ResultPosition) {
	input := string(data)
	var out []detectors.Result
	var positions []detectors.ResultPosition
	seen := map[string]struct{}{}
	for start := 0; start < len(input); {
		headerStart := start
		headerEnd := objectSegmentEnd(input, headerStart)
		if headerEnd == headerStart {
			start++
			continue
		}
		start = headerEnd
		if headerEnd == len(input) || input[headerEnd] != '.' {
			continue
		}
		payloadStart := headerEnd + 1
		payloadEnd := objectSegmentEnd(input, payloadStart)
		if payloadEnd == len(input) || input[payloadEnd] != '.' {
			continue
		}
		header, alg, headerOffset := decodeHeader(input[headerStart:headerEnd])
		if header == nil {
			continue
		}
		payload := decodeJSON(input[payloadStart:payloadEnd])
		if payload == nil {
			continue
		}
		signatureStart := payloadEnd + 1
		signatureEnd := base64URLSegmentEnd(input, signatureStart)
		signatureLen := signatureEnd - signatureStart
		if signatureLen == 0 && !strings.EqualFold(alg, "none") {
			continue
		}
		if signatureLen > 0 && signatureLen < base64.RawURLEncoding.EncodedLen(1) {
			continue
		}
		start = signatureEnd
		tokenStart := headerStart + headerOffset
		token := input[tokenStart:signatureEnd]
		if everyOccurrence {
			positions = append(positions, detectors.ResultPosition{Start: int64(tokenStart), End: int64(signatureEnd)})
		} else {
			if _, dup := seen[token]; dup {
				continue
			}
			seen[token] = struct{}{}
		}
		extra, severity := analyseToken(header, payload, alg)
		// Verify is intentionally not implemented — without the signing
		// secret/public key we can't check authenticity. Surface the JWT
		// and the decoded claims so reviewers can triage.
		res := detectors.Result{
			DetectorType: detectors.JWT,
			Raw:          []byte(token),
			Redacted:     redact(token),
			ExtraData:    extra,
			Severity:     severity,
		}
		out = append(out, res)
	}
	return detectors.SafeResults(out), positions
}

// analyseToken returns the ExtraData map and a
// severity override. Severity zero ("Unknown") means "let the engine apply
// DefaultSeverity"; non-zero pins this finding's class explicitly.
//
// The override exists because severity for a JWT depends on contents the
// engine cannot see: alg=none and expiry status are claim-derived signals
// that the generic Medium default ignores.
func analyseToken(header, payload map[string]any, alg string) (map[string]string, detectors.Severity) {
	out := map[string]string{"alg": alg}
	severity := detectors.SeverityUnknown

	// --- header --------------------------------------------------------
	// alg=none means "no signature" — the verification routine on the
	// receiving side accepts any payload. This is the canonical "JWT
	// security" footgun (CVE-2015-9235 et al). Severity Critical
	// regardless of expiry: even an expired alg=none token may be
	// usable as proof-of-knowledge somewhere downstream.
	if strings.EqualFold(alg, "none") {
		out["jwt_alg_none"] = "true"
		severity = detectors.SeverityCritical
	}
	if typ, ok := stringClaim(header, "typ"); ok {
		out["typ"] = typ
	}
	if kid, ok := stringClaim(header, "kid"); ok {
		out["kid"] = kid
	}

	// --- payload -------------------------------------------------------
	if iss, ok := stringClaim(payload, "iss"); ok {
		out["iss"] = iss
		if tag := classifyIssuer(iss); tag != "" {
			out["issuer_class"] = tag
		}
	}
	if sub, ok := stringClaim(payload, "sub"); ok {
		out["sub"] = sub
	}
	if aud, ok := audClaim(payload); ok {
		out["aud"] = aud
	}
	if azp, ok := stringClaim(payload, "azp"); ok {
		out["azp"] = azp
	}
	if cid, ok := stringClaim(payload, "client_id"); ok {
		out["client_id"] = cid
	}
	if scope, ok := scopeClaim(payload); ok {
		out["scope"] = scope
	}
	if iat, ok := intClaim(payload, "iat"); ok {
		out["iat"] = strconv.FormatInt(iat, 10)
	}
	if nbf, ok := intClaim(payload, "nbf"); ok {
		out["nbf"] = strconv.FormatInt(nbf, 10)
	}

	// --- expiry-driven severity ---------------------------------------
	if exp, ok := intClaim(payload, "exp"); ok {
		out["exp"] = strconv.FormatInt(exp, 10)
		expTime := time.Unix(exp, 0)
		out["exp_iso"] = expTime.UTC().Format(time.RFC3339)
		// Only let expiry adjust severity if alg=none did NOT already
		// pin it to Critical — alg=none always wins.
		if severity == detectors.SeverityUnknown {
			if expTime.Before(nowFunc()) {
				out["jwt_status"] = "expired"
				severity = detectors.SeverityLow
			} else {
				out["jwt_status"] = "active"
				severity = detectors.SeverityHigh
			}
		}
	}

	return out, severity
}

// classifyIssuer returns a stable tag for well-known IdPs. Lower-cased
// substring match keeps the table small while covering tenant subdomains
// (`<tenant>.auth0.com`, `<tenant>.okta.com`).
func classifyIssuer(iss string) string {
	low := strings.ToLower(iss)
	switch {
	case strings.Contains(low, "token.actions.githubusercontent.com"):
		return "github-actions-oidc"
	case strings.Contains(low, "accounts.google.com"), strings.HasSuffix(low, ".googleapis.com"):
		return "google"
	case strings.Contains(low, ".auth0.com"):
		return "auth0"
	case strings.Contains(low, ".okta.com"), strings.Contains(low, ".oktapreview.com"):
		return "okta"
	case strings.Contains(low, "securetoken.google.com"), strings.Contains(low, "firebase"):
		return "firebase"
	case strings.Contains(low, "cognito-idp.") && strings.Contains(low, ".amazonaws.com"):
		return "aws-cognito"
	case strings.Contains(low, "login.microsoftonline.com"), strings.Contains(low, "sts.windows.net"):
		return "azure-ad"
	case strings.Contains(low, "id.atlassian.com"):
		return "atlassian"
	case strings.Contains(low, "slack.com"):
		return "slack"
	}
	return ""
}

// decodeJSON base64url-decodes a JWT segment and parses it as a JSON
// object. Returns nil on any failure — a malformed JWT segment must not
// crash the scan.
func decodeJSON(seg string) map[string]any {
	if !hasObjectPrefix(seg, true) {
		return nil
	}
	decoded := decodeSegment(seg)
	if decoded == nil {
		return nil
	}
	return unmarshalObject(decoded)
}

func decodeSegment(segment string) []byte {
	encoding := base64.RawURLEncoding
	remainder := len(segment) % 4
	padded := strings.HasSuffix(segment, "=")
	if padded && remainder != 0 || !padded && remainder == 1 {
		return nil
	}
	if padded {
		// Tolerate padded variants — some encoders pad even though
		// JWT spec forbids it.
		encoding = base64.URLEncoding
	}
	decoded, err := encoding.DecodeString(segment)
	if err != nil {
		return nil
	}
	return decoded
}

func unmarshalObject(decoded []byte) map[string]any {
	var object map[string]any
	if json.Unmarshal(decoded, &object) != nil {
		return nil
	}
	return object
}

func decodeHeader(segment string) (map[string]any, string, int) {
	var frames [4]struct {
		start            int
		decoded          []byte
		lastAlgorithmKey int
		checked          bool
	}
	for offset := 0; offset < len(segment); {
		if hasObjectPrefix(segment[offset:], false) {
			frame := &frames[offset%4]
			if !frame.checked {
				frame.checked = true
				frame.start = offset
				decoded := bytes.TrimRight(decodeSegment(segment[offset:]), " \t\r\n")
				if len(decoded) > 0 && decoded[len(decoded)-1] == '}' {
					frame.decoded = decoded
					frame.lastAlgorithmKey = max(bytes.LastIndex(decoded, []byte(`"alg"`)), bytes.LastIndex(decoded, []byte(`\u006`)))
				}
			}
			decodedOffset := (offset - frame.start) / 4 * 3
			if decodedOffset < len(frame.decoded) && decodedOffset <= frame.lastAlgorithmKey {
				decoded := frame.decoded[decodedOffset:]
				if json.Valid(decoded) {
					header := unmarshalObject(decoded)
					alg, _ := stringClaim(header, "alg")
					if strings.TrimSpace(alg) != "" {
						return header, alg, offset
					}
				}
			}
		}
		separator := strings.IndexByte(segment[offset:], '-')
		if separator < 0 {
			break
		}
		offset += separator + 1
	}
	return nil, "", 0
}

func hasObjectPrefix(segment string, allowEmpty bool) bool {
	if len(segment) < 3 || strings.IndexByte("eCDI", segment[0]) < 0 {
		return false
	}
	remaining := strings.TrimRight(segment, "=")
	var decoded [3]byte
	opened := false
	for len(remaining) > 0 {
		groupSize := min(4, len(remaining))
		count, err := base64.RawURLEncoding.Decode(decoded[:], []byte(remaining[:groupSize]))
		if err != nil {
			return false
		}
		for _, char := range decoded[:count] {
			switch char {
			case ' ', '\t', '\r', '\n':
				continue
			}
			if opened {
				return char == '"' || allowEmpty && char == '}'
			}
			if char != '{' {
				return false
			}
			opened = true
		}
		remaining = remaining[groupSize:]
	}
	return false
}

func objectSegmentEnd(input string, start int) int {
	end := base64URLSegmentEnd(input, start)
	if end == start {
		return start
	}
	for padding := 0; padding < 2 && end < len(input) && input[end] == '='; padding++ {
		end++
	}
	return end
}

func base64URLSegmentEnd(input string, start int) int {
	end := start
	for end < len(input) {
		char := input[end]
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' ||
			char >= '0' && char <= '9' || char == '_' || char == '-') {
			break
		}
		end++
	}
	return end
}

// stringClaim returns m[key] as a string when present and string-typed.
// Numeric or boolean values surface only via intClaim / explicit handlers.
func stringClaim(m map[string]any, key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

// intClaim returns m[key] as int64. JSON numbers decode as float64 by
// default; we accept both float64 and json.Number-style strings.
func intClaim(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int64:
		return x, true
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// audClaim renders the `aud` claim. RFC 7519 says it is either a string
// or an array of strings; we join arrays with a comma so the ExtraData
// map stays string-valued.
func audClaim(m map[string]any) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m["aud"]
	if !ok {
		return "", false
	}
	switch x := v.(type) {
	case string:
		if x == "" {
			return "", false
		}
		return x, true
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) == 0 {
			return "", false
		}
		return strings.Join(parts, ","), true
	}
	return "", false
}

// scopeClaim renders the `scope` claim. OAuth2 spec uses a space-delimited
// string; some IdPs use a `scopes` array. Normalise to a comma-joined
// string so downstream tooling can split uniformly.
func scopeClaim(m map[string]any) (string, bool) {
	if m == nil {
		return "", false
	}
	if s, ok := stringClaim(m, "scope"); ok {
		// Re-join with comma so downstream parsing stays consistent
		// with the array variant below.
		return strings.Join(strings.Fields(s), ","), true
	}
	if v, ok := m["scopes"]; ok {
		if arr, ok := v.([]any); ok {
			parts := make([]string, 0, len(arr))
			for _, e := range arr {
				if s, ok := e.(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, ","), true
			}
		}
	}
	return "", false
}

func redact(token string) string {
	if len(token) <= 12 {
		return "..."
	}
	return token[:12] + "..."
}

func init() {
	detectors.Register(Scanner{})
}
