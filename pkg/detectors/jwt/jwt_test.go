//go:build detector_unit

package jwt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/internal/redactiontest"
)

func makeJWT(t *testing.T, header, claims map[string]interface{}) string {
	t.Helper()
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	return enc(hb) + "." + enc(cb) + ".sig" + enc([]byte("0123456789"))
}

func TestFromData_Positive(t *testing.T) {
	tok := makeJWT(t,
		map[string]interface{}{"alg": "HS256", "typ": "JWT"},
		map[string]interface{}{"iss": "issuer.example", "sub": "user-123"},
	)
	res, err := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte("Authorization: Bearer "+tok))
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1, got %d", len(res))
	}
	if res[0].ExtraData["iss"] != "issuer.example" {
		t.Fatalf("iss not extracted: %+v", res[0].ExtraData)
	}
	if res[0].ExtraData["sub"] != "user-123" {
		t.Fatalf("sub not extracted: %+v", res[0].ExtraData)
	}
	if res[0].ExtraData["alg"] != "HS256" {
		t.Fatalf("alg not extracted: %+v", res[0].ExtraData)
	}
	if res[0].Verified {
		t.Fatal("JWT must never be Verified=true (no key material)")
	}
}

func TestFromData_Negative(t *testing.T) {
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte("not-a-jwt"))
	if len(res) != 0 {
		t.Fatalf("expected 0, got %d", len(res))
	}
}

func TestFromData_RequiresHeaderAlgorithm(test *testing.T) {
	for _, fixture := range []struct {
		name   string
		header map[string]any
	}{
		{"empty header", map[string]any{}},
		{"missing algorithm", map[string]any{"typ": "JWT"}},
		{"numeric algorithm", map[string]any{"alg": 123}},
		{"null algorithm", map[string]any{"alg": nil}},
		{"empty algorithm", map[string]any{"alg": ""}},
		{"blank algorithm", map[string]any{"alg": " \t\u2003"}},
	} {
		test.Run(fixture.name, func(subtest *testing.T) {
			token := makeJWT(subtest, fixture.header, map[string]any{"sub": "fixture"})
			results, err := redactiontest.FromData(subtest, Scanner{}, context.Background(), false, []byte(token))
			if err != nil || len(results) != 0 {
				subtest.Errorf("detected %d tokens, want 0, error %v", len(results), err)
			}
		})
	}
}

func TestKeywords_RecognizeObjectsWithLeadingWhitespace(test *testing.T) {
	keywords := (Scanner{}).Keywords()
	whitespace := []string{"", " ", "\t", "\r", "\n"}
	for _, first := range whitespace {
		for _, second := range whitespace {
			for _, object := range []string{"{}", "{ \t}", `{"sub":"fixture"}`} {
				segment := "." + base64.RawURLEncoding.EncodeToString([]byte(first+second+object))
				if !slices.ContainsFunc(keywords, func(keyword string) bool { return strings.Contains(segment, keyword) }) {
					test.Errorf("missing keyword for encoded object %q", segment)
				}
			}
		}
	}
}

func TestFromData_HeaderAfterLongHyphenatedLabel(test *testing.T) {
	label := strings.Repeat("example-Content-Invalid-Document-eyJ-", 128)
	for _, fixture := range []struct {
		name  string
		token string
		alg   string
	}{
		{"literal key", "eyJhbGciOiJIUzI1NiJ9.e30.batch-sample-", "HS256"},
		{"escaped key", "eyJhXHUwMDZjZyI6ImV4YW1wbGUtYWxnIn0.e30.local-demo", "example-alg"},
	} {
		test.Run(fixture.name, func(subtest *testing.T) {
			input := "https://sample.invalid/" + label + fixture.token + "/end"
			results, err := redactiontest.FromData(subtest, Scanner{}, context.Background(), false, []byte(input))
			if err != nil || len(results) != 1 {
				subtest.Fatalf("detected %d tokens, want 1, error %v", len(results), err)
			}
			result := results[0]
			if string(result.Raw) != fixture.token || result.ExtraData["alg"] != fixture.alg || result.Verified {
				subtest.Errorf("unexpected detection span, algorithm or verification state: %q, %q, %t", result.Raw, result.ExtraData["alg"], result.Verified)
			}
		})
	}
}

func TestFromData_EmptyClaimsAndUnsigned(test *testing.T) {
	for _, fixture := range []struct {
		name     string
		token    string
		severity detectors.Severity
	}{
		{"empty claims", "eyJhbGciOiJIUzI1NiJ9.e30.sample-signature-", detectors.SeverityUnknown},
		{"unsigned empty claims", "eyJhbGciOiJub25lIn0.e30.", detectors.SeverityCritical},
		{"unsigned expired claims", "eyJhbGciOiJub25lIn0.eyJleHAiOjF9.", detectors.SeverityCritical},
		{"padded objects with whitespace", "IHsiYWxnIjoibm9uZSJ9IA==.Cnt9CQ==.", detectors.SeverityCritical},
	} {
		test.Run(fixture.name, func(subtest *testing.T) {
			results, err := redactiontest.FromData(subtest, Scanner{}, context.Background(), false, []byte(fixture.token))
			if err != nil || len(results) != 1 {
				subtest.Fatalf("detected %d tokens, want 1, error %v", len(results), err)
			}
			result := results[0]
			if string(result.Raw) != fixture.token || result.Severity != fixture.severity || result.Verified {
				subtest.Errorf("unexpected detection span, severity or verification state: %q, %v, %t", result.Raw, result.Severity, result.Verified)
			}
			if fixture.severity == detectors.SeverityCritical && result.ExtraData["jwt_alg_none"] != "true" {
				subtest.Errorf("missing jwt_alg_none: %v", result.ExtraData)
			}
		})
	}
}

func TestFromData_RejectsNonObjects(test *testing.T) {
	for _, fixture := range []struct {
		name  string
		token string
	}{
		{"null header", "bnVsbA.eyJzdWIiOiJzYW1wbGUifQ.sample-signature-"},
		{"array claims", "eyJhbGciOiJIUzI1NiJ9.WyJmaXh0dXJlIl0.sample-signature-"},
		{"malformed header", "eyJmaXh0dXJlIjoiYnJva2VuIiw.eyJzdWIiOiJzYW1wbGUifQ.sample-signature-"},
		{"malformed base64url header", "eyJhbGciOiJIUzI1NiJ9A.e30.sample-signature-"},
		{"trailing JSON in claims", "eyJhbGciOiJIUzI1NiJ9.eyJmaXh0dXJlIjoic2FtcGxlIn17IH0.sample-signature-"},
		{"missing required signature", "eyJhbGciOiJIUzI1NiJ9.e30."},
	} {
		test.Run(fixture.name, func(subtest *testing.T) {
			results, err := redactiontest.FromData(subtest, Scanner{}, context.Background(), false, []byte(fixture.token))
			if err != nil || len(results) != 0 {
				subtest.Errorf("detected %d tokens, want 0, error %v", len(results), err)
			}
		})
	}
}

func TestFromData_AdjacentTokenSpans(test *testing.T) {
	const signed = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzYW1wbGUifQ.sample-signature-"
	const unsigned = "eyJhbGciOiJub25lIn0.e30."
	for _, fixture := range []struct {
		name  string
		input string
	}{
		{"punctuation", "(" + signed + "," + unsigned + ")"},
		{"period separator", signed + "." + unsigned + "."},
		{"path separators", "https://sample.invalid/" + signed + "/" + unsigned + "/end"},
		{"hyphen before header", "token-" + signed + ";" + unsigned},
	} {
		test.Run(fixture.name, func(subtest *testing.T) {
			results, err := redactiontest.FromData(subtest, Scanner{}, context.Background(), false, []byte(fixture.input))
			if err != nil || len(results) != 2 {
				subtest.Fatalf("detected %d tokens, want 2, error %v", len(results), err)
			}
			if string(results[0].Raw) != signed || string(results[1].Raw) != unsigned {
				subtest.Errorf("unexpected detection spans: %q, %q", results[0].Raw, results[1].Raw)
			}
		})
	}
}

func TestFromData_AlgNone_PinsCritical(t *testing.T) {
	tok := makeJWT(t,
		map[string]interface{}{"alg": "none", "typ": "JWT"},
		map[string]interface{}{"sub": "user-1"},
	)
	res, err := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if res[0].Severity != detectors.SeverityCritical {
		t.Errorf("alg=none must be Critical, got %v", res[0].Severity)
	}
	if res[0].ExtraData["jwt_alg_none"] != "true" {
		t.Errorf("jwt_alg_none flag missing: %+v", res[0].ExtraData)
	}
}

func TestFromData_Expired_DowngradesToLow(t *testing.T) {
	prev := nowFunc
	nowFunc = func() time.Time { return time.Unix(2_000_000_000, 0) }
	t.Cleanup(func() { nowFunc = prev })

	tok := makeJWT(t,
		map[string]interface{}{"alg": "HS256"},
		map[string]interface{}{"sub": "u", "exp": float64(1_000_000_000)},
	)
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if res[0].Severity != detectors.SeverityLow {
		t.Errorf("expired token should be Low, got %v", res[0].Severity)
	}
	if res[0].ExtraData["jwt_status"] != "expired" {
		t.Errorf("jwt_status = %q, want expired", res[0].ExtraData["jwt_status"])
	}
}

func TestFromData_Active_PinsHigh(t *testing.T) {
	prev := nowFunc
	nowFunc = func() time.Time { return time.Unix(1_000_000_000, 0) }
	t.Cleanup(func() { nowFunc = prev })

	tok := makeJWT(t,
		map[string]interface{}{"alg": "HS256"},
		map[string]interface{}{"sub": "u", "exp": float64(2_000_000_000)},
	)
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if res[0].Severity != detectors.SeverityHigh {
		t.Errorf("active token should be High, got %v", res[0].Severity)
	}
	if res[0].ExtraData["jwt_status"] != "active" {
		t.Errorf("jwt_status = %q, want active", res[0].ExtraData["jwt_status"])
	}
}

func TestFromData_AlgNoneBeatsActiveExp(t *testing.T) {
	prev := nowFunc
	nowFunc = func() time.Time { return time.Unix(1_000_000_000, 0) }
	t.Cleanup(func() { nowFunc = prev })

	tok := makeJWT(t,
		map[string]interface{}{"alg": "none"},
		map[string]interface{}{"exp": float64(2_000_000_000)},
	)
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if res[0].Severity != detectors.SeverityCritical {
		t.Errorf("alg=none must override exp severity, got %v", res[0].Severity)
	}
}

func TestFromData_IssuerClassification(t *testing.T) {
	cases := map[string]string{
		"https://token.actions.githubusercontent.com":                     "github-actions-oidc",
		"https://accounts.google.com":                                     "google",
		"https://acme.auth0.com/":                                         "auth0",
		"https://acme.okta.com":                                           "okta",
		"https://securetoken.google.com/p-123":                            "firebase",
		"https://cognito-idp.us-east-1.amazonaws.com/us-east-1_AbCdEf123": "aws-cognito",
		"https://login.microsoftonline.com/tid/v2.0":                      "azure-ad",
	}
	for iss, want := range cases {
		tok := makeJWT(t,
			map[string]interface{}{"alg": "RS256"},
			map[string]interface{}{"iss": iss},
		)
		res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
		if got := res[0].ExtraData["issuer_class"]; got != want {
			t.Errorf("iss=%q → issuer_class=%q, want %q", iss, got, want)
		}
	}
}

func TestFromData_ScopeClaim_String(t *testing.T) {
	tok := makeJWT(t,
		map[string]interface{}{"alg": "RS256"},
		map[string]interface{}{"scope": "read:user write:repo"},
	)
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if res[0].ExtraData["scope"] != "read:user,write:repo" {
		t.Errorf("scope = %q, want comma-joined", res[0].ExtraData["scope"])
	}
}

func TestFromData_ScopeClaim_Array(t *testing.T) {
	tok := makeJWT(t,
		map[string]interface{}{"alg": "RS256"},
		map[string]interface{}{"scopes": []interface{}{"admin", "billing"}},
	)
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if res[0].ExtraData["scope"] != "admin,billing" {
		t.Errorf("scope = %q, want admin,billing", res[0].ExtraData["scope"])
	}
}

func TestFromData_AudClaim_Array(t *testing.T) {
	tok := makeJWT(t,
		map[string]interface{}{"alg": "RS256"},
		map[string]interface{}{"aud": []interface{}{"api1", "api2"}},
	)
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if res[0].ExtraData["aud"] != "api1,api2" {
		t.Errorf("aud = %q, want comma-joined", res[0].ExtraData["aud"])
	}
}

func TestFromData_KidExposed(t *testing.T) {
	tok := makeJWT(t,
		map[string]interface{}{"alg": "RS256", "kid": "key-2024-01"},
		map[string]interface{}{"sub": "u"},
	)
	res, _ := redactiontest.FromData(t, Scanner{}, context.Background(), false, []byte(tok))
	if res[0].ExtraData["kid"] != "key-2024-01" {
		t.Errorf("kid missing: %+v", res[0].ExtraData)
	}
}

func TestRedact(t *testing.T) {
	tok := makeJWT(t, map[string]interface{}{"alg": "none"}, map[string]interface{}{"x": 1})
	r := redact(tok)
	if !strings.HasPrefix(r, "eyJ") {
		t.Fatalf("missing prefix: %q", r)
	}
	if r == tok {
		t.Fatalf("redact didn't redact")
	}
}
