package catalog

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/internal/redactiontest"
)

// synth returns n characters of a fixed, high-entropy alphanumeric sequence.
// Extra fixtures are assembled at run time so that no credential-shaped
// literal is committed.
func synth(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	alphabet := "0123456789" + strings.ToUpper(letters) + letters
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[(7+i*23)%len(alphabet)]
	}
	return string(b)
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// extraFixtures holds the positives for extraRules, which the generator
// does not know about. Each has the secret the rule must extract.
var extraFixtures = func() map[string]struct{ data, secret string } {
	type fx = struct{ data, secret string }
	assign := func(name, secret string) fx { return fx{name + "=" + secret + "\n", secret} }
	adcJSON, _ := json.Marshal(map[string]string{ // a map of strings always encodes
		"client_id":     "1234-" + synth(12) + ".apps.googleusercontent.com",
		"client_secret": synth(24),
		"refresh_token": synth(40),
		"type":          "authorized_user",
	})
	adc := string(adcJSON)
	scalr := b64(`{"alg":"HS256","typ":"JWT"}`) + "." + b64(`{"iss":"user","jti":"at-`) + synth(30) + "." + synth(43)
	return map[string]fx{
		"betterleaks.auth0-client-secret.1":               assign("AUTH0_CLIENT_SECRET", synth(64)),
		"betterleaks.gcp-application-default-credentials": {adc, adc},
		"betterleaks.monday-api-token.1":                  assign("MONDAY_TOKEN", "eyJ"+synth(20)+".eyJ"+synth(60)+"."+synth(43)),
		"betterleaks.ovh-application-secret":              assign("OVH_APPLICATION_SECRET", synth(32)),
		"betterleaks.paypal-client-secret.1":              assign("PAYPAL_CLIENT_SECRET", synth(80)),
		"betterleaks.scalr-api-access-token.1":            assign("SCALR_API_TOKEN", scalr),
		"betterleaks.upstash-redis-rest-token.1":          assign("UPSTASH_REDIS_REST_TOKEN", synth(40)),
		"veles.secrets/hcpclientcredentials":              assign("HCP_CLIENT_SECRET", synth(64)),
	}
}()

// emittedBy lists formats whose positive a sibling configured earlier always
// claims first, because the scanner reports a secret once. Such a format must
// still fire alone, and exactly the named sibling must own the shared result,
// so an entry that is no longer true fails the test.
var emittedBy = map[string]string{
	// Upstream ships the same pattern for both halves of the key pair.
	"betterleaks.bittrex-secret-key": "betterleaks.bittrex-access-key",
	// A Scalr token is also a JWT, and the generic JWT format comes first, so
	// the Scalr check is not reached through the JWT surface.
	"betterleaks.scalr-api-access-token.1": "betterleaks.jwt",
}

// target is one scan surface: a catalog host or the extension formats of a
// provider type, with the formats configured on it.
type target struct {
	typ     detectors.DetectorType
	host    bool
	formats []*detectors.Format
	// scan runs the whole surface, siblings included.
	scan func(path string, data []byte) ([]detectors.Result, error)
}

// runtimeTargets returns every configured surface, scanned through the
// detector registry the engine uses rather than through rebuilt formats.
func runtimeTargets(t *testing.T) []target {
	t.Helper()
	var out []target
	for _, h := range Hosts() {
		d, ok := detectors.Registered(h.Type())
		if !ok {
			t.Errorf("host %s not registered", h.Type())
			continue
		}
		out = append(out, target{typ: h.Type(), host: true, formats: h.Formats(),
			scan: func(_ string, data []byte) ([]detectors.Result, error) {
				return redactiontest.FromData(t, d, context.Background(), false, data)
			}})
	}
	for typ, fs := range Extensions() {
		if !slices.Equal(fs, detectors.FormatsFor(typ)) {
			t.Errorf("%s: registered formats differ from the catalog's extensions", typ)
		}
		out = append(out, target{typ: typ, formats: fs,
			scan: func(path string, data []byte) ([]detectors.Result, error) {
				return detectors.AppendFormatResults(typ, path, data, nil), nil
			}})
	}
	return out
}

// with returns tg reconfigured with fs, scanned the way tg is.
func (tg target) with(fs []*detectors.Format) target {
	out := target{typ: tg.typ, host: tg.host, formats: fs}
	if tg.host {
		h := &Host{t: tg.typ, formats: fs}
		out.scan = func(_ string, data []byte) ([]detectors.Result, error) {
			return h.FromData(context.Background(), false, data)
		}
	} else {
		out.scan = func(path string, data []byte) ([]detectors.Result, error) {
			return detectors.MatchFormatsAt(tg.typ, fs, path, data, nil), nil
		}
	}
	return out
}

// positive is a fixture ready to scan; secret is "" when the generator does
// not record which part of the sample is the credential.
type positive struct {
	data         []byte
	path, secret string
}

func positiveFor(id string) (positive, bool) {
	if fx, ok := fixtures[id]; ok {
		return positive{data: reverse(fx.data), path: fx.path}, true
	}
	fx, ok := extraFixtures[id]
	return positive{data: []byte(fx.data), secret: fx.secret}, ok
}

// checkFires reports why format id of tg does not own its positive: it must
// fire alone, honor its path constraint, and be the format the full surface
// attributes the secret to. A sibling's match never counts.
func checkFires(tg target, id string, p positive) error {
	i := slices.IndexFunc(tg.formats, func(f *detectors.Format) bool { return f.ID == id })
	if i < 0 {
		return errors.New("format not configured")
	}
	solo := tg.formats[i : i+1]
	if tg.formats[i].Path != "" {
		for _, path := range []string{"", "unrelated.path-constraint"} {
			if got := detectors.MatchFormatsAt(tg.typ, solo, path, p.data, nil); len(got) != 0 {
				return fmt.Errorf("path-constrained format fired at path %q", path)
			}
		}
	}
	own := detectors.MatchFormatsAt(tg.typ, solo, p.path, p.data, nil)
	if len(own) == 0 {
		return errors.New("format did not fire on its own fixture")
	}
	all, err := tg.scan(p.path, p.data)
	if err != nil {
		return err
	}
	for _, r := range append(slices.Clone(own), all...) {
		if err := checkResult(tg.typ, r); err != nil {
			return err
		}
	}
	if p.secret != "" && string(own[0].Raw) != p.secret {
		return errors.New("format extracted something other than the fixture's secret")
	}
	emitter := id
	if s, ok := emittedBy[id]; ok {
		emitter = s
	}
	var emitted []string
	for _, r := range all {
		if r.ExtraData["format"] == emitter && string(r.Raw) == string(own[0].Raw) {
			return nil
		}
		emitted = append(emitted, r.ExtraData["format"])
	}
	return fmt.Errorf("surface emitted %v, not %s", emitted, emitter)
}

// checkResult applies the unverified, typed and redacted result contract.
func checkResult(typ detectors.DetectorType, r detectors.Result) error {
	id := r.ExtraData["format"]
	if r.DetectorType != typ {
		return fmt.Errorf("%s: result type %s, want %s", id, r.DetectorType, typ)
	}
	if r.Verified || r.VerificationErr != nil || r.ExtraData["verification"] != "not-attempted" {
		return fmt.Errorf("%s: verification attempted without verify", id)
	}
	if r.Redacted == "" || strings.Contains(r.Redacted, string(r.Raw)) {
		return fmt.Errorf("%s: redacted form is empty or leaks the secret", id)
	}
	if len(r.Raw) >= 12 && r.Redacted != string(r.Raw[:4])+"…" {
		return fmt.Errorf("%s: redacted form %q, want a four-byte prefix", id, r.Redacted)
	}
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// forbidProviderCalls fails the test on any catalog verification request.
func forbidProviderCalls(t *testing.T) {
	t.Helper()
	old := verifyClient
	verifyClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected provider request to %s", r.URL.Host)
		return nil, errors.New("provider calls are forbidden in this test")
	})}
	t.Cleanup(func() { verifyClient = old })
}

// The declared rules, the configured formats and the fixtures must name the
// same IDs, and each configured format must carry its rule's declaration.
func TestCatalogRegistrationMatchesRulesAndFixtures(t *testing.T) {
	configured := map[string]*detectors.Format{}
	typeOf := map[string]detectors.DetectorType{}
	for _, tg := range runtimeTargets(t) {
		for _, f := range tg.formats {
			if configured[f.ID] != nil {
				t.Errorf("%s configured twice", f.ID)
			}
			configured[f.ID], typeOf[f.ID] = f, tg.typ
			if tg.host && f.Path != "" {
				t.Errorf("%s: path-constrained format on a host scanner never sees a path", f.ID)
			}
		}
	}
	declared := map[string]bool{}
	check := func(r rule, hasFixture bool) {
		if declared[r.ID] {
			t.Errorf("%s declared twice", r.ID)
		}
		declared[r.ID] = true
		if !hasFixture {
			t.Errorf("%s: no fixture", r.ID)
		}
		f := configured[r.ID]
		if f == nil {
			t.Errorf("%s: declared but not configured", r.ID)
			return
		}
		if typeOf[r.ID] != r.Type || f.Pattern != r.Pattern || f.Path != r.Path || f.Group != r.Group ||
			f.MinEntropy != r.MinEntropy || !slices.Equal(f.Keywords, r.Keywords) {
			t.Errorf("%s: configured format differs from its rule", r.ID)
		}
		if (f.Prefilter != nil) != (prefilters[r.ID] != nil) {
			t.Errorf("%s: prefilter not wired as declared", r.ID)
		}
		if _, ok := checks[r.ID]; ok != (f.Verify != nil) {
			t.Errorf("%s: verify hook not wired as declared", r.ID)
		}
	}
	for _, r := range rules {
		fx, ok := fixtures[r.ID]
		check(r, ok)
		if (fx.path != "") != (r.Path != "") {
			t.Errorf("%s: fixture path %q does not fit constraint %q", r.ID, fx.path, r.Path)
		}
	}
	for _, r := range extraRules {
		_, ok := extraFixtures[r.ID]
		check(r, ok)
	}
	for id := range configured {
		if !declared[id] {
			t.Errorf("%s: configured but not declared", id)
		}
	}
	for id := range fixtures {
		if !declared[id] {
			t.Errorf("%s: fixture for unknown rule", id)
		}
	}
	for id := range extraFixtures {
		if !declared[id] {
			t.Errorf("%s: extra fixture for unknown rule", id)
		}
	}
	for id, by := range emittedBy {
		if !declared[id] || !declared[by] || typeOf[id] != typeOf[by] {
			t.Errorf("emittedBy: %s and %s do not share a surface", id, by)
		}
	}
}

// Every configured format, extra rules included, fires on its own positive
// both alone and through the registered surface it belongs to.
func TestEveryRuleHasAFiringFixture(t *testing.T) {
	forbidProviderCalls(t)
	for _, tg := range runtimeTargets(t) {
		for _, f := range tg.formats {
			p, ok := positiveFor(f.ID)
			if !ok {
				t.Errorf("%s: no fixture", f.ID)
				continue
			}
			if err := checkFires(tg, f.ID, p); err != nil {
				t.Errorf("%s: %v (fixture %q)", f.ID, err, p.data)
			}
		}
	}
}

// The firing check must reject a removed or disabled format even when a
// sibling on the same surface still matches the fixture.
func TestFiringCheckIsNotSatisfiedBySiblings(t *testing.T) {
	forbidProviderCalls(t)
	siblingMatched := 0
	for _, tg := range runtimeTargets(t) {
		for i, f := range tg.formats {
			p, ok := positiveFor(f.ID)
			if !ok {
				continue // reported by TestEveryRuleHasAFiringFixture
			}
			removed := tg.with(slices.Delete(slices.Clone(tg.formats), i, i+1))
			if checkFires(removed, f.ID, p) == nil {
				t.Errorf("%s: check passes with the format removed", f.ID)
			}
			if res, _ := removed.scan(p.path, p.data); len(res) > 0 {
				siblingMatched++
			}
			fs := slices.Clone(tg.formats)
			fs[i] = &detectors.Format{ID: f.ID, Keywords: f.Keywords, Pattern: f.Pattern, Group: f.Group,
				MinEntropy: f.MinEntropy, Path: f.Path, Prefilter: func([]byte) bool { return false }}
			if checkFires(tg.with(fs), f.ID, p) == nil {
				t.Errorf("%s: check passes with the format disabled", f.ID)
			}
		}
	}
	if siblingMatched == 0 {
		t.Error("no fixture is matched by a sibling; the shared-surface case is not exercised")
	}

	// A sibling that claims the secret first is not the format under test,
	// even though that format is configured and fires alone.
	sibling := func(id string) *detectors.Format {
		return &detectors.Format{ID: id, Keywords: []string{"demo"}, Pattern: `demo=([a-zA-Z0-9]{20})`}
	}
	base := target{typ: detectors.Typeform, host: true}
	p := positive{data: []byte("demo=" + synth(20))}
	shared := base.with([]*detectors.Format{sibling("first"), sibling("second")})
	if err := checkFires(shared, "first", p); err != nil {
		t.Errorf("first: %v", err)
	}
	if checkFires(shared, "second", p) == nil {
		t.Error("second: check accepted a result emitted by first")
	}
}
