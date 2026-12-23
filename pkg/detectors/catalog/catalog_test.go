package catalog

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/tokenverify"
)

// Every imported pattern must compile under RE2 and carry a prefilter
// keyword: a keywordless format would never be scheduled by the engine.
func TestRulesCompileAndHaveKeywords(t *testing.T) {
	ids := map[string]bool{}
	for _, r := range rules {
		if ids[r.ID] {
			t.Errorf("%s listed twice", r.ID)
		}
		ids[r.ID] = true
		if _, err := r.format().Compile(); err != nil {
			t.Errorf("%s: %v", r.ID, err)
		}
		if len(r.Keywords) == 0 {
			t.Errorf("%s: no keywords", r.ID)
		}
		if r.Type.String() == "Unknown" {
			t.Errorf("%s: type has no String() name", r.ID)
		}
	}
}

func TestHostsRegisteredWithFormats(t *testing.T) {
	registered := map[detectors.DetectorType]bool{}
	for _, d := range detectors.All() {
		registered[d.Type()] = true
	}
	for _, h := range Hosts() {
		if !registered[h.Type()] {
			t.Errorf("host %s not registered", h.Type())
		}
		if len(h.Formats())+len(Extensions()[h.Type()]) == 0 || len(h.Keywords()) == 0 {
			t.Errorf("host %s has no formats or keywords", h.Type())
		}
	}
	for typ := range Extensions() {
		if len(detectors.FormatsFor(typ)) == 0 {
			t.Errorf("extension formats for %s not registered", typ)
		}
	}
}

// The secret group, entropy floor, and placeholder filter apply to host
// scanners and extensions alike; results are typed, tagged, and redacted.
func TestHostMatchContract(t *testing.T) {
	var h *Host
	for _, c := range Hosts() {
		if c.Type() == detectors.Typeform {
			h = c
		}
	}
	if h == nil {
		t.Fatal("Typeform host missing")
	}
	secret := "tfp_" + "Fq8XkL2mNp4Rs7Tv9Wy3Zb6Cd1Eh5G" + "j_Ka9Lm3Np7Qr2StUv4Wx6Yz8Ab1C"
	fakeProvider(t, respond(tokenverify.Rule{Status: http.StatusUnauthorized}))
	res, err := h.FromData(context.Background(), true, []byte("TYPEFORM_TOKEN="+secret+"\n"))
	if err != nil || len(res) != 1 {
		t.Fatalf("got %v, %v; want one result", res, err)
	}
	r := res[0]
	if string(r.Raw) != secret || r.DetectorType != detectors.Typeform || r.Verified {
		t.Fatalf("unexpected result %+v", r)
	}
	if r.ExtraData["verification"] == "" || !strings.HasPrefix(r.ExtraData["format"], "betterleaks.typeform") {
		t.Fatalf("missing catalog tags: %v", r.ExtraData)
	}
	if strings.Contains(r.SafeRedacted(), secret) {
		t.Fatal("redacted form leaks the secret")
	}
	if res, _ := h.FromData(context.Background(), false, []byte("typeform tfp_${TYPEFORM_TOKEN}")); len(res) != 0 {
		t.Fatalf("placeholder matched: %v", res)
	}
}

func reverse(s string) []byte {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}
