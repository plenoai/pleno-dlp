package dlp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// Assembled at run time so the source holds no contiguous token.
var (
	redactSlack  = "xoxb-" + "2847561093847-4958271630495-" + "kT9vQ2mXw7LpZr4NsB8dHc3F"
	redactStripe = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dcQ9xLm2Vb"
	redactAWSID  = "AKIA" + "IOSFODNN7EXAMPLE"
	redactAWSKey = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
)

func mustRedact(t *testing.T, text string, opts RedactOptions) RedactResult {
	t.Helper()
	got, err := Redact(context.Background(), text, opts)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRedactReplacesEveryOccurrence(t *testing.T) {
	text := "担当😀 a=" + redactSlack + "\nb=" + redactSlack + " c=" + redactStripe + " end\x00\n"
	got := mustRedact(t, text, RedactOptions{})
	want := "担当😀 a=[REDACTED:SlackBotToken]\nb=[REDACTED:SlackBotToken] c=[REDACTED:Stripe] end\x00\n"
	if got.Text != want {
		t.Fatalf("got %q\nwant %q", got.Text, want)
	}
	if fmt.Sprint(got.Redactions) != "[{secret SlackBotToken 2} {secret Stripe 1}]" {
		t.Errorf("redactions = %v", got.Redactions)
	}
}

func TestRedactCoversPairsEncodingsAndPragmas(t *testing.T) {
	pair := "aws_access_key_id = " + redactAWSID + "\naws_secret_access_key = " + redactAWSKey + "\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(pair))
	for name, tc := range map[string]struct {
		text  string
		leaks []string
	}{
		"pair":           {pair, []string{redactAWSID, redactAWSKey}},
		"base64 twice":   {"x " + encoded + " y\nz " + encoded, []string{encoded[20:60], encoded[len(encoded)-30:]}},
		"percent":        {"q=" + url.QueryEscape(pair), []string{redactAWSID, url.QueryEscape(redactAWSKey)}},
		"cut token":      {`t = "` + redactSlack + strings.Repeat("Zq7", 60) + `"`, []string{"Zq7"}},
		"allow pragma":   {"t=" + redactSlack + " # pleno-dlp:allow", []string{redactSlack}},
		"allow next":     {"# pleno-dlp:allow-next-line\nt=" + redactSlack, []string{redactSlack}},
		"sparse percent": {"/cb?aws_secret_access_key=" + url.QueryEscape(redactAWSKey) + "&mail=taro%40example.co.jp&aws_access_key_id=" + redactAWSID, []string{redactAWSID, url.QueryEscape(redactAWSKey)}},
		"many of a kind": {manySlackTokens(300), []string{"xoxb-"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := mustRedact(t, tc.text, RedactOptions{})
			for _, leak := range tc.leaks {
				if strings.Contains(got.Text, leak) {
					t.Errorf("%q survives in %.400q", leak, got.Text)
				}
			}
		})
	}
}

func manySlackTokens(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "t=xoxb-%013d-4958271630495-kT9vQ2mXw7LpZr4NsB8d%04d\n", 2847561093847+i, i)
	}
	return b.String()
}

func TestRedactPIIIsOptIn(t *testing.T) {
	text := "mail taro.yamada@example.co.jp card 4242 4242 4242 4242 at 2026-01-02T03:04:05Z from 203.0.113.9"
	if got := mustRedact(t, text, RedactOptions{}); got.Text != text || len(got.Redactions) != 0 {
		t.Errorf("PII redacted without opt-in: %+v", got)
	}
	if got := mustRedact(t, text, RedactOptions{PIITypes: []string{"CREDIT_CARD"}}); got.Text != strings.Replace(text, "4242 4242 4242 4242", "[REDACTED:CREDIT_CARD]", 1) {
		t.Errorf("one type = %q", got.Text)
	}
	got := mustRedact(t, text, RedactOptions{PIITypes: []string{"*"}})
	if got.Text != "mail [REDACTED:EMAIL_ADDRESS] card [REDACTED:CREDIT_CARD] at 2026-01-02T03:04:05Z from 203.0.113.9" {
		t.Errorf("all types = %q", got.Text)
	}
}

func TestRedactFailsWithoutText(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := Redact(canceled, "t="+redactSlack, RedactOptions{})
	if !errors.Is(err, ErrRedact) || !errors.Is(err, context.Canceled) || got.Text != "" {
		t.Errorf("canceled: %+v, %v", got, err)
	}
	for _, opts := range []RedactOptions{{Detectors: []string{"Nope"}}, {PIITypes: []string{"NOPE"}}} {
		if got, err := Redact(context.Background(), redactSlack, opts); err == nil || got.Text != "" {
			t.Errorf("%+v: %+v, %v", opts, got, err)
		}
	}
	for _, doc := range []string{"", "{", `{"a":`, `{} {}`, `[1,]`, `{"a":"` + redactSlack} {
		got, err := RedactJSON(context.Background(), []byte(doc), RedactOptions{})
		if !errors.Is(err, ErrRedact) || got.Text != "" {
			t.Errorf("%q: %+v, %v", doc, got, err)
		} else if strings.Contains(err.Error(), "xoxb") {
			t.Errorf("error quotes the input: %v", err)
		}
	}
}

func TestRedactJSONKeepsShape(t *testing.T) {
	same := `{"z":[1,2.50,12345678901234567890,true,null,{}],"a":{"b":[],"c":"<x>\n\"y\" 日本"},"d":[[],["e"]]}`
	got, err := RedactJSON(context.Background(), []byte(same), RedactOptions{PIITypes: []string{"*"}})
	if err != nil || got.Text != same {
		t.Fatalf("clean document changed: %s, %v", got.Text, err)
	}
	for _, scalar := range []string{`"x"`, `1`, `null`, `[]`, `{}`} {
		if got, err := RedactJSON(context.Background(), []byte(scalar), RedactOptions{}); err != nil || got.Text != scalar {
			t.Errorf("%s -> %q, %v", scalar, got.Text, err)
		}
	}

	pem := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEAx9vQ2mXw7LpZr4NsB8dHc3FkT9vQ2mXw7LpZr4NsB8dHc3Fa\n", 12) + "-----END RSA PRIVATE KEY-----"
	inner, _ := json.Marshal(map[string]string{"token": redactStripe})
	doc, _ := json.Marshal(map[string]any{
		"events": []any{
			map[string]any{"message": "post " + redactSlack, "at": 1767155706123},
			map[string]any{"aws_access_key_id": redactAWSID, "aws_secret_access_key": redactAWSKey},
			map[string]any{redactSlack: "as key", "nested": string(inner), "pem": pem},
		},
		"card": 4242424242424242,
	})
	got, err = RedactJSON(context.Background(), doc, RedactOptions{PIITypes: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{redactSlack, redactStripe, redactAWSID, redactAWSKey, "MIIEowIBAAK", "4242424242424242"} {
		if strings.Contains(got.Text, leak) {
			t.Errorf("%q survives in %s", leak, got.Text)
		}
	}
	var out struct {
		Events []map[string]any
		Card   string
	}
	if err := json.Unmarshal([]byte(got.Text), &out); err != nil {
		t.Fatalf("invalid output: %v\n%s", err, got.Text)
	}
	if out.Events[0]["message"] != "post [REDACTED:SlackBotToken]" || out.Events[0]["at"] != 1767155706123.0 ||
		out.Events[2]["[REDACTED:SlackBotToken]"] != "as key" || out.Events[2]["nested"] != `{"token":"[REDACTED:Stripe]"}` || out.Card != "[REDACTED:CREDIT_CARD]" {
		t.Errorf("output = %s", got.Text)
	}
}
