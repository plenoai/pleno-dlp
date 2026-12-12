package anonymize

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/plenoai/pleno-dlp/pkg/detectors"
	"github.com/plenoai/pleno-dlp/pkg/detectors/internal/redactiontest"
	"github.com/plenoai/pleno-dlp/pkg/piiengine/builtin"
)

func TestBuiltinDetector(t *testing.T) {
	scanner := New("builtin", builtin.New())
	text := "氏名: 李明、Name: Al, 住所: 東京都千代田区丸の内1-1-1、tel: (212) 555-0101、alice@example.test"
	got, err := redactiontest.FromData(t, scanner, t.Context(), true, []byte(text))
	if err != nil || len(got) != 5 {
		t.Fatalf("got %d results, %v", len(got), err)
	}
	streamed, err := redactiontest.FromReader(t, scanner, t.Context(), false, strings.NewReader(text), int64(len(text)))
	if err != nil || !reflect.DeepEqual(streamed, got) {
		t.Fatalf("streamed and buffered results differ: %v", err)
	}
	for _, result := range got {
		if result.DetectorType != detectors.PIIAnonymize || result.Verified || result.Redacted != "***" || result.SafeRedacted() != "***" || !utf8.ValidString(result.Redacted) ||
			result.ExtraData["finding_class"] != "pii" || result.ExtraData["engine"] != "builtin" || result.ExtraData["pii_kind"] == "" {
			t.Fatal("unexpected builtin result")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := redactiontest.FromReader(t, scanner, ctx, false, strings.NewReader(text), 1<<30); !errors.Is(err, context.Canceled) || len(got) > 0 {
		t.Fatalf("cancellation ignored: %v", err)
	}
	if got, err := redactiontest.FromData(t, scanner, ctx, false, []byte(text)); !errors.Is(err, context.Canceled) || len(got) > 0 {
		t.Fatalf("cancellation ignored: %v", err)
	}
	if got, err := redactiontest.FromReader(t, scanner, t.Context(), false, strings.NewReader("\x00"+text), int64(len(text)+1)); err != nil || len(got) != 0 {
		t.Fatalf("binary: %v", err)
	}
}

func TestLegacyDisplayUTF8(t *testing.T) {
	for _, raw := range []string{"李", "李明", "JD", "山田花子", "鈴木 愛", "***"} {
		results, err := (Scanner{}).results(t.Context(), []Finding{{EntityType: "PERSON", Text: raw}}, nil)
		if err != nil || len(results) != 1 || !utf8.ValidString(results[0].Redacted) || strings.Contains(results[0].Redacted, raw) {
			t.Fatalf("invalid legacy display for %d bytes: %v", len(raw), err)
		}
		if utf8.RuneCountInString(raw) <= 2 && results[0].Redacted != "***" {
			t.Error("short value partially exposed")
		}
	}
}

func TestBuiltinConcurrentIsolation(t *testing.T) {
	enabled, disabled := New("builtin", builtin.New()), New("off", nil)
	text := []byte("氏名: 李明; Name: Jane Doe; 090-1234-5678; alice@example.org")
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 30 {
				results, err := enabled.FromData(t.Context(), false, text)
				if err != nil || len(results) != 4 {
					t.Errorf("builtin: %d matches, %v", len(results), err)
					return
				}
				if results, err := disabled.FromReader(t.Context(), false, nil, 1<<30); err != nil || results != nil {
					t.Errorf("disabled scanner read data: %v", err)
					return
				}
			}
		})
	}
	workers.Wait()
}
