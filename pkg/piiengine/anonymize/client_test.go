package anonymize

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

type languageTransport func(analyzeRequest) (int, []Finding)

func (respond languageTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	var payload analyzeRequest
	if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
		return nil, err
	}
	status, findings := respond(payload)
	response := httptest.NewRecorder()
	response.WriteHeader(status)
	if err := json.NewEncoder(response).Encode(findings); err != nil {
		return nil, err
	}
	return response.Result(), nil
}

func languageSupervisor(t *testing.T, language string, transport languageTransport) *Supervisor {
	t.Helper()
	supervisor, err := New(Config{Cmd: []string{"unused"}, Language: language})
	if err != nil {
		t.Fatal(err)
	}
	supervisor.started = true
	supervisor.baseURL = "http://127.0.0.1"
	supervisor.hc.Transport = transport
	return supervisor
}

func TestAnalyzeLanguageSelection(t *testing.T) {
	for _, test := range []struct {
		name, text, language string
		want                 []string
	}{
		{"kanji", "東京都港区", "auto", []string{"ja"}},
		{"hiragana", "やまだです。", "", []string{"ja"}},
		{"katakana", "ヤマダ タロウ", "auto", []string{"ja"}},
		{"english", "Contact Alice Smith.", "", []string{"en"}},
		{"latin", "Éłïśë", "auto", []string{"en"}},
		{"digits", "+81 (03) 1234-5678", "auto", []string{"ja"}},
		{"punctuation", "！？ 📞", "", []string{"ja"}},
		{"mixed", "山田です。\nCall Alice.", "auto", []string{"ja", "en"}},
		{"mixed empty hint", "Alice と Bob", "", []string{"ja", "en"}},
		{"explicit ja", "山田 and Alice", "ja", []string{"ja"}},
		{"explicit en", "山田 and Alice", "en", []string{"en"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var languages []string
			supervisor := languageSupervisor(t, test.language, func(req analyzeRequest) (int, []Finding) {
				if req.Text != test.text {
					t.Errorf("expected the entire chunk, got %q", req.Text)
				}
				languages = append(languages, req.Language)
				return http.StatusOK, nil
			})
			got, err := supervisor.Analyze(t.Context(), test.text, "")
			if err != nil || len(got) != 0 {
				t.Fatalf("expected a clean result, got %v, %v", got, err)
			}
			if !slices.Equal(languages, test.want) {
				t.Errorf("got languages %v, want %v", languages, test.want)
			}
		})
	}
}

func TestAnalyzeMixedMergesOnlyIdenticalSpansAndLabels(t *testing.T) {
	first := Finding{EntityType: "PERSON", Start: 0, End: 2, Score: 0.97, Text: "山田"}
	second := Finding{EntityType: "PERSON", Start: 8, End: 10, Score: 0.91, Text: "山田"}
	english := Finding{EntityType: "PERSON", Start: 3, End: 7, Score: 0.93, Text: "Alex"}
	otherLabel := Finding{EntityType: "LOCATION", Start: 0, End: 2, Score: 0.6, Text: "山田"}
	overlap := Finding{EntityType: "PERSON", Start: 0, End: 7, Score: 0.7, Text: "山田 Alex"}
	supervisor := languageSupervisor(t, "", func(req analyzeRequest) (int, []Finding) {
		if req.Language == "ja" {
			weak := english
			weak.Score = 0.4
			return http.StatusOK, []Finding{first, second, weak}
		}
		weak := first
		weak.Score = 0.5
		return http.StatusOK, []Finding{weak, english, otherLabel, overlap}
	})
	got, err := supervisor.Analyze(t.Context(), "山田 Alex 山田", "auto")
	if err != nil {
		t.Fatal(err)
	}
	if want := []Finding{first, second, english, otherLabel, overlap}; !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestAnalyzeMixedSingleLanguageFindings(t *testing.T) {
	for _, test := range []struct {
		name, noMatch string
		failed        bool
	}{
		{"ja failed", "ja", true},
		{"en failed", "en", true},
		{"ja clean", "ja", false},
		{"en clean", "en", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs strings.Builder
			previous := log.Writer()
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(previous) })
			want := []Finding{{EntityType: "PERSON", Start: 0, End: 2, Text: "山田"}}
			supervisor := languageSupervisor(t, "", func(req analyzeRequest) (int, []Finding) {
				if req.Language != test.noMatch {
					return http.StatusOK, want
				}
				if test.failed {
					return http.StatusInternalServerError, []Finding{{Text: req.Text}}
				}
				return http.StatusOK, nil
			})
			got, err := supervisor.Analyze(t.Context(), "山田 and Alice", "")
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("got %v, %v; want %v, nil", got, err, want)
			}
			if !test.failed && logs.Len() != 0 {
				t.Errorf("unexpected warning for a clean response: %q", logs.String())
			}
			if test.failed && (!strings.Contains(logs.String(), "failed_language="+test.noMatch) || strings.Contains(logs.String(), "山田")) {
				t.Errorf("expected a warning naming only the failed language, got %q", logs.String())
			}
		})
	}
}

func TestAnalyzeMixedFailuresAreNotCleanResults(t *testing.T) {
	for _, failed := range []string{"ja", "en", "both"} {
		t.Run(failed, func(t *testing.T) {
			var hits int
			supervisor := languageSupervisor(t, "", func(req analyzeRequest) (int, []Finding) {
				hits++
				if req.Language == failed || failed == "both" {
					return http.StatusInternalServerError, nil
				}
				return http.StatusOK, nil
			})
			for range 2 {
				got, err := supervisor.Analyze(t.Context(), "連絡先: Alice", "auto")
				if len(got) != 0 || !errors.Is(err, ErrEngineFailed) {
					t.Fatalf("got %v, %v; want no findings and ErrEngineFailed", got, err)
				}
			}
			if hits != 4 {
				t.Errorf("got %d requests, want both languages on both attempts", hits)
			}
		})
	}
}

func TestAnalyzeMixedCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var hits int
	supervisor := languageSupervisor(t, "", func(analyzeRequest) (int, []Finding) {
		hits++
		cancel()
		return http.StatusOK, []Finding{{EntityType: "PERSON"}}
	})
	got, err := supervisor.Analyze(ctx, "山田 and Alice", "auto")
	if len(got) != 0 || !errors.Is(err, context.Canceled) || hits != 1 {
		t.Fatalf("got %v, %v, %d requests; want cancellation after one request", got, err, hits)
	}
}
