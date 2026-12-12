package anonymize

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type analyzeTransport func(*http.Request) (*http.Response, error)

func (transport analyzeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	defer request.Body.Close()
	return transport(request)
}

func testSupervisor(test testing.TB, enabled bool, transport analyzeTransport) *Supervisor {
	test.Helper()
	supervisor, err := New(Config{Cmd: []string{"unused"}, Language: "ja", CacheNegatives: enabled})
	if err != nil {
		test.Fatal(err)
	}
	supervisor.hc.Transport = transport
	supervisor.baseURL = "http://127.0.0.1"
	supervisor.started = true
	test.Cleanup(func() { _ = supervisor.Stop() })
	return supervisor
}

func TestAnalyzeNegativeCache(t *testing.T) {
	var requests []analyzeRequest
	transport := func(request *http.Request) (*http.Response, error) {
		var input analyzeRequest
		if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
			return nil, err
		}
		requests = append(requests, input)
		status, body := http.StatusOK, `[]`
		switch input.Text {
		case "fail":
			status = http.StatusServiceUnavailable
		case "person":
			body = `[{"entity_type":"PERSON","text":"person","start":0,"end":6,"score":0.96}]`
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	supervisor := testSupervisor(t, true, transport)
	for _, language := range []string{"", "ja", "en", "en"} {
		if got, err := supervisor.Analyze(t.Context(), "plain", language); err != nil || len(got) != 0 {
			t.Fatalf("Analyze(%q) = %v, %v", language, got, err)
		}
	}
	if len(requests) != 2 || requests[0].Language != "ja" || requests[1].Language != "en" {
		t.Fatalf("effective languages: %v", requests)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := supervisor.Analyze(canceled, "plain", "en"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled hit: %v", err)
	}
	want := []Finding{{EntityType: "PERSON", Text: "person", End: 6, Score: 0.96}}
	for range 2 {
		if _, err := supervisor.Analyze(t.Context(), "fail", ""); !errors.Is(err, ErrEngineFailed) {
			t.Fatalf("backend error: %v", err)
		}
		got, err := supervisor.Analyze(t.Context(), "person", "")
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("positive inference: %v, %v", got, err)
		}
		got[0].Text = "modified"
	}
	if err := supervisor.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := supervisor.Analyze(t.Context(), "plain", ""); !errors.Is(err, ErrNotStarted) {
		t.Fatalf("stopped hit: %v", err)
	}
	next := testSupervisor(t, true, transport)
	if _, err := next.Analyze(t.Context(), "plain", ""); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 7 {
		t.Fatalf("requests = %d, want 2 language misses, 2 failures, 2 positives, 1 new scan", len(requests))
	}
}

func BenchmarkAnalyzeNegativeCache(bench *testing.B) {
	for _, workload := range []string{"duplicate", "unique"} {
		for _, enabled := range []bool{false, true} {
			bench.Run(workload+"/cache="+strconv.FormatBool(enabled), func(bench *testing.B) {
				calls := 0
				supervisor := testSupervisor(bench, enabled, func(*http.Request) (*http.Response, error) {
					calls++
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`[]`))}, nil
				})
				prefix := strings.Repeat("ordinary prose. ", 256)
				text := prefix
				index := 0
				bench.ReportAllocs()
				for bench.Loop() {
					if workload == "unique" {
						text = prefix + strconv.Itoa(index)
						index++
					}
					if _, err := supervisor.Analyze(bench.Context(), text, ""); err != nil {
						bench.Fatal(err)
					}
				}
				bench.ReportMetric(float64(calls)/float64(bench.N), "requests/op")
			})
		}
	}
}
