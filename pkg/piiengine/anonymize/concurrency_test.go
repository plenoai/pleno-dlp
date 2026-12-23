package anonymize

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// syntheticJapaneseTexts are the inputs of the concurrency regression
// client. Every value is made up; each holds one or two digit runs the
// legacy fake reports as PHONE_NUMBER.
var syntheticJapaneseTexts = []string{
	"試験太郎の電話は 090-0000-0001 です",
	"連絡先 03-0000-0002 まで",
	"架空花子 080-0000-0003 と 070-0000-0004",
	"番号なしの行",
	"〒000-0005 架空県試験市",
	"内線 0006 に転送",
	"担当: 見本次郎 (050-0000-0007)",
	"090-0000-0008",
	"予約番号は 0009、電話は 06-0000-0010",
	"末尾に番号 0011",
	"試験株式会社 代表 0120-000-012",
	"二行目\n045-000-0013 に連絡",
}

// legacyFindings is the deterministic answer of the legacy fake: one
// PHONE_NUMBER per run of digits and hyphens, with code-point offsets
// like the Python engine reports.
func legacyFindings(text string) []Finding {
	findings := []Finding{}
	runes := []rune(text)
	for i := 0; i < len(runes); {
		if runes[i] < '0' || runes[i] > '9' {
			i++
			continue
		}
		j := i
		for j < len(runes) && (runes[j] == '-' || (runes[j] >= '0' && runes[j] <= '9')) {
			j++
		}
		findings = append(findings, Finding{
			EntityType: "PHONE_NUMBER",
			Start:      i,
			End:        j,
			Score:      0.75,
			Text:       string(runes[i:j]),
		})
		i = j
	}
	return findings
}

// legacyEngine imitates a released Japanese pipeline whose tokenizer is
// not reentrant: a request that arrives while another one is inside the
// pipeline fails with HTTP 500 "Already borrowed". The failure body
// echoes the request text, so a client that copied it into an error
// would leak scanned text.
type legacyEngine struct {
	inside   atomic.Int64
	overlaps atomic.Int64

	// hold runs while a request owns the tokenizer.
	hold func()
}

func (l *legacyEngine) analyze(req analyzeRequest) (int, []Finding, string) {
	if l.inside.Add(1) > 1 {
		l.inside.Add(-1)
		l.overlaps.Add(1)
		body, _ := json.Marshal(map[string]string{
			"detail": "RuntimeError: Already borrowed",
			"input":  req.Text,
		})
		return http.StatusInternalServerError, nil, string(body)
	}
	defer l.inside.Add(-1)
	if l.hold != nil {
		l.hold()
	}
	return http.StatusOK, legacyFindings(req.Text), ""
}

type analyzeOutcome struct {
	findings []Finding
	err      error
}

// runCallers analyzes every synthetic text once, spread over the given
// number of concurrent callers, and returns the outcome per text.
func runCallers(t *testing.T, s *Supervisor, callers int) []analyzeOutcome {
	t.Helper()
	outcomes := make([]analyzeOutcome, len(syntheticJapaneseTexts))
	work := make(chan int)
	var wg sync.WaitGroup
	for c := 0; c < callers; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range work {
				findings, err := s.Analyze(context.Background(), syntheticJapaneseTexts[index], "ja")
				outcomes[index] = analyzeOutcome{findings: findings, err: err}
			}
		}()
	}
	for index := range syntheticJapaneseTexts {
		work <- index
	}
	close(work)
	wg.Wait()
	return outcomes
}

func newLegacySupervisor(t *testing.T, legacy *legacyEngine, maxInFlight int) (*Supervisor, *fakeEngine) {
	t.Helper()
	fe := newFakeEngine(t)
	fe.analyzeFn = legacy.analyze
	s := makeSupervisor(t, fe)
	if maxInFlight != 0 {
		s.slots = make(chan struct{}, maxInFlight)
	}
	t.Cleanup(func() { _ = s.Stop() })
	return s, fe
}

// assertNoScannedText fails when an error message carries any part of a
// synthetic input: errors reach the scan log.
func assertNoScannedText(t *testing.T, err error) {
	t.Helper()
	message := err.Error()
	for _, text := range syntheticJapaneseTexts {
		if strings.Contains(message, text) {
			t.Fatalf("error message contains scanned text: %q", message)
		}
		for _, finding := range legacyFindings(text) {
			if strings.Contains(message, finding.Text) {
				t.Fatalf("error message contains an entity value: %q", message)
			}
		}
	}
	for _, r := range message {
		if r > utf8.RuneSelf {
			t.Fatalf("error message contains non-ASCII text: %q", message)
		}
	}
}

// TestAnalyze_LegacyEngineOneVsFourCallers is the concurrency regression
// client for the "Already borrowed" failure: 1 and 4 concurrent callers
// over the same texts must return the same entities at the same offsets,
// with no failed or skipped request.
func TestAnalyze_LegacyEngineOneVsFourCallers(t *testing.T) {
	results := map[int][]analyzeOutcome{}
	for _, callers := range []int{1, 4} {
		legacy := &legacyEngine{hold: func() { time.Sleep(2 * time.Millisecond) }}
		s, fe := newLegacySupervisor(t, legacy, 0)
		outcomes := runCallers(t, s, callers)
		for index, outcome := range outcomes {
			if outcome.err != nil {
				t.Fatalf("callers=%d text %d: Analyze failed: %v", callers, index, outcome.err)
			}
			want := legacyFindings(syntheticJapaneseTexts[index])
			if !reflect.DeepEqual(outcome.findings, want) {
				t.Fatalf("callers=%d text %d: findings %+v, want %+v", callers, index, outcome.findings, want)
			}
		}
		if got := legacy.overlaps.Load(); got != 0 {
			t.Fatalf("callers=%d: %d requests overlapped inside the engine", callers, got)
		}
		if got, want := fe.hits.Load(), int64(len(syntheticJapaneseTexts)); got != want {
			t.Fatalf("callers=%d: engine saw %d requests, want %d (no retry, no skip)", callers, got, want)
		}
		results[callers] = outcomes
	}
	if !reflect.DeepEqual(results[1], results[4]) {
		t.Fatalf("1 and 4 callers disagree:\n1: %+v\n4: %+v", results[1], results[4])
	}
}

// TestAnalyze_OverlapFailsClosed lifts the cap so requests overlap in
// the legacy engine. Each affected call must return an error that names
// the cause and carries no text; none may come back as a clean result.
func TestAnalyze_OverlapFailsClosed(t *testing.T) {
	overlapped := make(chan struct{})
	var once sync.Once
	legacy := &legacyEngine{}
	legacy.hold = func() {
		// Keep the tokenizer borrowed until another request collides.
		deadline := time.After(5 * time.Second)
		for legacy.overlaps.Load() == 0 {
			select {
			case <-deadline:
				return
			case <-time.After(time.Millisecond):
			}
		}
		once.Do(func() { close(overlapped) })
	}
	s, fe := newLegacySupervisor(t, legacy, 4)
	outcomes := runCallers(t, s, 4)

	select {
	case <-overlapped:
	default:
		t.Fatal("requests never overlapped; the test did not exercise the failure")
	}
	failed := 0
	for index, outcome := range outcomes {
		if outcome.err == nil {
			want := legacyFindings(syntheticJapaneseTexts[index])
			if !reflect.DeepEqual(outcome.findings, want) {
				t.Fatalf("text %d: findings %+v without an error, want %+v", index, outcome.findings, want)
			}
			continue
		}
		failed++
		if outcome.findings != nil {
			t.Fatalf("text %d: findings returned together with an error", index)
		}
		if !errors.Is(outcome.err, ErrEngineFailed) || !errors.Is(outcome.err, ErrEngineConcurrency) {
			t.Fatalf("text %d: error %v, want ErrEngineFailed and ErrEngineConcurrency", index, outcome.err)
		}
		assertNoScannedText(t, outcome.err)
	}
	if got := legacy.overlaps.Load(); int64(failed) != got {
		t.Fatalf("%d calls failed but the engine rejected %d: a rejection was reported as clean", failed, got)
	}
	if failed == 0 {
		t.Fatal("no call failed although requests overlapped")
	}
	if got, want := fe.hits.Load(), int64(len(syntheticJapaneseTexts)); got != want {
		t.Fatalf("engine saw %d requests, want %d", got, want)
	}
}

// TestAnalyze_QueuedCallHonoursContext checks that a call waiting for
// the slot ends with the context error instead of an empty result.
func TestAnalyze_QueuedCallHonoursContext(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	legacy := &legacyEngine{hold: func() {
		once.Do(func() { close(entered) })
		<-release
	}}
	s, fe := newLegacySupervisor(t, legacy, 0)

	first := make(chan analyzeOutcome, 1)
	go func() {
		findings, err := s.Analyze(context.Background(), syntheticJapaneseTexts[0], "ja")
		first <- analyzeOutcome{findings: findings, err: err}
	}()
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	findings, err := s.Analyze(ctx, syntheticJapaneseTexts[1], "ja")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued Analyze error = %v, want context.DeadlineExceeded", err)
	}
	if findings != nil {
		t.Fatalf("queued Analyze returned findings %+v with an error", findings)
	}
	assertNoScannedText(t, err)

	close(release)
	outcome := <-first
	if outcome.err != nil {
		t.Fatalf("first Analyze: %v", outcome.err)
	}
	if got := fe.hits.Load(); got != 1 {
		t.Fatalf("engine saw %d requests, want 1: the queued call must not be sent", got)
	}
}

func TestNew_MaxInFlight(t *testing.T) {
	if _, err := New(Config{Cmd: []string{"x"}, MaxInFlight: -1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("negative MaxInFlight: error %v, want ErrInvalidConfig", err)
	}
	s, err := New(Config{Cmd: []string{"x"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := cap(s.slots); DefaultMaxInFlight != 1 || got != 1 {
		t.Fatalf("default slots = %d, want 1", got)
	}
	s, err = New(Config{Cmd: []string{"x"}, MaxInFlight: 4})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := cap(s.slots); got != 4 {
		t.Fatalf("slots = %d, want 4", got)
	}
}
