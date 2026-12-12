package negcache

import (
	"context"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
)

func TestAnalyzeFullInputAndOptIn(t *testing.T) {
	prefix := strings.Repeat("a", 8192)
	for _, enabled := range []bool{false, true} {
		cache := New(enabled)
		calls := 0
		for _, text := range []string{prefix, prefix, prefix + "b"} {
			_, err := Analyze(t.Context(), cache, text, "", func() ([]string, error) {
				calls++
				return nil, nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		if (enabled && calls != 2) || (!enabled && calls != 3) {
			t.Fatalf("enabled=%t: inferences = %d", enabled, calls)
		}
	}
}

func TestAnalyzeCollisionAndEviction(t *testing.T) {
	if digest("c", "ab") == digest("bc", "a") {
		t.Fatal("ambiguous language and text boundary")
	}
	seen := make(map[uint16]string)
	var first, second string
	for index := range capacity + 1 {
		text := strconv.Itoa(index)
		key := digest(text, "")
		bucket := binary.BigEndian.Uint16(key[:]) % capacity
		if previous, ok := seen[bucket]; ok {
			first, second = previous, text
			break
		}
		seen[bucket] = text
	}
	cache := new(Cache)
	calls := 0
	for _, text := range []string{first, first, second, second, first} {
		_, err := Analyze(t.Context(), cache, text, "", func() ([]string, error) {
			calls++
			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls != 3 {
		t.Fatalf("inferences = %d, want 3", calls)
	}
}

func TestConcurrentAnalyze(t *testing.T) {
	failure := errors.New("backend unavailable")
	for _, scenario := range []struct {
		name     string
		findings []string
		err      error
	}{
		{name: "negative"},
		{name: "positive", findings: []string{"first"}},
		{name: "error", err: failure},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cache := new(Cache)
				release := make(chan struct{})
				go func() {
					_, err := Analyze(t.Context(), cache, "same", "en", func() ([]string, error) {
						<-release
						return scenario.findings, scenario.err
					})
					if err != scenario.err {
						t.Errorf("leader error = %v, want %v", err, scenario.err)
					}
				}()
				synctest.Wait()
				waiter := make(chan []string, 1)
				go func() {
					got, err := Analyze(t.Context(), cache, "same", "en", func() ([]string, error) {
						return []string{"second"}, nil
					})
					if err != nil {
						t.Errorf("waiter: %v", err)
					}
					waiter <- got
				}()
				synctest.Wait()
				close(release)
				got := <-waiter
				if scenario.err == nil && len(scenario.findings) == 0 {
					if len(got) != 0 {
						t.Fatal("repeated a concurrent negative inference")
					}
				} else if len(got) != 1 || got[0] != "second" {
					t.Fatalf("waiter did not run its own inference: %v", got)
				}
			})
		})
	}
}

func TestCancellationDoesNotPublishOrBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := new(Cache)
		leader, stopLeader := context.WithCancel(t.Context())
		waiter, stopWaiter := context.WithCancel(t.Context())
		result := make(chan error, 2)
		go func() {
			_, err := Analyze(leader, cache, "same", "", func() ([]string, error) {
				<-leader.Done()
				return nil, nil
			})
			result <- err
		}()
		synctest.Wait()
		go func() {
			_, err := Analyze(waiter, cache, "same", "", func() ([]string, error) {
				return nil, errors.New("unexpected inference")
			})
			result <- err
		}()
		synctest.Wait()
		for _, cancel := range []context.CancelFunc{stopWaiter, stopLeader} {
			cancel()
			if err := <-result; !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want cancellation", err)
			}
		}
		got, err := Analyze(t.Context(), cache, "same", "", func() ([]string, error) {
			return []string{"retry"}, nil
		})
		if len(got) != 1 || err != nil {
			t.Fatalf("canceled result was cached: %v, %v", got, err)
		}
	})
}
