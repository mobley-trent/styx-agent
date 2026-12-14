package search

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
)

// fakeProvider is a hermetic inner provider: it counts requests and returns a
// different title on each, so a cached answer is visible as an unchanged one.
type fakeProvider struct {
	mu      sync.Mutex
	calls   int
	queries []string
	caps    []int
	err     error
	gate    chan struct{} // when set, a search blocks until it is closed
}

func (f *fakeProvider) Search(_ context.Context, query string, maxResults int) ([]Result, error) {
	f.mu.Lock()
	f.calls++
	f.queries = append(f.queries, query)
	f.caps = append(f.caps, maxResults)
	n, err, gate := f.calls, f.err, f.gate
	f.mu.Unlock()

	if gate != nil {
		<-gate
	}
	if err != nil {
		return nil, err
	}
	return []Result{{Title: "hit from call", URL: "https://vendor.example/" + strconv.Itoa(n), Snippet: "s"}}, nil
}

func (f *fakeProvider) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// TestCacheServesARepeatQuery is the ticket's claim: the same query twice in a
// session asks the provider once, so the second search costs nothing.
func TestCacheServesARepeatQuery(t *testing.T) {
	inner := &fakeProvider{}
	c := Cached(inner)

	first, err := c.Search(context.Background(), "acme vpn cve", 8)
	if err != nil {
		t.Fatalf("first Search() = %v", err)
	}
	second, err := c.Search(context.Background(), "acme vpn cve", 8)
	if err != nil {
		t.Fatalf("second Search() = %v", err)
	}
	if got := inner.callCount(); got != 1 {
		t.Errorf("the provider was asked %d times, want 1", got)
	}
	if len(first) != 1 || len(second) != 1 || first[0] != second[0] {
		t.Errorf("second answer = %+v, want the first answer %+v", second, first)
	}

	third, err := c.Search(context.Background(), "different query", 8)
	if err != nil {
		t.Fatalf("third Search() = %v", err)
	}
	if got := inner.callCount(); got != 2 {
		t.Errorf("a new query left the provider at %d calls, want 2", got)
	}
	if third[0] == first[0] {
		t.Error("a new query was served from the cache")
	}
}

// TestCacheReportsTheHit is the envelope's and the audit's source of truth: the
// first call says it was not served from the cache, and the repeat says it was.
func TestCacheReportsTheHit(t *testing.T) {
	inner := &fakeProvider{}
	c := Cached(inner)

	if c.Holds("acme vpn cve", 8) {
		t.Error("Holds() = true before any search")
	}
	if _, cached, err := c.SearchCached(context.Background(), "acme vpn cve", 8); err != nil || cached {
		t.Errorf("first SearchCached() = cached %v, err %v, want a live request", cached, err)
	}
	if !c.Holds("acme vpn cve", 8) {
		t.Error("Holds() = false for a query the cache now answers")
	}
	if _, cached, err := c.SearchCached(context.Background(), "acme vpn cve", 8); err != nil || !cached {
		t.Errorf("repeat SearchCached() = cached %v, err %v, want a hit", cached, err)
	}
	if got := inner.callCount(); got != 1 {
		t.Errorf("the provider was asked %d times, want 1", got)
	}
}

// TestCacheKeyIncludesTheCap pins the key: results for 3 hits cannot answer a
// request for 20, so the cap is part of what makes a query identical.
func TestCacheKeyIncludesTheCap(t *testing.T) {
	inner := &fakeProvider{}
	c := Cached(inner)

	if _, err := c.Search(context.Background(), "acme vpn cve", 3); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), "acme vpn cve", 3); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), "acme vpn cve", 20); err != nil {
		t.Fatal(err)
	}
	if got := inner.callCount(); got != 2 {
		t.Errorf("the provider was asked %d times, want 2 (3 hits, then 20)", got)
	}
	if inner.caps[1] != 20 {
		t.Errorf("second request cap = %d, want 20", inner.caps[1])
	}
}

// TestCacheDoesNotKeepFailures checks the other half of the rule: a failure is
// the provider's, so the next call tries again instead of replaying the error
// for the rest of the session.
func TestCacheDoesNotKeepFailures(t *testing.T) {
	inner := &fakeProvider{err: errors.New("provider down")}
	c := Cached(inner)

	if _, err := c.Search(context.Background(), "acme vpn cve", 8); err == nil {
		t.Fatal("Search() = nil error, want the provider failure")
	}
	inner.mu.Lock()
	inner.err = nil
	inner.mu.Unlock()

	results, err := c.Search(context.Background(), "acme vpn cve", 8)
	if err != nil {
		t.Fatalf("retry Search() = %v, want success after the failure cleared", err)
	}
	if len(results) != 1 {
		t.Errorf("retry returned %d results, want 1", len(results))
	}
	if got := inner.callCount(); got != 2 {
		t.Errorf("the provider was asked %d times, want 2", got)
	}
}

// TestCacheJoinsARepeatAlreadyInFlight covers a fan-out: two subagents asking
// the same query at the same moment share one request, not two.
func TestCacheJoinsARepeatAlreadyInFlight(t *testing.T) {
	inner := &fakeProvider{gate: make(chan struct{})}
	c := Cached(inner)

	type answer struct {
		results []Result
		err     error
	}
	answers := make(chan answer, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results, err := c.Search(context.Background(), "acme vpn cve", 8)
			answers <- answer{results, err}
		}()
	}

	// Wait until both goroutines have arrived: one is inside the provider, the
	// other is waiting on it. Then let the request finish.
	for {
		inner.mu.Lock()
		started := inner.calls
		inner.mu.Unlock()
		if started == 1 {
			break
		}
	}
	close(inner.gate)
	wg.Wait()
	close(answers)

	for a := range answers {
		if a.err != nil {
			t.Errorf("Search() = %v", a.err)
		}
		if len(a.results) != 1 {
			t.Errorf("results = %d, want 1", len(a.results))
		}
	}
	if got := inner.callCount(); got != 1 {
		t.Errorf("the provider was asked %d times, want 1", got)
	}
}
