package search

import (
	"context"
	"sync"
)

// Cache is a Provider that answers a query it has already seen without asking
// the inner provider again (docs/web-search-and-osint.md §9). It is built once
// with the provider, so its lifetime is the session: a repeat query costs
// nothing, and so does a repeat that arrives while the first is still in
// flight.
type Cache struct {
	inner Provider

	mu   sync.Mutex
	seen map[cacheKey]*cacheCall
}

// cacheKey is what makes two searches the same search: the query text and the
// cap. A caller that asks for more results than the first one asked for is a
// different request, not a cache hit.
type cacheKey struct {
	query string
	max   int
}

// cacheCall is one search, in flight or done. A waiter reads the fields after
// done closes; the close is the happens-before edge.
type cacheCall struct {
	done    chan struct{}
	results []Result
	err     error
}

// Cached wraps p so that identical searches share one provider request. The
// results are read-only: every caller gets the first caller's slice.
func Cached(p Provider) *Cache {
	return &Cache{inner: p, seen: map[cacheKey]*cacheCall{}}
}

// Search returns the session's answer for this query and cap, calling the inner
// provider at most once. A failure is not kept: the next call asks the provider
// again, because the failure belonged to the provider, not to the query. A
// waiter takes the outcome of the request it joined, whatever its own context
// says; it made no request of its own.
func (c *Cache) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	k := cacheKey{query: query, max: maxResults}

	c.mu.Lock()
	if call, ok := c.seen[k]; ok {
		c.mu.Unlock()
		<-call.done
		return call.results, call.err
	}
	this := &cacheCall{done: make(chan struct{})}
	c.seen[k] = this
	c.mu.Unlock()

	this.results, this.err = c.inner.Search(ctx, query, maxResults)

	c.mu.Lock()
	if this.err != nil {
		delete(c.seen, k)
	}
	c.mu.Unlock()
	close(this.done)
	return this.results, this.err
}
