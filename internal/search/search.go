// Package search is the harness's web-search provider seam
// (docs/web-search-and-osint.md §3). It knows one thing: query text in,
// third-party result text out. It imports no policy package, so a provider
// cannot consult, widen, or be widened by anything the harness enforces.
package search

import "context"

// Result is one hit a provider returned: a title, a URL, and a snippet
// (docs/web-search-and-osint.md §5). It is third-party text about a page
// nobody in the harness read — an address, never a destination.
type Result struct {
	// Title is the result's page title, as the provider reported it.
	Title string
	// URL is the result's address. The harness never resolves or contacts it.
	URL string
	// Snippet is the provider's excerpt of the page, possibly empty.
	Snippet string
}

// Provider is the search seam (docs/web-search-and-osint.md §3). v1.3 ships
// one implementation (Exa); a second provider is a package, not a redesign.
type Provider interface {
	// Search runs one query and returns at most maxResults hits. One attempt,
	// no retries (§8): a retry loop would multiply an operator's provider bill
	// invisibly.
	Search(ctx context.Context, query string, maxResults int) ([]Result, error)
}
