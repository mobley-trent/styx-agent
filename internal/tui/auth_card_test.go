package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/mobley-trent/styx-agent/internal/transcript"
)

func TestAuthorizationCardRendersDistinctly(t *testing.T) {
	h := newHarness(t)
	var opened string
	h.model.cfg.OpenBrowser = func(u string) error { opened = u; return nil }

	replies := make(chan string, 1)
	h.update(PromptMsg{
		Prompt: Prompt{
			Kind: PromptAuthorize,
			Auth: &AuthCard{
				Server:   "vendor",
				Endpoint: "mcp.vendor.example",
				Issuer:   "https://auth.vendor.example",
				Scopes:   []string{"mcp:tools", "offline_access"},
				URL:      "https://auth.vendor.example/authorize?state=abc",
				Redirect: "http://127.0.0.1:43210/callback",
				Deadline: time.Now().Add(5 * time.Minute),
			},
		},
		Reply: func(choice string) { replies <- choice },
	})

	view := h.view()
	for _, want := range []string{
		"authorize vendor (server authorization)",
		"endpoint: mcp.vendor.example",
		"issuer: https://auth.vendor.example",
		"scopes: mcp:tools offline_access",
		"open: https://auth.vendor.example/authorize?state=abc",
		"waiting for the callback on http://127.0.0.1:43210/callback",
		"open in browser",
		"paste redirect URL",
		"cancel",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("authorization card is missing %q:\n%s", want, view)
		}
	}
	// It is not a permission prompt: no policy question or verdict words.
	for _, unwanted := range []string{"allow once", "allow session", "deny", "permission"} {
		if strings.Contains(strings.ToLower(view), unwanted) {
			t.Errorf("authorization card renders permission wording %q:\n%s", unwanted, view)
		}
	}

	// o opens the authorization URL and leaves the card up.
	h.press('o')
	if opened != "https://auth.vendor.example/authorize?state=abc" {
		t.Errorf("OpenBrowser received %q, want the authorization URL", opened)
	}
	if h.model.prompt == nil {
		t.Fatal("pressing o closed the authorization card")
	}

	// p enters paste mode; a pasted redirect URL plus Enter answers with the
	// paste:<url> reply and closes the card.
	h.press('p')
	if !strings.Contains(h.view(), "paste redirect URL:") {
		t.Errorf("paste mode is not visible:\n%s", h.view())
	}
	h.typeText("http")
	h.update(tea.PasteMsg{Content: "://127.0.0.1:43210/callback?code=1&state=abc"})
	h.press(tea.KeyEnter)
	select {
	case got := <-replies:
		want := "paste:http://127.0.0.1:43210/callback?code=1&state=abc"
		if got != want {
			t.Errorf("reply = %q, want %q", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("paste reply was never sent")
	}
	if h.model.prompt != nil {
		t.Error("the authorization card stayed open after the paste was submitted")
	}
}

func TestAuthorizationCardWrapsLongURL(t *testing.T) {
	h := newHarness(t)
	const width = 40
	h.update(tea.WindowSizeMsg{Width: width, Height: 24})
	url := "https://auth.vendor.example/authorize?response_type=code&client_id=styx-cli&state=0123456789abcdef&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789&redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcallback"

	h.update(PromptMsg{
		Prompt: Prompt{
			Kind: PromptAuthorize,
			Auth: &AuthCard{
				Server:   "vendor",
				URL:      url,
				Redirect: "http://127.0.0.1:43210/callback",
			},
		},
		Reply: func(string) {},
	})

	block := h.model.promptBlock()
	var parts []string
	collecting := false
	for _, line := range block {
		plain := transcript.StripANSI(line)
		urlLine := false
		switch {
		case strings.HasPrefix(plain, "│ open: "):
			collecting = true
			urlLine = true
			parts = append(parts, strings.TrimPrefix(plain, "│ open: "))
		case collecting && strings.Contains(plain, "open in browser"):
			collecting = false
		case collecting && strings.HasPrefix(plain, "│ "):
			urlLine = true
			parts = append(parts, strings.TrimPrefix(plain, "│ "))
		}
		if urlLine {
			if w := lipgloss.Width(line); w > width {
				t.Errorf("URL line renders %d columns at width %d: %q", w, width, plain)
			}
		}
	}
	if len(parts) < 2 {
		t.Fatalf("long authorization URL was not wrapped into multiple lines:\n%s", strings.Join(block, "\n"))
	}
	if got := strings.Join(parts, ""); got != url {
		t.Errorf("wrapped URL = %q, want the full URL %q", got, url)
	}
}

func TestAuthorizationCardEscapeCancels(t *testing.T) {
	h := newHarness(t)
	replies := make(chan string, 1)
	h.update(PromptMsg{
		Prompt: Prompt{Kind: PromptAuthorize, Auth: &AuthCard{Server: "vendor"}},
		Reply:  func(choice string) { replies <- choice },
	})
	h.press(tea.KeyEscape)
	select {
	case got := <-replies:
		if got != ChoiceCancel {
			t.Errorf("reply = %q, want %q", got, ChoiceCancel)
		}
	case <-time.After(time.Second):
		t.Fatal("Escape did not answer the authorization card")
	}
	if h.model.prompt != nil {
		t.Error("the authorization card stayed open after Escape")
	}
}

func TestConfirmCardIsNotAPermissionPrompt(t *testing.T) {
	h := newHarness(t)
	replies := make(chan string, 1)
	h.update(PromptMsg{
		Prompt: Prompt{Kind: PromptConfirm, Confirm: &ConfirmCard{Text: "revoke the stored authorization for vendor?"}},
		Reply:  func(choice string) { replies <- choice },
	})
	view := h.view()
	if !strings.Contains(view, "confirm") || !strings.Contains(view, "revoke the stored authorization for vendor?") {
		t.Errorf("confirmation card is missing its content:\n%s", view)
	}
	if strings.Contains(strings.ToLower(view), "permission") || strings.Contains(view, "allow-once") {
		t.Errorf("confirmation card rendered permission wording:\n%s", view)
	}
	h.press('y')
	select {
	case got := <-replies:
		if got != ChoiceYes {
			t.Errorf("reply = %q, want %q", got, ChoiceYes)
		}
	case <-time.After(time.Second):
		t.Fatal("confirmation card did not answer")
	}

	// Escape declines, so a dismissal never deletes a grant.
	h.update(PromptMsg{
		Prompt: Prompt{Kind: PromptConfirm, Confirm: &ConfirmCard{Text: "revoke?"}},
		Reply:  func(choice string) { replies <- choice },
	})
	h.press(tea.KeyEscape)
	select {
	case got := <-replies:
		if got != ChoiceNo {
			t.Errorf("reply = %q, want %q", got, ChoiceNo)
		}
	case <-time.After(time.Second):
		t.Fatal("confirmation card did not answer Escape")
	}
}

func TestAuthorizationCardDismissRemovesItWithoutReply(t *testing.T) {
	h := newHarness(t)
	called := false
	h.update(PromptMsg{
		Prompt: Prompt{Kind: PromptAuthorize, Auth: &AuthCard{Server: "vendor"}},
		Reply:  func(string) { called = true },
	})
	h.update(PromptMsg{Dismiss: true, Prompt: Prompt{Kind: PromptAuthorize}})
	if h.model.prompt != nil {
		t.Error("Dismiss left the authorization card open")
	}
	if called {
		t.Error("Dismiss called the reply")
	}
}
