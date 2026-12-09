package tui

import (
	"fmt"
	"image/color"

	"charm.land/glamour/v2/ansi"
	"charm.land/glamour/v2/styles"

	"github.com/mobley-trent/styx-agent/internal/transcript"
)

// markdownRenderer formats a committed assistant answer with the theme's
// palette. The layout and the padding trim live in the shared transcript
// renderer, so a replayed transcript and the live one cannot disagree about
// them (docs/reports-and-viewer.md §7).
type markdownRenderer struct {
	r transcript.MarkdownRenderer
}

// render renders one assistant answer for the scrollback. An empty answer, a
// renderer that could not be built, and a render failure all return the text
// unchanged: a formatting problem must never swallow what the model said.
func (m *markdownRenderer) render(text string, th theme, width int) string {
	return m.r.Render(text, th.name, markdownStyle(th), width)
}

// markdownStyle is the glamour style config for a theme: the builtin light or
// dark markdown style, retinted from the palette so a rendered answer belongs
// to the same scheme as the rest of the UI. The builtin style keeps the parts
// the palette has no opinion on — code-block syntax colors, table borders,
// list markers.
func markdownStyle(th theme) ansi.StyleConfig {
	cfg := styles.LightStyleConfig
	if th.dark {
		cfg = styles.DarkStyleConfig
	}
	text, accent := hexOf(th.text), hexOf(th.accent)

	// Body text takes the palette on Text, not Document. glamour fills every block
	// to the wrap width with the document style, so a document color emits a
	// styled escape per padded cell — a terminal width of them per line, and a
	// measurable stall on a long answer. With the document uncolored the padding
	// is bare spaces, and the text still carries the palette.
	cfg.Document.Color = nil
	cfg.Text.Color = &text
	cfg.Heading.Color = &accent
	// The builtin H1 is a banner: glyphs on a saturated background block. In a
	// transcript it only has to outrank H2, so it keeps the accent alone.
	cfg.H1.Color = &accent
	cfg.H1.BackgroundColor = nil
	cfg.Link.Color = &accent
	cfg.LinkText.Color = &accent
	cfg.Item.Color = &accent
	cfg.Enumeration.Color = &accent
	return cfg
}

// hexOf renders a palette color as the #rrggbb string a glamour style config
// takes — its color fields are strings, not colors.
func hexOf(c color.Color) string {
	r, g, b, _ := c.RGBA()
	return fmt.Sprintf("#%02x%02x%02x", r>>8, g>>8, b>>8)
}
