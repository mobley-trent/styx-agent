package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/mobley-trent/styx-agent/internal/model"
)

type segmentCapture struct {
	segment []model.Message
}

func (s *segmentCapture) Summarize(_ context.Context, _ string, segment []model.Message) (string, error) {
	s.segment = append([]model.Message(nil), segment...)
	return "summary", nil
}

func TestSummarizerInputClippedAtMinWindow(t *testing.T) {
	capture := &segmentCapture{}
	c := NewCompactor(CompactionSettings{
		Mode:             CompactionManual,
		KeepTurns:        0,
		ContextWindow:    1000,
		SummarizerWindow: 100,
	}, capture, nil)

	messages := []model.Message{
		userMsg(strings.Repeat("a", 400)),
		assistantMsg(strings.Repeat("b", 400)),
		userMsg(strings.Repeat("c", 400)),
	}
	if _, result, err := c.Compact(context.Background(), messages, ""); err != nil {
		t.Fatalf("Compact() = %v", err)
	} else if result == nil {
		t.Fatal("Compact() = nil result, want a summary")
	}
	if len(capture.segment) == 0 {
		t.Fatal("summarizer received no segment")
	}
	if got := EstimateTokens(capture.segment); got > 100 {
		t.Errorf("summarizer segment = %d tokens, want clipped to <= 100", got)
	}
}

func TestSummarizerClipUsesRunWindowWhenSmaller(t *testing.T) {
	capture := &segmentCapture{}
	c := NewCompactor(CompactionSettings{
		Mode:             CompactionManual,
		KeepTurns:        0,
		ContextWindow:    50,
		SummarizerWindow: 1000,
	}, capture, nil)
	messages := []model.Message{userMsg(strings.Repeat("x", 800))}
	if _, _, err := c.Compact(context.Background(), messages, ""); err != nil {
		t.Fatalf("Compact() = %v", err)
	}
	if got := EstimateTokens(capture.segment); got > 50 {
		t.Errorf("summarizer segment = %d tokens, want clipped to the run window (<= 50)", got)
	}
}
