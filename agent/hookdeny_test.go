package agent

import "testing"

// A worker whose tool calls are refused by the platform guard several times in a
// row must be stopped early (ErrHookDenyLoopDetected) instead of burning its whole
// budget — the run #1 "zero-probe death" pathology (#31/#44/#48…).
func TestHookDenyDetectorTripsAfterConsecutiveDenials(t *testing.T) {
	d := newHookDenyDetector()
	block := "[ARTEX platform control, not target defense] This call was intercepted by the platform. Reason: forbidden. This operation is forbidden."
	if d.onToolResult(block) {
		t.Fatal("tripped after 1 denial")
	}
	if d.onToolResult(block) {
		t.Fatal("tripped after 2 denials")
	}
	if !d.onToolResult(block) {
		t.Fatal("did not trip after 3 consecutive denials")
	}
}

// Any real progress (a tool that actually ran) resets the streak, so an
// occasional block interleaved with work never trips it.
func TestHookDenyDetectorResetsOnProgress(t *testing.T) {
	d := newHookDenyDetector()
	block := "[ARTEX platform control, not target defense] forbidden"
	d.onToolResult(block)
	d.onToolResult(block)
	if d.onToolResult("HTTP 200 OK\n{\"data\":[]}") {
		t.Fatal("a successful result must reset the streak")
	}
	if d.onToolResult(block) {
		t.Fatal("tripped too early after reset")
	}
	if d.onToolResult(block) {
		t.Fatal("tripped too early after reset (2)")
	}
	if !d.onToolResult(block) {
		t.Fatal("did not trip after 3 consecutive post-reset denials")
	}
}

// A target-side block (403/WAF) or a budget/steering control message is NOT a
// platform-guard denial and must not count toward the loop.
func TestHookDenyDetectorIgnoresNonGuardMessages(t *testing.T) {
	d := newHookDenyDetector()
	d.onToolResult("HTTP/1.1 403 Forbidden\nServer: nginx")
	d.onToolResult("[Budget reached] wrap up and write back")
	d.onToolResult("[Planner real-time steering] change direction")
	if d.consecutive != 0 {
		t.Fatalf("non-guard messages must not count, got consecutive=%d", d.consecutive)
	}
}
