package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// ErrPollLoopDetected is returned when a worker repeats identical read-only
// polls interleaved with sleep/Sleep instead of escalating via ask_operator.
var ErrPollLoopDetected = errors.New("polling loop detected: repeated identical read-only polls with sleep; stop polling and use ask_operator to request a fresh instance")

const pollLoopRepeatThreshold = 3

var (
	bashSleepRe      = regexp.MustCompile(`(?i)(?:^|[;&|\s])sleep\s+[0-9]+`)
	bashOnlySleepRe  = regexp.MustCompile(`(?i)^\s*(?:sleep\s+[0-9]+(?:\s*[;&|]+\s*)?)+\s*$`)
	bashMutateHintRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	untrustedFenceRe = regexp.MustCompile(`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?`)
)

type pollLoopDetector struct {
	pending      map[string]string // toolUseID -> canonical read-only poll signature
	lastSig      string
	lastRespHash string
	sawSleep     bool
	repeats      int
}

func newPollLoopDetector() *pollLoopDetector {
	return &pollLoopDetector{pending: map[string]string{}}
}

func (d *pollLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	if toolName == "Sleep" {
		d.sawSleep = true
		return
	}
	if toolName == "Bash" {
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		cmd := strings.TrimSpace(in.Command)
		if bashSleepRe.MatchString(cmd) {
			d.sawSleep = true
			if bashOnlySleepRe.MatchString(cmd) {
				return
			}
		}
		if cmd == "" || bashMutateHintRe.MatchString(cmd) {
			d.reset()
			return
		}
		d.pending[toolUseID] = "Bash:" + strings.Join(strings.Fields(cmd), " ")
		return
	}
	if toolName == "WebFetch" {
		var in struct {
			URL    string `json:"url"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m != "" && m != "GET" && m != "HEAD" {
			d.reset()
			return
		}
		d.pending[toolUseID] = "WebFetch:" + strings.TrimSpace(in.URL)
		return
	}
	// Other tools (e.g. ask_operator, record_fact) reset polling streak unless pure read.
	d.reset()
}

func (d *pollLoopDetector) onToolResult(toolUseID, output string, isError bool) bool {
	if d == nil {
		return false
	}
	sig, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok || isError {
		return false
	}
	normOut := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	h := sha256.Sum256([]byte(normOut))
	respHash := hex.EncodeToString(h[:])
	if sig == d.lastSig && respHash == d.lastRespHash {
		if d.sawSleep {
			d.repeats++
			d.sawSleep = false
			if d.repeats >= pollLoopRepeatThreshold {
				return true
			}
		}
		return false
	}
	d.lastSig = sig
	d.lastRespHash = respHash
	d.repeats = 1
	d.sawSleep = false
	return false
}

func (d *pollLoopDetector) reset() {
	d.lastSig = ""
	d.lastRespHash = ""
	d.repeats = 0
	d.sawSleep = false
}

// ErrHookDenyLoopDetected is returned when a worker's tool calls are refused by
// the platform guard (intercept rule or target gate) several times in a row: the
// agent keeps re-issuing blocked calls, burning turns with zero progress instead
// of changing tactic. In run #1 this was the "zero-probe death" spiral
// (#31/#44/#48…): a first Write was hook-blocked and the worker spun to max_turns
// → "exhausted" → the planner re-dispatched the same direction. Tripping this
// stops the worker early and lets the engine mark the intent blocked WITH a reason.
var ErrHookDenyLoopDetected = errors.New("hook-deny loop detected: tool calls repeatedly refused by the platform guard; stopping the worker and marking the intent blocked with a reason instead of burning the budget")

const hookDenyRepeatThreshold = 3

// hookDenyMarker is the uniform prefix of every platform-guard block message
// (guard.systemBlockMessage and guard.TargetBlockMessage). A tool_result carrying
// it is an ARTEX-platform refusal — not a target-side defense (a 403/WAF) and not
// a normal tool error — so it is the reliable signal of a guard denial.
const hookDenyMarker = "[ARTEX platform control, not target defense]"

type hookDenyDetector struct {
	consecutive int
}

func newHookDenyDetector() *hookDenyDetector { return &hookDenyDetector{} }

// onToolResult counts consecutive platform-guard denials. Any tool result that is
// not a guard denial (a tool that actually ran — success or a genuine error, a
// target 403, a budget/steering control message) resets the streak. Returns true
// once the streak reaches the threshold.
func (d *hookDenyDetector) onToolResult(output string) bool {
	if d == nil {
		return false
	}
	if strings.Contains(output, hookDenyMarker) {
		d.consecutive++
		return d.consecutive >= hookDenyRepeatThreshold
	}
	d.consecutive = 0
	return false
}
