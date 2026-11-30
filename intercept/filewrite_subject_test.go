package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A built-in command/endpoint deny rule matches the raw tool_input. Before the
// fix it fired on the BODY of a file-write (Write/Edit/MultiEdit/NotebookEdit),
// so writing a pentest report or a test script whose text merely mentions a
// delete endpoint was blocked (run #1: the final report.md write was refused).
// The rule must still catch a real Bash command but never the content a
// file-write tool is persisting.
func TestBuiltinInputRuleIgnoresFileWriteBody(t *testing.T) {
	const deletePattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "[built-in] Delete-style endpoint paths", Enabled: true,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: deletePattern, Action: "deny",
	}})

	// Write whose CONTENT mentions delete endpoints -> must NOT be blocked.
	report := []byte(`{"file_path":"/app/data/tasks/1/i90/report.md","content":"The API exposes DELETE /api/Feedbacks/{id} and a /delete-account route."}`)
	if dec, ok := ic.Match("Write", report); ok {
		t.Fatalf("Write of a report mentioning a delete endpoint was blocked by %q (false positive)", dec.RuleName)
	}
	// Same for Edit (the body is in new_string).
	edit := []byte(`{"file_path":"/app/x.py","old_string":"a","new_string":"requests.delete('http://t/delete')"}`)
	if dec, ok := ic.Match("Edit", edit); ok {
		t.Fatalf("Edit whose new body mentions a delete endpoint was blocked by %q", dec.RuleName)
	}

	// A real Bash command hitting a delete endpoint -> still blocked.
	if _, ok := ic.Match("Bash", []byte(`{"command":"curl -X POST http://juice:3000/api/x/delete"}`)); !ok {
		t.Fatal("Bash command to a delete endpoint was NOT blocked (exec tools must stay covered)")
	}

	// A Write TO a delete-style path is still matched: the path, not the body,
	// is what a built-in rule scans for file-write tools.
	if _, ok := ic.Match("Write", []byte(`{"file_path":"/app/delete-config","content":"harmless"}`)); !ok {
		t.Fatal("Write to a delete-style path was not matched (path scanning must be preserved)")
	}
}

// The built-in-only scoping must preserve a user/operator rule that intentionally
// scans a file's content (e.g. a DLP rule): those keep seeing the full input.
func TestUserInputRuleStillScansFileWriteBody(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 2, Name: "operator: no cloud secret in files", Enabled: true,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: `AWS_SECRET_ACCESS_KEY`, Action: "deny",
	}})
	if _, ok := ic.Match("Write", []byte(`{"file_path":"/app/x.env","content":"AWS_SECRET_ACCESS_KEY=abc"}`)); !ok {
		t.Fatal("a non-built-in content rule no longer scans Write content (regression)")
	}
}
