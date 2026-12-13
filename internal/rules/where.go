package rules

import "github.com/r3oof-900/darb/internal/model"

// Policy kinds a Where names.
const (
	WhereTrust    = "trust"
	WhereIdentity = "identity"
	WhereResource = "resource"
	WhereRBAC     = "rbac"
)

// Where says where a finding's problem is written, as far as the inputs
// say: never a line or a value the engine was not given.
type Where struct {
	// Resource: the resource whose policy it is; PolicyKind: one of the
	// Where* kinds; Policy: the policy's ID.
	Resource   string
	PolicyKind string
	Policy     string
	// Statements: the statements that cause it.
	Statements []WhereStatement
	// Console and Read, for a resource read from an account (no file):
	// the AWS Console page to open, and a read-only AWS CLI command (argv).
	Console []string
	Read    []string
	// Probe: the made-up subject the rule tested (DARB-POST-001).
	Probe string
	// Keeps: the subjects of the input that use the resource and keep it
	// after the change; Placeholder: none does, so the change names
	// placeholders to replace; Verified: the changed policy was evaluated
	// again: the probe is refused and every one of Keeps allowed.
	Keeps       []string
	Placeholder bool
	Verified    bool
}

// WhereStatement is one statement of a Where.
type WhereStatement struct {
	// Index: its position in the policy (from 0), of Of statements.
	Index, Of int
	Sid       string
	// JSON: the statement as IAM JSON; Highlight: the lines of JSON (from
	// 1) that cause it; Missing: the condition key whose absence causes it;
	// Admits: the patterns of the conditions that cause it.
	JSON      string
	Highlight []int
	Missing   string
	Admits    []string
	// Location: where the statement is written, when the files say.
	Location model.SourceLocation
	// After: the statement changed; AfterHighlight: its changed lines.
	After          string
	AfterHighlight []int
	// HCL: the change as the Terraform file writes it, when the file says
	// how (a condition block of a data "aws_iam_policy_document").
	HCL *WhereHCL
}

// WhereHCL is a change as a Terraform condition block: Text; Location: the
// condition block it replaces (Replace), or the statement block it is
// added to.
type WhereHCL struct {
	Text     string
	Location model.SourceLocation
	Replace  bool
}
