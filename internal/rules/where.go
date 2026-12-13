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
	// Start: how the attacker starts, the entry's reason ("exposed:…",
	// "assume-compromised", "credential-leak", "anonymous", "internet");
	// Steps: the path's steps in order (DARB-PATH-001).
	Start string
	Steps []WhereStep
	// Exposures: how the path's first workload is reached from outside
	// (a Service or an Ingress), where each is defined.
	Exposures []WhereExposure
	// Settings: the settings that cause a posture finding, each with where
	// it is written and how it reads after the change (DARB-POST-002 to
	// 007, 009, 010).
	Settings []WhereSetting
	// RBAC: the Kubernetes RBAC grants that give a service account its
	// permissions (DARB-POST-004).
	RBAC []WhereGrant
	// Reach: the entry points that reach the principal holding a broad
	// grant (DARB-POST-008).
	Reach []string
}

// WhereSetting is one setting of a resource: Name as the input writes it
// ("http_tokens", "securityContext.privileged"), its Value now and the
// Want value the rule passes with; Default: its DocumentedDefaults key
// when no input writes it. Location: the setting's own lines, when a file
// states it; Block: the block or object it is in, or goes in (zero for a
// new object). After: the setting as it would be written, in Lang ("hcl"
// or "yaml"). Container: the container it belongs to (DARB-POST-003);
// Created and LastUsed: an access key's dates (DARB-POST-009). Console and
// Read: where to see it in an account when no file has it.
type WhereSetting struct {
	Name, Value, Want, Default string
	Location, Block            model.SourceLocation
	After, Lang                string
	Container                  string
	Created, LastUsed          string
	Console                    []string
	Read                       [][]string
}

// WhereGrant is an RBAC grant: the role it binds and where the binding is
// written.
type WhereGrant struct {
	RoleKind, RoleName string
	Location           model.SourceLocation
}

// WhereExposure is an object that exposes a workload: Via ("Service/
// LoadBalancer", "Service/NodePort", "Ingress"), where it is defined
// when the files say, else the read-only command that shows it.
type WhereExposure struct {
	Via      string
	Location model.SourceLocation
	Read     [][]string
}

// WhereStep is one edge of a path: what it allows and where that is
// written.
type WhereStep struct {
	Kind, From, To   string
	FromKind, ToKind string
	// Actions: the actions of the step's requests its statements grant.
	Actions []string
	// Statements: the statements that grant it, each with its policy.
	Statements []WhereStatement
	// Location: where a step of Kubernetes facts is written (the workload
	// or service account it starts from), when the files say; Read: the
	// read-only commands (argv) that show it when no file does.
	Location model.SourceLocation
	Read     [][]string
	// Cut: the change the finding's fix makes to this step; nil: none.
	Cut *WhereCut
}

// WhereCut is the change a fix makes to a step: the side and kind of the
// fix, the policy it changes and the actions it stops; Statements: the
// step's statements it changes (indexes into Statements); Users: who uses
// the step's principal and may lose these actions (the identities that
// assume it or run as it, and the workloads behind them).
type WhereCut struct {
	Side, Kind, Policy string
	Actions            []string
	Statements         []int
	Users              []string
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
	// Policy and PolicyKind (Where* kinds): the statement's policy, on a
	// path step; Console and Read: where to see it in an account when no
	// file has it (the Console page, read-only commands as argv).
	Policy     string
	PolicyKind string
	Console    []string
	Read       [][]string
	// Default: the policy is a documented default the input does not
	// state (its model.DocumentedDefaults key): written in no file.
	Default string
	// Actions: the sensitive actions it grants; Scope: "resource" (on
	// every resource) or "principal" (to every principal) (DARB-POST-008).
	Actions []string
	Scope   string
}

// WhereHCL is a change as a Terraform condition block: Text; Location: the
// condition block it replaces (Replace), or the statement block it is
// added to.
type WhereHCL struct {
	Text     string
	Location model.SourceLocation
	Replace  bool
}
