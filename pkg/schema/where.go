package schema

// Where says where a finding's problem is written, as far as the inputs
// say: never a line or a value darb was not given. Added to
// darb-report/v1 after v0.3.0; optional.
type Where struct {
	// Resource: the resource whose policy it is; PolicyKind: trust,
	// identity, resource or rbac; Policy: the policy's ID.
	Resource   string `json:"resource,omitempty"`
	PolicyKind string `json:"policy_kind,omitempty"`
	Policy     string `json:"policy,omitempty"`
	// Statements: the statements that cause it.
	Statements []WhereStatement `json:"statements,omitempty"`
	// Console, ReadCommand: for a resource read from an account, the AWS
	// Console page that shows it and a read-only AWS CLI command (argv).
	Console     []string `json:"console,omitempty"`
	ReadCommand []string `json:"read_command,omitempty"`
	// Probe: the made-up subject the rule tested (DARB-POST-001: a
	// service account that is in no input).
	Probe string `json:"probe,omitempty"`
	// Change: what each statement's After keeps, and whether darb
	// evaluated it again.
	Change *WhereChange `json:"change,omitempty"`
	// Start: how the attacker starts, the entry's reason; Steps: the
	// path's steps in order (DARB-PATH-001).
	Start string      `json:"start,omitempty"`
	Steps []WhereStep `json:"steps,omitempty"`
	// Exposures: how the path's first workload is reached from outside,
	// where each object is defined.
	Exposures []WhereExposure `json:"exposures,omitempty"`
	// Settings: the settings that cause a posture finding, each with where
	// it is written and how it reads after the change.
	Settings []WhereSetting `json:"settings,omitempty"`
	// RBAC: the RBAC grants that give a service account its permissions
	// (DARB-POST-004).
	RBAC []WhereGrant `json:"rbac,omitempty"`
	// Reach: the entry points that reach the principal holding a broad
	// grant (DARB-POST-008).
	Reach []string `json:"reach,omitempty"`
}

// WhereSetting is one setting of a resource: its name as the input writes
// it, its value now and the value the rule passes with (default: the
// documented default it took, not written anywhere); where it is written
// (location: its own lines; block: the block or object it is in or goes
// in); after: the setting as it would be written, in lang ("hcl" or
// "yaml"); for a resource read from an account, the Console page and
// read-only commands.
type WhereSetting struct {
	Name         string     `json:"name"`
	Value        string     `json:"value,omitempty"`
	Want         string     `json:"want,omitempty"`
	Default      string     `json:"default,omitempty"`
	Location     *Location  `json:"location,omitempty"`
	Block        *Location  `json:"block,omitempty"`
	After        string     `json:"after,omitempty"`
	Lang         string     `json:"lang,omitempty"`
	Container    string     `json:"container,omitempty"`
	Created      string     `json:"created,omitempty"`
	LastUsed     string     `json:"last_used,omitempty"`
	Console      []string   `json:"console,omitempty"`
	ReadCommands [][]string `json:"read_commands,omitempty"`
}

// WhereGrant is an RBAC grant: the role it binds and where the binding is
// written.
type WhereGrant struct {
	RoleKind string    `json:"role_kind,omitempty"`
	RoleName string    `json:"role_name,omitempty"`
	Location *Location `json:"location,omitempty"`
}

// WhereExposure is an object that exposes a workload (a Service or an
// Ingress): Via, where it is defined when the files say, else the
// read-only command that shows it.
type WhereExposure struct {
	Via          string     `json:"via"`
	Location     *Location  `json:"location,omitempty"`
	ReadCommands [][]string `json:"read_commands,omitempty"`
}

// WhereStep is one edge of a path: what it allows and where that is
// written.
type WhereStep struct {
	Kind     string `json:"kind"`
	From     string `json:"from"`
	To       string `json:"to"`
	FromKind string `json:"from_kind"`
	ToKind   string `json:"to_kind"`
	// Actions: the actions of the step's requests its statements grant.
	Actions []string `json:"actions,omitempty"`
	// Statements: the statements that grant it, each with its policy.
	Statements []WhereStatement `json:"statements,omitempty"`
	// Location: where a step of Kubernetes facts is written, when the
	// files say; ReadCommands: read-only commands (argv) that show it
	// when no file does.
	Location     *Location  `json:"location,omitempty"`
	ReadCommands [][]string `json:"read_commands,omitempty"`
	// Cut: the change the finding's fix makes to this step.
	Cut *WhereCut `json:"cut,omitempty"`
}

// WhereCut is the change a fix makes to a step: its side and kind, the
// policy it changes, the actions it stops, the step's statements it
// changes (indexes) and who uses the step's principal (Users), who may
// lose these actions.
type WhereCut struct {
	Side       string   `json:"side,omitempty"`
	Kind       string   `json:"fix_kind,omitempty"`
	Policy     string   `json:"policy,omitempty"`
	Actions    []string `json:"actions,omitempty"`
	Statements []int    `json:"statements,omitempty"`
	Users      []string `json:"users,omitempty"`
}

// WhereStatement is one statement of a Where.
type WhereStatement struct {
	// Index: its position in the policy, from 0, of Of statements.
	Index int    `json:"index"`
	Of    int    `json:"of"`
	Sid   string `json:"sid,omitempty"`
	// JSON: the statement as IAM JSON; Highlight: the lines of JSON (from
	// 1) that cause the finding; Missing: the condition key whose absence
	// causes it; Admits: the patterns of the conditions that cause it.
	JSON      string   `json:"json"`
	Highlight []int    `json:"highlight,omitempty"`
	Missing   string   `json:"missing,omitempty"`
	Admits    []string `json:"admits,omitempty"`
	// Location: where the statement is written, when the files say.
	Location *Location `json:"location,omitempty"`
	// After: the statement changed; AfterHighlight: its changed lines.
	After          string `json:"after,omitempty"`
	AfterHighlight []int  `json:"after_highlight,omitempty"`
	// HCL: the change as the Terraform file writes it, when the file says
	// how.
	HCL *WhereHCL `json:"hcl,omitempty"`
	// Policy, PolicyKind: the statement's policy, on a path step;
	// Console, ReadCommands: where to see it in an account when no file
	// has it.
	Policy       string     `json:"policy,omitempty"`
	PolicyKind   string     `json:"policy_kind,omitempty"`
	Console      []string   `json:"console,omitempty"`
	ReadCommands [][]string `json:"read_commands,omitempty"`
	// Default: the policy is a documented default the input does not
	// state (a defaults_used key): it is written in no file.
	Default string `json:"default,omitempty"`
	// Actions: the sensitive actions it grants; Scope: "resource" (on
	// every resource) or "principal" (to every principal) (DARB-POST-008).
	Actions []string `json:"actions,omitempty"`
	Scope   string   `json:"scope,omitempty"`
}

// WhereHCL is a change as a Terraform condition block: Text; Location:
// the condition block it replaces (Replace), or the statement block it is
// added to.
type WhereHCL struct {
	Text     string    `json:"text"`
	Location *Location `json:"location"`
	Replace  bool      `json:"replace"`
}

// WhereChange is what a Where's change keeps. Keeps: the subjects of the input that use the resource and
// keep it; Placeholder: none does, so After names placeholders to replace;
// Verified: the changed policy was evaluated again, the probe is refused
// and every one of Keeps allowed.
type WhereChange struct {
	Keeps       []string `json:"keeps,omitempty"`
	Placeholder bool     `json:"placeholder,omitempty"`
	Verified    bool     `json:"verified"`
}
