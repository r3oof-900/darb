package export

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// normProgram puts a policy document in one form, so that two documents
// that say the same compare equal: Statement a list; Action, Resource and
// their Not forms, each Principal type and each Condition value a sorted
// list (Condition values as strings); a Principal of everyone "*";
// Version 2012-10-17 when absent; keys sorted (jq -S). darb writes before/
// in that form, and the account's document is brought to it. It holds no
// single quote: the script quotes it in single quotes.
const normProgram = `def arr: if type == "array" then . else [.] end;
def principal: if . == "*" or . == {"AWS": "*"} or . == {"AWS": ["*"]} then "*" else map_values(arr | sort) end;
def statement: with_entries(
  if (.key | test("^(Not)?(Action|Resource)$")) then .value |= (arr | sort)
  elif (.key | test("^(Not)?Principal$")) then .value |= principal
  elif .key == "Condition" then .value |= map_values(map_values(arr | map(tostring) | sort))
  else . end);
(.Version // "2012-10-17") as $v | .Version = $v | .Statement |= (arr | map(statement))`

// awsScript is aws.sh: the data it is built on, set -euo pipefail, the
// profile and region as names, then each step: the read command and the
// comparison with before/ (the script stops if the account's document
// differs), then the replace or delete.
func awsScript(in *Input, steps []step) (string, error) {
	if strings.Contains(normProgram, "'") {
		return "", errors.New("export: the jq program holds a single quote")
	}
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	comment(&b, header(in))
	b.WriteString("\nset -euo pipefail\n\n")
	comment(&b, "The AWS profile and region to run with: names only. The credentials come\nfrom your AWS configuration, never from this file. IAM is global: the\nregion is not used by these commands.")
	b.WriteString("PROFILE=" + Quote(in.Source.Profile) + "\n")
	b.WriteString("REGION=" + Quote(in.Source.Region) + "\n\n")
	b.WriteString(`if [ -z "$PROFILE" ]; then echo 'Set PROFILE at the top of this file.' >&2; exit 1; fi` + "\n")
	b.WriteString(`command -v aws >/dev/null 2>&1 || { echo 'The aws CLI is not installed.' >&2; exit 1; }` + "\n")
	b.WriteString(`command -v jq >/dev/null 2>&1 || { echo 'jq is needed to compare with before/.' >&2; exit 1; }` + "\n")
	b.WriteString(`cd "$(dirname -- "$0")"` + "\n\n")
	comment(&b, "darb_norm: a policy document in one form (see plan.md), so that documents\nthat say the same compare equal.")
	b.WriteString("darb_norm() {\n  jq -S " + Quote(normProgram) + "\n}\n\n")
	comment(&b, "darb_check FILE COMMAND...: run the read COMMAND and stop, changing\nnothing, unless the document it returns is the one in FILE.")
	b.WriteString(`darb_check() {
  local want="$1"
  shift
  if ! diff -u <(darb_norm < "$want") <("$@" | darb_norm); then
    echo "The account's document differs from $want: stopping. This step changed nothing." >&2
    exit 1
  fi
}
`)
	for _, s := range steps {
		read, change, err := commands(s)
		if err != nil {
			return "", err
		}
		b.WriteString("\n")
		// One line each: a newline in a name is written \n.
		comment(&b, commentText(fmt.Sprintf("Step %d: %s.", s.n, describe(s))))
		comment(&b, commentText("Read: "+read.String()))
		comment(&b, "Compare: its document must be "+s.before+"; darb_check stops otherwise.")
		b.WriteString("darb_check " + Quote(s.before) + " " + read.String() + "\n")
		b.WriteString(change.String() + "\n")
	}
	b.WriteString("\necho 'Done. plan.md says how to undo each step.'\n")
	return b.String(), nil
}

// header: what the files are built on, said first in each of them.
func header(in *Input) string {
	src := "snapshot"
	if in.Source.Live {
		src = "live scan"
	}
	when := "an unknown time"
	if !in.Source.Collected.IsZero() {
		when = in.Source.Collected.UTC().Format(time.RFC3339)
	}
	note := ""
	if in.Source.CollectedNote != "" {
		note = " (" + in.Source.CollectedNote + ")"
	}
	verified := "Verified in darb's model and on the patched snapshot, rescanned."
	if in.Source.Live {
		verified = "Verified in darb's model only: a live scan has no files to rescan."
	}
	return fmt.Sprintf("darb fix export: %s, finding %s.\n"+
		"Built on data from a %s, %s, collected %s%s.\n"+
		"Check that the current state matches before/ before running: each step\n"+
		"below reads the account's document first and stops if it differs.\n"+
		"%s\n"+
		"darb ran nothing: you run this, with credentials allowed to change IAM.",
		commentText(in.Finding.Rule), commentText(in.Finding.Fingerprint), src, commentText(in.Source.Label), when, commentText(note), verified)
}

// commands: the read command of a step's policy, and the replace (or the
// delete) of it.
func commands(s step) (read, change *command, err error) {
	k, p := s.p.OwnerKind, s.p.Name
	read = newCommand("aws", "iam", "get-"+k+"-policy").profile().flag("--"+k+"-name", s.p.OwnerName).flag("--policy-name", p).
		flag("--query", "PolicyDocument").flag("--output", "json")
	if s.p.After == "" {
		change = newCommand("aws", "iam", "delete-"+k+"-policy").profile().flag("--"+k+"-name", s.p.OwnerName).flag("--policy-name", p)
	} else {
		change = newCommand("aws", "iam", "put-"+k+"-policy").profile().flag("--"+k+"-name", s.p.OwnerName).flag("--policy-name", p).
			flag("--policy-document", "file://"+s.after)
	}
	return read, change, errors.Join(read.err, change.err)
}

// undo: the command that puts the policy back as it was (before/).
func undo(s step) *command {
	k := s.p.OwnerKind
	return newCommand("aws", "iam", "put-"+k+"-policy").profile().flag("--"+k+"-name", s.p.OwnerName).flag("--policy-name", s.p.Name).
		flag("--policy-document", "file://"+s.before)
}

// describe: a step in words (names quoted, for a comment or a list).
func describe(s step) string {
	what := "replace"
	if s.p.After == "" {
		what = "delete"
	}
	return fmt.Sprintf("%s the inline policy %s of %s %s (account %s)", what, Quote(s.p.Name), s.p.OwnerKind, Quote(s.p.OwnerName), Quote(s.p.Account))
}
