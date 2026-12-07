package export

import (
	"fmt"
	"strings"
)

// plan is plan.md: what the export is built on, what the fix changes and
// how it was verified, the steps of aws.sh, what is left to do by hand,
// and how to undo each step. With no aws.sh (scripted false) it names
// neither aws.sh nor before/. Every name is in a code span (code).
func plan(in *Input, steps []step, scripted bool, byHand []string) string {
	var b strings.Builder
	f := &in.Finding
	fmt.Fprintf(&b, "# darb fix: %s\n\n", code(f.Rule+" "+f.Title))
	fmt.Fprintf(&b, "- Finding: %s (%s)\n", code(f.Fingerprint), code(f.Severity))
	fmt.Fprintf(&b, "- Path: %s → %s\n", code(f.Entry), code(f.Jewel))
	fmt.Fprintf(&b, "- Fix: %s\n\n", code(in.Fix.Strategy))

	builtOn(&b, in, scripted)

	b.WriteString("## Verification\n\n")
	fmt.Fprintf(&b, "- In darb's model: %s\n", yesNo(in.Fix.VerifiedInMemory))
	switch {
	case in.Source.Live:
		b.WriteString("- On patched files: not run (a live scan has no files)\n")
	default:
		fmt.Fprintf(&b, "- On the patched snapshot, rescanned: %s\n", yesNo(in.Fix.VerifiedOnFiles))
	}
	for _, r := range in.Fix.Reasons {
		fmt.Fprintf(&b, "  - %s\n", code(r))
	}

	b.WriteString("\n## What the fix changes\n\n")
	for i, c := range in.Fix.Changes {
		fmt.Fprintf(&b, "%d. %s, %s side, %s: %s\n", i+1, code(c.Edge), code(c.Side), code(c.Kind), code(c.Why))
	}

	if scripted {
		b.WriteString("\n## Steps (aws.sh)\n\n")
		b.WriteString("Each step reads the account's document first and stops, changing nothing, if it differs from `before/`.\n\n")
		for _, s := range steps {
			after := ""
			if s.p.After != "" {
				after = ", with " + code(s.after)
			}
			fmt.Fprintf(&b, "%d. %s%s (checked against %s)\n", s.n, code(describe(s)), after, code(s.before))
		}
	} else {
		b.WriteString("\n## No script\n\n")
		b.WriteString("darb writes commands only for a fix it verified")
		if !in.Source.Live {
			b.WriteString(" on both levels")
		}
		b.WriteString(" and could write in full. This one is to do by hand, as below.\n")
	}

	if len(byHand) > 0 {
		b.WriteString("\n## By hand\n\n")
		for _, t := range byHand {
			fmt.Fprintf(&b, "- %s\n", code(t))
		}
	}

	if scripted {
		b.WriteString("\n## Undo\n\n")
		b.WriteString("Each step puts back the document of `before/`. Run in this folder, last step first:\n\n")
		lines := []string{"PROFILE=" + Quote(in.Source.Profile)}
		for i := len(steps) - 1; i >= 0; i-- {
			lines = append(lines, "# Undo step "+fmt.Sprint(steps[i].n)+".", undo(steps[i]).String())
		}
		b.WriteString(codeBlock("bash", lines))
	}

	b.WriteString("\n## What darb did not do\n\n")
	b.WriteString("darb ran no command and changed nothing in your account. It wrote these files only.\n")
	return b.String()
}

// builtOn: plan.md's "The data it is built on", and what to check first.
func builtOn(b *strings.Builder, in *Input, scripted bool) {
	b.WriteString("## The data it is built on\n\n")
	var head []string
	for _, line := range strings.Split(header(in, scripted), "\n") {
		head = append(head, commentText(line))
	}
	b.WriteString(codeBlock("text", head))
	if scripted {
		b.WriteString("\n**Check that the current state matches `before/` before running anything.**\n\n")
	} else {
		b.WriteString("\n**Check that the account still matches this data before changing anything by hand.**\n\n")
	}
}

func yesNo(ok bool) string {
	if ok {
		return "yes"
	}
	return "no"
}
