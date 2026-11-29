package app

import (
	"strings"

	"github.com/r3oof-900/darb/internal/access"
	"github.com/r3oof-900/darb/internal/classify"
	"github.com/r3oof-900/darb/internal/model"
)

// Subjects of the notes about service account token Secrets (item 15).
const (
	NoteTokenAnnotation = "Service account tokens by annotation"
	NoteTokenKept       = "Classification kept over the sa-token heuristic"
)

// tokenNotes: the token Secrets recognised by their annotation alone (the
// type is not known: tokens at the worst case, lower confidence), and the
// explicit or tag classifications kept although the heuristic would have
// classified the Secret secret.
func tokenNotes(inv *model.Inventory, kept []*model.Resource) []access.Note {
	var byAnnotation []string
	for _, r := range inv.Resources {
		if t, ok := r.Token(); ok && !t.ByType {
			byAnnotation = append(byAnnotation, r.ARN())
		}
	}
	var out []access.Note
	if len(byAnnotation) > 0 {
		out = append(out, access.Note{Kind: "not-modelled", Subject: NoteTokenAnnotation, Detail: "these Secrets carry " +
			model.AnnotationServiceAccountName + " but their type is not known: treated as service account tokens at the worst case, " +
			"with lower confidence: " + strings.Join(byAnnotation, ", ")})
	}
	for _, r := range kept {
		class, by := r.Classification()
		out = append(out, access.Note{Kind: "classification", Subject: NoteTokenKept, Detail: r.ARN() + " is classified " + class +
			" (" + by + "); " + classify.ByTokenHeuristic + " would have classified it secret: its service account is privileged"})
	}
	return out
}

// NoteMappedTags names the classification tag values taken as another
// class (item 7).
const NoteMappedTags = "Tag values mapped to classes"

// mappedTagNote: one note listing each tag value a jewel took as a known
// class by normalised containment (SCORING.md §1.2), so a reader sees why
// "Restricted-PII" is pii.
func mappedTagNote(mapped []string) []access.Note {
	if len(mapped) == 0 {
		return nil
	}
	return []access.Note{{
		Kind: "classification", Subject: NoteMappedTags,
		Detail: "classification tag values mapped to a known class by normalised containment (SCORING.md 1.2): " + strings.Join(mapped, "; "),
	}}
}
