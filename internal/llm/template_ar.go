package llm

import (
	"fmt"
	"strings"
)

// sevAR: the severities in Arabic.
var sevAR = map[string]string{"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلومة"}

func sevWordAR(s string) string {
	if w, ok := sevAR[s]; ok {
		return w
	}
	return s
}

// templateAR is Template in Arabic: the same facts, in the same order;
// rules, names, policies and edges stay as they are.
func templateAR(req ExplainRequest) Explanation {
	if req.Kind == KindSummary {
		return summaryTemplateAR(req.Findings)
	}
	if len(req.Findings) == 0 {
		return Explanation{Summary: "لا نتيجة."}
	}
	e := req.Findings[0]
	if t := req.RuleTitles[e.Rule]; t != "" {
		e.Title = t
	}
	out := Explanation{}
	switch {
	case e.Resource != "":
		out.Summary = fmt.Sprintf("%s (خطورة %s، الدرجة %d): %s، على %s.", e.Rule, sevWordAR(e.Severity), e.Score, e.Title, e.Resource)
	default:
		out.Summary = fmt.Sprintf("%s (خطورة %s، الدرجة %d): %s: %s يصل إلى %s.", e.Rule, sevWordAR(e.Severity), e.Score, e.Title, e.Entry, e.Jewel)
		if len(e.Path) > 0 {
			out.Attack = fmt.Sprintf("من نقطة الدخول، يتبع المهاجم %d خطوات: %s.", len(e.Path), strings.Join(e.Path, "؛ ثم "))
		}
	}
	switch e.Status {
	case "confirmed", "":
	case "confirmed_unless_denied":
		out.Summary += " الحالة: مؤكدة ما لم تُمنع؛ الخطورة هي أسوأ حالة لما لا نعرفه."
	default:
		out.Summary += " الحالة: غير مؤكدة؛ الخطورة هي أسوأ حالة لما لا نعرفه."
	}
	var steps []string
	for _, s := range e.Fix {
		if s.Kind == "resolve" {
			steps = append(steps, "احسم "+s.Policy+" ("+s.Resolve+")")
			continue
		}
		steps = append(steps, s.Kind+" الصلاحية في "+s.Policy+" (جهة "+s.Side+") لقطع "+s.Edge)
	}
	if len(steps) > 0 {
		out.Fix = "أرخص إصلاح: " + strings.Join(steps, "؛ ") + "."
	}
	return out
}

func summaryTemplateAR(fs []Evidence) Explanation {
	if len(fs) == 0 {
		return Explanation{Summary: "لا نتيجة."}
	}
	paths, posture := 0, 0
	worst := ""
	for i := range fs {
		f := &fs[i]
		if f.Resource != "" {
			posture++
		} else {
			paths++
		}
		if worst == "" || rank(f.Severity) < rank(worst) {
			worst = f.Severity
		}
	}
	return Explanation{Summary: fmt.Sprintf("%d مسار هجوم إلى بيانات حساسة و%d خطأ إعداد؛ أشدها خطورة: %s.", paths, posture, sevWordAR(worst))}
}
