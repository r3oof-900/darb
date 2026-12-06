package serve

import (
	"strings"
	"testing"
)

// A reader that does not keep up gets the latest progress, never a
// backlog, and every phase, service, path and the end; log lines past
// maxLogs are counted in one last line.
func TestFeedCoalescesProgressAndKeepsTheRest(t *testing.T) {
	var f Feed // the zero Feed is ready to use
	f.Phase("collect")
	for i := 1; i <= 10000; i++ {
		f.Progress(Progress{Calls: i})
	}
	for range maxLogs + 5 {
		f.Log(LogWarn, "a call failed")
	}
	f.finish("id", testReport())
	evs, progress, _, ended, _ := f.next(0, 0)
	count := map[string]int{}
	for _, e := range evs {
		count[e.typ]++
	}
	if !ended || string(progress) != `{"calls":10000,"failed":0,"services":0,"services_done":0}` {
		t.Fatalf("progress %s, ended %v", progress, ended)
	}
	if count["phase"] != 1 || count["path_found"] != len(pathFindings(testReport())) || count["done"] != 1 || count["log"] != maxLogs+1 {
		t.Fatalf("counts %v", count)
	}
	if last := evs[len(evs)-2]; last.typ != "log" || !strings.Contains(string(last.data), "5 more log lines were not kept") {
		t.Fatalf("the count of dropped lines: %s %s", last.typ, last.data)
	}
	// Nothing follows the end.
	f.Phase("late")
	f.Progress(Progress{Calls: 1})
	if again, _, _, _, _ := f.next(len(evs), 1); len(again) != 0 {
		t.Fatalf("events after the end: %v", again)
	}
}
