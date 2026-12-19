package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r3oof-900/darb/internal/graph"
)

// Catalog 2.5.0: a pod that leaves its container (privileged, a hostPath
// of the node, SYS_ADMIN) reaches its node's instance role even when the
// node keeps ordinary pods out of IMDS (IMDSv2, hop limit 1), and the
// workload fix removes what lets it out. 09 fixed: IMDSv2 required, hop
// limit 1, no hostNetwork: no path, until the agent escapes.
func TestEscapeReachesNodeRole(t *testing.T) {
	t.Parallel()
	const exports = "arn:aws:s3:::acme-customer-exports"
	for name, spec := range map[string]string{
		"privileged": "      containers:\n        - name: agent\n          image: registry.example.com/monitoring/agent:3.2.1\n          securityContext: {privileged: true}\n",
		"hostPath":   "      volumes:\n        - {name: root, hostPath: {path: /}}\n      containers:\n        - name: agent\n          image: registry.example.com/monitoring/agent:3.2.1\n",
		"SYS_ADMIN":  "      containers:\n        - name: agent\n          image: registry.example.com/monitoring/agent:3.2.1\n          securityContext: {capabilities: {add: [SYS_ADMIN]}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := analyzeVariant(t, "09_hostnetwork_imds/fixed", nil)
			if findingFor(before, "DARB-PATH-001", exports) != nil {
				t.Fatal("09 fixed has no path to the exports bucket")
			}
			a := analyzeVariant(t, "09_hostnetwork_imds/fixed", func(dir string) {
				file := filepath.Join(dir, "k8s", "monitor.yaml")
				data, err := os.ReadFile(file) //nolint:gosec // G304: a test copy of a fixture.
				if err != nil {
					t.Fatal(err)
				}
				i := bytes.Index(data, []byte("      containers:"))
				if werr := os.WriteFile(file, append(data[:i:i], spec...), 0o600); werr != nil { //nolint:gosec // G703: a test copy of a fixture.
					t.Fatal(werr)
				}
			})
			f := findingFor(a, "DARB-PATH-001", exports)
			if f == nil || len(f.Path) == 0 || !strings.HasPrefix(f.Path[0], "NODE_ROLE ") {
				t.Fatalf("the escaping agent reaches the node role: %+v", f)
			}
			g, found := a.AccessGraph, false
			for id := range g.NumEdges() {
				e := g.Edge(graph.EdgeID(id))
				if e.Kind != graph.NodeRole || !strings.HasSuffix(g.Node(e.From).Identity, "/DaemonSet/node-monitor") {
					continue
				}
				for _, fx := range e.Fixes {
					found = found || fx.Side == graph.SideWorkload && strings.HasSuffix(fx.Policy, " removed")
				}
			}
			if !found {
				t.Fatal("the NODE_ROLE edge offers removing what lets the pod out")
			}
		})
	}
}
