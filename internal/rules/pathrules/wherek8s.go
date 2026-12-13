package pathrules

import (
	"strings"

	"github.com/r3oof-900/darb/internal/graph"
	"github.com/r3oof-900/darb/internal/model"
	"github.com/r3oof-900/darb/internal/paths"
	"github.com/r3oof-900/darb/internal/rules"
)

// exposures: the objects that expose the path's first workload: the
// entry itself when it is exposed, or the workload the internet reaches
// first; of the kind the entry's reason names, when it names one.
func exposures(in *rules.Input, path paths.Path, reason string) []rules.WhereExposure {
	if len(path) == 0 {
		return nil
	}
	g := in.Graph
	first := g.Edge(path[0])
	wl := g.Node(first.From)
	if first.Kind == graph.ExposedTo {
		wl = g.Node(first.To)
	} else if !strings.HasPrefix(reason, "exposed:") {
		return nil
	}
	via := strings.TrimPrefix(reason, "exposed:")
	var out []rules.WhereExposure
	for _, x := range in.Inventory.Exposures {
		if x.Workload() != wl.ID || strings.HasPrefix(reason, "exposed:") && x.Via() != via {
			continue
		}
		e := rules.WhereExposure{Via: x.Via(), Location: *x.Source()}
		if e.Location.File() == "" {
			e.Read = kubectlAddress(e.Location.Address())
		}
		out = append(out, e)
	}
	return out
}

// kubectlGet: the read-only kubectl command that shows a Kubernetes
// object, by its identity (".../namespace/Kind/name"); none for another.
func kubectlGet(identity string) [][]string {
	f := strings.Split(identity, "/")
	if len(f) < 4 {
		return nil
	}
	ns, kind, name := f[len(f)-3], f[len(f)-2], f[len(f)-1]
	return [][]string{{"kubectl", "get", strings.ToLower(kind), name, "-n", ns, "-o", "yaml"}}
}

// kubectlAddress: the read-only kubectl command of an object by its
// address ("Kind/namespace/name"); none for another form.
func kubectlAddress(address string) [][]string {
	f := strings.Split(address, "/")
	if len(f) != 3 || f[0] == "" || f[1] == "" || f[2] == "" {
		return nil
	}
	return [][]string{{"kubectl", "get", strings.ToLower(f[0]), f[2], "-n", f[1], "-o", "yaml"}}
}

// k8sSource: where a workload or service account is written.
func k8sSource(inv *model.Inventory, id model.ID) model.SourceLocation {
	for _, sa := range inv.ServiceAccounts {
		if sa.ID == id {
			return sa.Source
		}
	}
	return rules.SourceOf(inv, id)
}
