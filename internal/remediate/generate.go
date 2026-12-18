package remediate

import (
	"fmt"

	"github.com/r3oof-900/darb/internal/graph"
)

// generate: the change of an edge by its kind.
func (x *context) generate() {
	e, fx, c := x.e, x.fix, x.change
	switch e.Kind {
	case graph.CanRead:
		x.read()
	case graph.CanDecrypt:
		x.decrypt()
	case graph.Assumes:
		x.assume()
	case graph.NodeRole:
		x.nodeRole()
	case graph.ExposedTo:
		x.exposure()
	case graph.RunsAs:
		if e.Sub == "k8s-token" && fx.Side == graph.SideWorkload {
			x.tokenMount()
			break
		}
		c.TODO = fmt.Sprintf("no generator for %s fixes yet (%s side: %s); change it by hand", e.Kind, fx.Side, fx.Policy)
	case graph.CanEscalate:
		x.escalate()
	case graph.CanReadPlaintext:
		if e.Sub == graph.SubMount && fx.Side == graph.SideWorkload {
			x.secretRef()
			break
		}
		c.TODO = fmt.Sprintf("no generator for %s fixes yet (%s side: %s); change it by hand", e.Kind, fx.Side, fx.Policy)
	case graph.MapsTo, graph.Protects, graph.CanDestroy:
		c.TODO = fmt.Sprintf("no generator for %s fixes yet (%s side: %s); change it by hand", e.Kind, fx.Side, fx.Policy)
	case graph.HoldsKey:
		// Item 21: no file holds a key; darb shows the CLI and never runs it.
		c.TODO = fx.Policy
		c.Why = "the leaked key may be any active one: deactivating them stops whatever uses them, so check each key's last use first"
	}
}
