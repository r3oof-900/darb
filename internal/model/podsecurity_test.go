package model

import (
	"slices"
	"testing"
)

func TestEscapes(t *testing.T) {
	w := func(privileged bool, sec PodSecurity) *Workload {
		return NewWorkload(&WorkloadInput{Cluster: "prod", Namespace: "ns", Kind: "Pod", Name: "p", Privileged: privileged, Security: sec})
	}
	for name, c := range map[string]struct {
		w    *Workload
		want []string
	}{
		"none":       {w(false, PodSecurity{HostPaths: []string{"logs=/var/log/app"}, Capabilities: []string{"c:NET_BIND_SERVICE"}}), nil},
		"privileged": {w(true, PodSecurity{}), []string{"privileged"}},
		"root":       {w(false, PodSecurity{HostPaths: []string{"root=/"}}), []string{"hostPath /"}},
		"socket":     {w(false, PodSecurity{HostPaths: []string{"rt=/run/containerd/containerd.sock/"}}), []string{"hostPath /run/containerd/containerd.sock/"}},
		"caps":       {w(false, PodSecurity{Capabilities: []string{"c:SYS_ADMIN", "d:ALL", "e:SYS_PTRACE"}}), []string{"capability SYS_ADMIN", "capability ALL"}},
	} {
		if got := c.w.Escapes(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if !SensitiveHostPath("") || !SensitiveHostPath("/etc/") || SensitiveHostPath("/var/log") {
		t.Error("SensitiveHostPath")
	}
	if !slices.Contains(DangerousCapabilities(), "SYS_MODULE") {
		t.Error("DangerousCapabilities")
	}
	sec := PodSecurity{HostPaths: []string{"a=/x"}}
	got := w(false, sec).Security()
	got.HostPaths[0] = "changed"
	if sec.HostPaths[0] != "a=/x" {
		t.Error("Security returns a copy")
	}
}
