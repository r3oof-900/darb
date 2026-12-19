package model

import (
	"slices"
	"strings"
)

// PodSecurity is what a pod spec states about its isolation from the node
// and about the credentials it carries (catalog 2.5.0): read from the
// manifest only, each entry naming the container or volume it comes from.
type PodSecurity struct {
	// HostPID and HostIPC: the pod shares the node's process or IPC
	// namespace (Kubernetes API › PodSpec).
	HostPID, HostIPC bool
	// HostPaths: "volume=path" for every hostPath volume.
	HostPaths []string
	// Capabilities: "container:CAP" for every capability a container adds.
	Capabilities []string
	// Unrestricted: "container: setting" for every Restricted Pod Security
	// Standard control the container does not meet (allowPrivilegeEscalation,
	// runAsNonRoot, capabilities drop ALL, seccompProfile).
	Unrestricted []string
	// EnvCredentials: "container/NAME" for every environment variable whose
	// value is written in the spec and that holds a credential (its name or
	// an AWS access key ID in its value); the value is never kept.
	EnvCredentials []string
}

func (s *PodSecurity) clone() PodSecurity {
	c := *s
	c.HostPaths, c.Capabilities = slices.Clone(s.HostPaths), slices.Clone(s.Capabilities)
	c.Unrestricted, c.EnvCredentials = slices.Clone(s.Unrestricted), slices.Clone(s.EnvCredentials)
	return c
}

// Security returns what the pod spec states about its isolation and
// credentials.
func (w *Workload) Security() PodSecurity { return w.security.clone() }

// SensitiveHostPaths returns the host paths whose mount gives the node: its
// root, its configuration, the container runtime's socket, the kubelet's
// credentials, the process tree or the devices.
func SensitiveHostPaths() []string {
	return []string{
		"/", "/etc", "/root", "/home", "/proc", "/sys", "/dev", "/boot",
		"/var/run", "/run", "/var/run/docker.sock", "/run/containerd", "/run/containerd/containerd.sock",
		"/var/run/containerd", "/var/run/crio", "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd", "/etc/kubernetes",
	}
}

// DangerousCapabilities returns the added capabilities that let a
// container leave its isolation or reconfigure the node, and ALL.
func DangerousCapabilities() []string {
	return []string{"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "NET_ADMIN", "BPF"}
}

// SensitiveHostPath reports whether a hostPath gives the node.
func SensitiveHostPath(p string) bool {
	p = strings.TrimRight(p, "/")
	return p == "" || slices.Contains(SensitiveHostPaths(), p)
}

// Escapes lists how the pod leaves its container for the node, so that it
// acts from the node's network namespace (catalog 2.5.0): privileged
// containers, a hostPath of the node's root, configuration or runtime
// socket, and SYS_ADMIN or ALL capabilities (mount, a new container
// through the runtime). hostNetwork is not one: it is the node's network
// already, and is read on its own. Empty when the pod keeps to its
// container.
func (w *Workload) Escapes() []string {
	var out []string
	if w.privileged {
		out = append(out, "privileged")
	}
	for _, v := range w.security.HostPaths {
		if _, path, _ := strings.Cut(v, "="); SensitiveHostPath(path) {
			out = append(out, "hostPath "+path)
		}
	}
	for _, c := range w.security.Capabilities {
		if _, cp, _ := strings.Cut(c, ":"); cp == "SYS_ADMIN" || cp == "ALL" {
			out = append(out, "capability "+cp)
		}
	}
	return out
}
