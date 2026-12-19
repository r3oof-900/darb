package k8s

import (
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/r3oof-900/darb/internal/model"
)

// podSecurity reads what a pod spec states about its isolation from the
// node and the credentials written in it (catalog 2.5.0). Init containers
// come first, then containers, each in spec order.
func podSecurity(spec *corev1.PodSpec) model.PodSecurity {
	s := model.PodSecurity{HostPID: spec.HostPID, HostIPC: spec.HostIPC}
	for i := range spec.Volumes {
		if hp := spec.Volumes[i].HostPath; hp != nil {
			s.HostPaths = append(s.HostPaths, spec.Volumes[i].Name+"="+hp.Path)
		}
	}
	for _, cs := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for i := range cs {
			c := &cs[i]
			if sc := c.SecurityContext; sc != nil && sc.Capabilities != nil {
				for _, cp := range sc.Capabilities.Add {
					s.Capabilities = append(s.Capabilities, c.Name+":"+strings.ToUpper(strings.TrimPrefix(string(cp), "CAP_")))
				}
			}
			for _, miss := range unrestricted(spec.SecurityContext, c.SecurityContext) {
				s.Unrestricted = append(s.Unrestricted, c.Name+": "+miss)
			}
			s.EnvCredentials = append(s.EnvCredentials, envCredentials(c)...)
		}
	}
	return s
}

// unrestricted: the Restricted Pod Security Standard controls a container
// does not meet (Kubernetes › Pod Security Standards › Restricted): unset
// is not met, as the policy itself treats it. A container setting wins over
// the pod's for runAsNonRoot and seccompProfile.
func unrestricted(pod *corev1.PodSecurityContext, sc *corev1.SecurityContext) []string {
	if sc == nil {
		sc = &corev1.SecurityContext{}
	}
	if pod == nil {
		pod = &corev1.PodSecurityContext{}
	}
	var out []string
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		out = append(out, "allowPrivilegeEscalation is not false")
	}
	nonRoot := pod.RunAsNonRoot
	if sc.RunAsNonRoot != nil {
		nonRoot = sc.RunAsNonRoot
	}
	if nonRoot == nil || !*nonRoot {
		out = append(out, "runAsNonRoot is not true")
	}
	if sc.Capabilities == nil || !slices.ContainsFunc(sc.Capabilities.Drop, func(c corev1.Capability) bool { return strings.EqualFold(string(c), "ALL") }) {
		out = append(out, "capabilities do not drop ALL")
	}
	if !seccompConfined(pod, sc) {
		out = append(out, "seccompProfile is not RuntimeDefault or Localhost")
	}
	return out
}

// seccompConfined: the container's seccompProfile, else the pod's, is
// RuntimeDefault or Localhost.
func seccompConfined(pod *corev1.PodSecurityContext, sc *corev1.SecurityContext) bool {
	p := pod.SeccompProfile
	if sc.SeccompProfile != nil {
		p = sc.SeccompProfile
	}
	return p != nil && (p.Type == corev1.SeccompProfileTypeRuntimeDefault || p.Type == corev1.SeccompProfileTypeLocalhost)
}

// envCredentials: "container/NAME" for each variable of c whose value is
// written in the spec and holds a credential.
func envCredentials(c *corev1.Container) []string {
	var out []string
	for j := range c.Env {
		if e := &c.Env[j]; e.ValueFrom == nil && e.Value != "" && credentialEnv(e.Name, e.Value) {
			out = append(out, c.Name+"/"+e.Name)
		}
	}
	return out
}

var (
	awsKeyID  = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)
	credNames = []string{"PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL"}
)

// credentialEnv: an environment variable whose value is written in the
// spec holds a credential when its value is an AWS access key ID, or its
// name names a credential (AWS_SECRET_ACCESS_KEY, DB_PASSWORD, ...) and
// the value is not a reference ($(VAR)) or a file path.
func credentialEnv(name, value string) bool {
	if awsKeyID.MatchString(value) {
		return true
	}
	if strings.HasPrefix(value, "$(") || strings.HasPrefix(value, "/") {
		return false
	}
	upper := strings.ToUpper(name)
	for _, n := range credNames {
		if strings.Contains(upper, n) {
			return true
		}
	}
	return false
}
