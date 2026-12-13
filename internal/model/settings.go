package model

import "maps"

// Settings says where each setting of a resource is written, by the name
// the input gives it ("http_tokens", "enable_key_rotation"): the
// attribute's own lines, when a file states it as a literal. A setting the
// input does not write (a documented default) or reads from an API has no
// entry.
type Settings map[string]SourceLocation

// At returns where the setting name is written; the zero location when the input
// does not say.
func (s Settings) At(name string) SourceLocation { return s[name] }

// Automount sources: where a workload's automountServiceAccountToken comes
// from (the Pod wins over its service account); "" for the documented
// default.
const (
	AutomountFromPod            = "pod"
	AutomountFromServiceAccount = "serviceaccount"
)

// SettingAt returns where the resource's setting name is written (Settings.At).
func (r *Resource) SettingAt(name string) SourceLocation { return r.settings.At(name) }

// PrivilegedContainers returns the containers (init containers first) whose
// securityContext.privileged is true, by name.
func (w *Workload) PrivilegedContainers() []string {
	return append([]string(nil), w.privilegedNames...)
}

// AutomountFrom returns where AutomountToken comes from (AutomountFrom*; "" when
// it is the documented default or unknown).
func (w *Workload) AutomountFrom() string { return w.automountFrom }

func cloneSettings(s Settings) Settings { return maps.Clone(s) }
