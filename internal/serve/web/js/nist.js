// An advisory mapping of each rule to NIST SP 800-53 Rev. 5 controls: a
// guide to which controls a finding speaks to, not an assessment, and not
// part of any report.

import { extend } from "./i18n.js";

extend({
  en: { sp190Head: "NIST 800-190", nistHead: "NIST 800-53", nistNote: "Advisory mapping", nistHint: "The NIST SP 800-53 controls are an advisory mapping: a guide to which controls a finding speaks to, not a compliance assessment." },
  ar: { sp190Head: "NIST 800-190", nistHead: "NIST 800-53", nistNote: "ربط استرشادي", nistHint: "ضوابط NIST SP 800-53 ربط استرشادي: يدل على الضوابط التي تتعلق بها النتيجة، وليس تقييم امتثال." },
});

export const NIST = {
  "DARB-PATH-001": ["AC-3", "AC-6"],
  "DARB-PATH-002": ["AC-6"],
  "DARB-PATH-003": ["AC-3"],
  "DARB-POST-001": ["AC-6"],
  "DARB-POST-002": ["CM-6"],
  "DARB-POST-003": ["AC-6", "CM-7"],
  "DARB-POST-004": ["AC-6"],
  "DARB-POST-005": ["AC-3", "CM-6"],
  "DARB-POST-006": ["SC-12"],
  "DARB-POST-007": ["SC-7", "AC-4"],
  "DARB-POST-008": ["AC-6"],
  "DARB-POST-009": ["AC-6(5)", "IA-5"],
  "DARB-POST-010": ["AC-3", "CM-6"],
  "DARB-POST-011": ["SC-7", "CM-7"],
  "DARB-POST-012": ["AC-6", "AC-6(1)"],
  "DARB-POST-013": ["AC-6", "AC-6(5)"],
  "DARB-POST-014": ["AC-6", "CP-9"],
  "DARB-POST-015": ["AC-6", "AC-6(5)"],
  "DARB-POST-016": ["IA-2(1)", "IA-2(2)"],
  "DARB-POST-017": ["IA-5(1)", "AC-2"],
  "DARB-POST-018": ["SC-12", "SC-28"],
  "DARB-POST-019": ["SC-8", "SC-13"],
  "DARB-POST-020": ["IA-5", "AC-2"],
  "DARB-POST-021": ["IA-5(7)"],
  "DARB-POST-022": ["IA-5", "AC-2(3)"],
  "DARB-POST-023": ["SC-39", "CM-7"],
  "DARB-POST-024": ["AC-6", "CM-7"],
  "DARB-POST-025": ["AC-6", "CM-7"],
  "DARB-POST-026": ["CM-6", "CM-7"],
  "DARB-POST-027": ["AC-6", "AC-3"],
  "DARB-POST-028": ["AC-3", "AC-14"],
};

// An advisory mapping to the risks of NIST SP 800-190 (Application
// Container Security Guide, 2017), by section: 3.1.4 embedded clear text
// secrets, 3.3.1 unbounded administrative access, 3.3.2 unauthorized
// access, 3.3.3 poorly separated inter-container network traffic, 3.4.2
// unbounded network access from containers, 3.4.3 insecure container
// runtime configurations. Rules about AWS alone have none.
export const SP800190 = {
  "DARB-PATH-001": ["3.3.2"],
  "DARB-PATH-002": ["3.3.1", "3.3.2"],
  "DARB-POST-001": ["3.3.2"],
  "DARB-POST-002": ["3.4.2"],
  "DARB-POST-003": ["3.4.3"],
  "DARB-POST-004": ["3.3.2"],
  "DARB-POST-007": ["3.3.3"],
  "DARB-POST-011": ["3.4.2", "3.4.3"],
  "DARB-POST-012": ["3.3.1"],
  "DARB-POST-015": ["3.3.1"],
  "DARB-POST-020": ["3.3.2"],
  "DARB-POST-021": ["3.1.4"],
  "DARB-POST-023": ["3.4.3"],
  "DARB-POST-024": ["3.4.3"],
  "DARB-POST-025": ["3.4.3"],
  "DARB-POST-026": ["3.4.3"],
  "DARB-POST-027": ["3.3.1"],
  "DARB-POST-028": ["3.3.2"],
};
