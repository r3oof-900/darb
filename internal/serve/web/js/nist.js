// An advisory mapping of each rule to NIST SP 800-53 Rev. 5 controls: a
// guide to which controls a finding speaks to, not an assessment, and not
// part of any report.

import { extend } from "./i18n.js";

extend({
  en: { nistHead: "NIST 800-53", nistNote: "Advisory mapping", nistHint: "The NIST SP 800-53 controls are an advisory mapping: a guide to which controls a finding speaks to, not a compliance assessment." },
  ar: { nistHead: "NIST 800-53", nistNote: "ربط استرشادي", nistHint: "ضوابط NIST SP 800-53 ربط استرشادي: يدل على الضوابط التي تتعلق بها النتيجة، وليس تقييم امتثال." },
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
};
