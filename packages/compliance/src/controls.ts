import type { ComplianceFramework, ComplianceMapping } from "@omnivigil/core";

export interface ControlDef {
  framework: ComplianceFramework;
  controlId: string;
  controlTitle: string;
}

export const SOC2 = {
  CC6_1: { framework: "soc2", controlId: "CC6.1", controlTitle: "Logical access security software, infrastructure, and architectures" },
  CC6_6: { framework: "soc2", controlId: "CC6.6", controlTitle: "Protection against threats from sources outside system boundaries" },
  CC6_7: { framework: "soc2", controlId: "CC6.7", controlTitle: "Restriction of transmission, movement, and removal of information" },
  CC7_1: { framework: "soc2", controlId: "CC7.1", controlTitle: "Detection and monitoring of configuration and anomalies" },
  CC7_2: { framework: "soc2", controlId: "CC7.2", controlTitle: "Monitoring of system components for anomalies" },
  CC8_1: { framework: "soc2", controlId: "CC8.1", controlTitle: "Authorization and tracking of changes" },
  PI1_1: { framework: "soc2", controlId: "PI1.1", controlTitle: "Processing integrity — complete, valid, accurate, timely processing" },
  C1_1: { framework: "soc2", controlId: "C1.1", controlTitle: "Confidentiality of sensitive information" },
  A1_2: { framework: "soc2", controlId: "A1.2", controlTitle: "Availability — recovery and environmental protections" },
} as const;

export const ISO27001 = {
  A5_7: { framework: "iso27001", controlId: "A.5.7", controlTitle: "Threat intelligence" },
  A8_8: { framework: "iso27001", controlId: "A.8.8", controlTitle: "Management of technical vulnerabilities" },
  A8_9: { framework: "iso27001", controlId: "A.8.9", controlTitle: "Configuration management" },
  A8_25: { framework: "iso27001", controlId: "A.8.25", controlTitle: "Secure development life cycle" },
  A8_26: { framework: "iso27001", controlId: "A.8.26", controlTitle: "Application security requirements" },
  A8_28: { framework: "iso27001", controlId: "A.8.28", controlTitle: "Secure coding" },
  A5_15: { framework: "iso27001", controlId: "A.5.15", controlTitle: "Access control" },
  A8_24: { framework: "iso27001", controlId: "A.8.24", controlTitle: "Use of cryptography" },
  A8_20: { framework: "iso27001", controlId: "A.8.20", controlTitle: "Networks security" },
  A8_32: { framework: "iso27001", controlId: "A.8.32", controlTitle: "Change management" },
} as const;

export const ASVS = {
  V1: { framework: "asvs", controlId: "V1", controlTitle: "ASVS 4.0 Architecture, Design and Threat Modeling" },
  V2: { framework: "asvs", controlId: "V2", controlTitle: "ASVS 4.0 Authentication" },
  V3: { framework: "asvs", controlId: "V3", controlTitle: "ASVS 4.0 Session Management" },
  V4: { framework: "asvs", controlId: "V4", controlTitle: "ASVS 4.0 Access Control" },
  V5: { framework: "asvs", controlId: "V5", controlTitle: "ASVS 4.0 Validation, Sanitization and Encoding" },
  V6: { framework: "asvs", controlId: "V6", controlTitle: "ASVS 4.0 Stored Cryptography" },
  V8: { framework: "asvs", controlId: "V8", controlTitle: "ASVS 4.0 Data Protection" },
  V9: { framework: "asvs", controlId: "V9", controlTitle: "ASVS 4.0 Communications" },
  V10: { framework: "asvs", controlId: "V10", controlTitle: "ASVS 4.0 Malicious Code" },
  V11: { framework: "asvs", controlId: "V11", controlTitle: "ASVS 4.0 Business Logic" },
  V12: { framework: "asvs", controlId: "V12", controlTitle: "ASVS 4.0 Files and Resources" },
  V13: { framework: "asvs", controlId: "V13", controlTitle: "ASVS 4.0 API and Web Service" },
  V14: { framework: "asvs", controlId: "V14", controlTitle: "ASVS 4.0 Configuration" },
} as const;

export const MICA = {
  ART66: { framework: "mica", controlId: "MiCA Art. 66", controlTitle: "CASP organisational requirements and operational resilience" },
  ART67: { framework: "mica", controlId: "MiCA Art. 67", controlTitle: "Safekeeping of clients' crypto-assets and funds" },
  ART68: { framework: "mica", controlId: "MiCA Art. 68", controlTitle: "Complaints-handling and client disclosure" },
  ART70: { framework: "mica", controlId: "MiCA Art. 70", controlTitle: "ICT systems, security policies, and business continuity" },
  ART73: { framework: "mica", controlId: "MiCA Art. 73", controlTitle: "Outsourcing of operational functions" },
  ART76: { framework: "mica", controlId: "MiCA Art. 76", controlTitle: "Exchange of crypto-assets for funds / other crypto-assets — fair dealing" },
  ART92: { framework: "mica", controlId: "MiCA Art. 92", controlTitle: "Prohibition of market abuse in crypto-assets" },
  ART14: { framework: "mica", controlId: "MiCA Art. 14", controlTitle: "Ongoing information obligations of offerors" },
  TITLE_III: { framework: "mica", controlId: "MiCA Title III", controlTitle: "Crypto-asset white papers and token issuance integrity" },
} as const;

export function mapping(
  control: { framework: ComplianceFramework; controlId: string; controlTitle: string },
  rationale: string,
): ComplianceMapping {
  return { framework: control.framework, controlId: control.controlId, controlTitle: control.controlTitle, rationale };
}
