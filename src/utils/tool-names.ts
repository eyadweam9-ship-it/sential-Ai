/**
 * Display names for stored tool ids. WHATWEB and TESTSSL keep their ids (old scans are stored under
 * them) but are our own built-in checks, not the WhatWeb / testssl.sh programs, so reports name them
 * as such. Merged findings ("SEMGREP & CODEQL") are labelled part by part.
 */
const LABELS: Record<string, string> = {
  OWASP_ZAP: 'OWASP ZAP',
  NUCLEI: 'Nuclei',
  WPSCAN: 'WPScan',
  WHATWEB: 'Tech Fingerprint (built-in)',
  TESTSSL: 'TLS Auditor (built-in)',
  SEMGREP: 'Semgrep',
  CODEQL: 'CodeQL',
  GITLEAKS: 'Gitleaks',
  TRIVY: 'Trivy',
  OSV_SCANNER: 'OSV-Scanner',
  CHECKOV: 'Checkov',
  NPM_AUDIT: 'npm audit',
  SQLMAP: 'sqlmap',
  DALFOX: 'Dalfox',
  FFUF: 'ffuf',
  SUPPLY_CHAIN_AUDITOR: 'Supply-Chain Auditor (built-in)',
  EXPOSED_FILES_AUDITOR: 'Exposed-File Auditor (built-in)',
  RESPONSE_LEAK_AUDITOR: 'Sensitive-Data Auditor (built-in)',
};

export function toolDisplayName(toolName: string | null | undefined, fallback = 'Engine'): string {
  if (!toolName) return fallback;
  return String(toolName)
    .split(/\s*&\s*/)
    .map((t) => LABELS[t] || t)
    .join(' & ');
}
