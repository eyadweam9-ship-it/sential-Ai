const { D, P, H1, H2, H3, bullets, numbered, spacer, pageBreak, tableBlock, table, chapter, COLORS } = require('./lib.cjs');
const { Paragraph, TextRun, AlignmentType } = D;

const center = (text, o = {}) => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: o.after ?? 120, before: o.before ?? 0 }, children: [new TextRun({ text, bold: o.bold, size: o.size || 24, color: o.color, highlight: o.ph ? 'yellow' : undefined, italics: o.italic })] });

function titlePage() {
  return [
    center('[[University Name]]'.replace(/\[\[|\]\]/g, ''), { size: 30, bold: true, ph: true, before: 400 }),
    center('Faculty of Computer and Data Science', { size: 28, bold: true }),
    center('[[Department Name]]'.replace(/\[\[|\]\]/g, ''), { size: 24, ph: true, after: 600 }),
    center('Graduation Project 1 (GP-1) Report', { size: 26, color: COLORS.mute }),
    center('SENTIAL AI', { size: 56, bold: true, color: COLORS.navy, before: 200, after: 80 }),
    center('An Authorization-Aware Platform for Unified Application', { size: 30, bold: true, color: COLORS.navy, after: 0 }),
    center('Security Testing with Evidence-Based Triage', { size: 30, bold: true, color: COLORS.navy, after: 500 }),
    table(['#', 'Student Name', 'Student ID', 'Role'], [
      ['1', '[[Student Name 1]]', '[[ID]]', '[[Team leader / role]]'],
      ['2', '[[Student Name 2]]', '[[ID]]', '[[Role]]'],
      ['3', '[[Student Name 3]]', '[[ID]]', '[[Role]]'],
      ['4', '[[Student Name 4]]', '[[ID]]', '[[Role]]'],
      ['5', '[[Student Name 5]]', '[[ID]]', '[[Role]]'],
      ['6', '[[Student Name 6]]', '[[ID]]', '[[Role]]'],
      ['7', '[[Student Name 7]]', '[[ID]]', '[[Role]]'],
      ['8', '[[Student Name 8]]', '[[ID]]', '[[Role]]'],
    ], [500, 3300, 1800, 3426], { center: [0, 2] }),
    spacer(300),
    center('Supervised by', { size: 24, color: COLORS.mute, after: 60 }),
    center('[[Dr. Supervisor Name]]'.replace(/\[\[|\]\]/g, ''), { size: 26, bold: true, ph: true, after: 40 }),
    center('[[Eng. Teaching Assistant Name]]'.replace(/\[\[|\]\]/g, ''), { size: 24, ph: true, after: 300 }),
    center('Course code: [[GP-XXX]]   |   Academic year 2026/2027   |   First semester'.replace(/\[\[|\]\]/g, ''), { size: 22, after: 60 }),
    center('[[Month Year]]'.replace(/\[\[|\]\]/g, ''), { size: 22, ph: true }),
  ];
}

function approvalPage() {
  const sig = (role) => [
    P(`**${role}:** [[Name]]`, { after: 60 }),
    P('Signature: ______________________________        Date: ____ / ____ / ________', { after: 260 }),
  ];
  return [
    new Paragraph({ pageBreakBefore: true, alignment: AlignmentType.CENTER, spacing: { after: 300 }, children: [new TextRun({ text: 'Examination Committee Approval', bold: true, size: 32, color: COLORS.navy })] }),
    P('We certify that we have read this graduation project report, "Sential AI: An Authorization-Aware Platform for Unified Application Security Testing with Evidence-Based Triage", and that in our opinion it is adequate in scope and quality as the first-semester deliverable of the graduation project of the Faculty of Computer and Data Science.', { after: 400 }),
    ...sig('Supervisor'),
    ...sig('Examiner'),
    ...sig('Examiner'),
    ...sig('Head of Department'),
  ];
}

function acknowledgments() {
  return [
    new Paragraph({ pageBreakBefore: true, alignment: AlignmentType.CENTER, spacing: { after: 300 }, children: [new TextRun({ text: 'Acknowledgments', bold: true, size: 32, color: COLORS.navy })] }),
    P('We would like to express our sincere gratitude to our supervisor, [[Dr. Supervisor Name]], for the guidance, patience and critical feedback that shaped this project from its first proposal to the working prototype described in this report. We also thank [[Eng. Teaching Assistant Name]] for the regular technical reviews and for challenging our design decisions whenever they were not backed by evidence.'),
    P('We are grateful to the Faculty of Computer and Data Science for providing the environment and resources that made this work possible, and to the open-source security community. Sential AI stands on the shoulders of tools such as OWASP ZAP, Nuclei, Semgrep, CodeQL, Gitleaks, Trivy, OSV-Scanner and Checkov, whose authors chose to share their work with everyone.'),
    P('Finally, we thank our families for their constant support and encouragement throughout our studies.'),
  ];
}

function abstract() {
  return [
    new Paragraph({ pageBreakBefore: true, alignment: AlignmentType.CENTER, spacing: { after: 300 }, children: [new TextRun({ text: 'Abstract', bold: true, size: 32, color: COLORS.navy })] }),
    P('Small development teams rarely have a dedicated security engineer, yet must protect their web applications. Existing tools are powerful but fragmented: static analysers, dynamic scanners, dependency auditors and configuration checkers each produce separate reports with many duplicates and false alarms, and common scanners will actively test any website without checking that the user is authorized to do so.'),
    P('This report presents Sential AI, a web platform that plans and runs fifteen security tools and built-in active auditors against an authorized target, covering source code, open-source dependencies, infrastructure-as-code files and the live application. An authorization gate (DNS record, hosted file or administrator-reviewed signed letter) and a scope-enforcing HTTP gateway make every active test traceable to a verified owner. A normalization pipeline fingerprints, de-duplicates and correlates the raw results, scores them with CVSS 3.1, separates tool-proven findings from heuristic ones, and produces bilingual (English/Arabic) reports with optional AI-generated explanations.'),
    P('The first-semester prototype was evaluated on a purpose-built benchmark application with a hidden answer key. It detected 12 of 16 planted code weaknesses with no alerts on seven safe look-alike code paths, all 6 vulnerable dependencies and all 10 infrastructure misconfigurations; a full code assessment took about 140 seconds. Against the running application, tested under an approved written authorization, it detected 10 of 12 planted weaknesses with one false positive among 21 findings. The combined tools beat the strongest single tool on code, dependencies and the live application, and matched it on IaC. The same pipeline was also demonstrated end to end on OWASP Juice Shop, an independent vulnerable application, where a full fifteen-tool assessment produced 27 findings and flagged 55 of its 118 documented challenges. The second semester will add blind, independently scored public benchmarks and authenticated, API-aware testing.'),
    P('**Keywords:** application security testing, SAST, DAST, software composition analysis, vulnerability management, false-positive reduction, authorization, CVSS.', { before: 120 }),
  ];
}

function abbreviations() {
  return [
    new Paragraph({ pageBreakBefore: true, alignment: AlignmentType.CENTER, spacing: { after: 300 }, children: [new TextRun({ text: 'List of Abbreviations', bold: true, size: 32, color: COLORS.navy })] }),
    table(['Abbreviation', 'Meaning'], [
      ['API', 'Application Programming Interface'], ['CI/CD', 'Continuous Integration / Continuous Delivery'], ['CVE', 'Common Vulnerabilities and Exposures'],
      ['CVSS', 'Common Vulnerability Scoring System'], ['CWE', 'Common Weakness Enumeration'], ['DAST', 'Dynamic Application Security Testing'],
      ['DFD', 'Data Flow Diagram'], ['ERD', 'Entity Relationship Diagram'], ['FR / NFR', 'Functional / Non-Functional Requirement'],
      ['GHSA', 'GitHub Security Advisory'], ['IaC', 'Infrastructure as Code'], ['IDOR', 'Insecure Direct Object Reference'],
      ['JWT', 'JSON Web Token'], ['LLM', 'Large Language Model'], ['LFI', 'Local File Inclusion'], ['NVD', 'National Vulnerability Database'],
      ['ORM', 'Object-Relational Mapping'], ['OSV', 'Open Source Vulnerabilities (database and scanner)'], ['OWASP', 'Open Worldwide Application Security Project'],
      ['PoC', 'Proof of Concept'], ['SARIF', 'Static Analysis Results Interchange Format'], ['SAST', 'Static Application Security Testing'],
      ['SCA', 'Software Composition Analysis'], ['SPA', 'Single-Page Application'], ['SQLi', 'SQL Injection'], ['SSRF', 'Server-Side Request Forgery'],
      ['SSTI', 'Server-Side Template Injection'], ['TLS', 'Transport Layer Security'], ['TTL', 'Time To Live'], ['WSL', 'Windows Subsystem for Linux'],
      ['XSS', 'Cross-Site Scripting'],
    ], [2200, 6826], { boldFirst: true }),
  ];
}

function chapter1() {
  chapter(1);
  return [
    H1('Chapter 1: Introduction'),
    H2('1.1 Background'),
    P('Web applications have become the main interface between organizations and their customers. Banking, e-commerce, health, education and government services are delivered through browsers and mobile clients that talk to web back-ends. The same openness that makes these applications useful also exposes them to attackers on the internet. The Verizon 2024 Data Breach Investigations Report found that the exploitation of vulnerabilities as the initial step of a breach grew by 180% compared with the previous year [30], and IBM\'s 2024 study put the global average cost of a data breach at USD 4.88 million [31].'),
    P('Most of these breaches do not rely on novel attack techniques. They exploit well-known weakness classes that have been documented for years: injection, broken access control, cryptographic failures, security misconfiguration and vulnerable components. These classes make up the OWASP Top 10 [6] and are catalogued in MITRE\'s Common Weakness Enumeration (CWE) [17]. The problem, therefore, is less about knowing what to look for and more about finding these weaknesses consistently, early and at a cost that small teams can afford.'),
    P('Application security testing is commonly divided into four complementary families:'),
    ...bullets([
      '**Static Application Security Testing (SAST)** reads source code without running it and follows the flow of untrusted input to dangerous operations (for example a request parameter reaching a SQL query).',
      '**Dynamic Application Security Testing (DAST)** treats the running application as a black box and sends crafted HTTP requests to observe its behaviour.',
      '**Software Composition Analysis (SCA)** compares the third-party packages an application depends on against public vulnerability databases.',
      '**Infrastructure-as-Code (IaC) scanning** checks deployment descriptors such as Dockerfiles and Kubernetes manifests for insecure configuration.',
    ]),
    P('Each family sees a different part of the risk. A SQL injection that is obvious in the code may be unreachable from the internet; a missing security header is invisible in the code but trivial to detect on the live site. Mature organizations therefore combine several tools and employ analysts who merge, verify and prioritize the results. That combination is exactly what small teams, start-ups and student projects usually lack.'),

    H2('1.2 Problem Statement'),
    P('A development team that wants to assess its application today faces four concrete problems:'),
    ...numbered([
      '**Fragmentation.** A realistic assessment needs at least one tool from each family. Each tool has its own installation, command-line interface, output format and severity scale. In our own measurements on the benchmark application (Chapter 5), seven code, dependency and configuration tools produced 259 raw result occurrences for an application of roughly 2,300 lines of code, spread over seven different output formats.',
      '**Noise and duplication.** The same root cause is frequently reported several times: by different tools, at several lines, or once per transitive dependency. Empirical studies show that a high false-positive rate and poorly explained warnings are the main reasons developers stop using analysis tools [10], [32]. Without de-duplication and a clear separation between proven and suspected findings, the useful results are lost in the noise.',
      '**Missing authorization control.** Active DAST tools send attack payloads. Running them against a system without the owner\'s permission is unlawful, yet popular scanners will scan any URL they are given. A platform offered to many users needs a technical, auditable guarantee that each active test targets a system the user is authorized to assess.',
      '**Expertise gap.** Raw findings such as "CWE-89 at line 12" do not tell a junior developer how severe the issue is, whether it is real, or how to fix it. Remediation guidance in the developer\'s language, including Arabic for teams in our region, is rarely available.',
    ], 'numbers'),
    P('**Problem statement.** *Small development teams lack an affordable, lawful and understandable way to run a combined static, dynamic, dependency and configuration security assessment and to obtain a single, de-duplicated, prioritized list of findings with evidence and remediation advice.*'),
    P('The problem is measurable. In this project we quantify it, and the quality of our solution, with: (a) detection rate (recall) on a benchmark with a known answer key; (b) false alarms on deliberately safe code; (c) the reduction from raw tool occurrences to de-duplicated findings; (d) the end-to-end time of an assessment; and (e) the fraction of active scans that are tied to a verified authorization record, which must be 100%.'),

    H2('1.3 Motivation'),
    P('Three observations motivated this project. First, the best open-source security tools are now mature and free, so the main barrier is no longer the cost of licences but the effort of integrating, running and interpreting them. Second, the human cost of triage is high: an analyst must decide for every warning whether it is real, which wastes the scarce attention that should go to real vulnerabilities. Third, recent large language models can explain technical findings in plain language, but they also invent details; any use of AI in a security product must be grounded in evidence and clearly labelled.'),
    P('Sential AI is our answer to these observations: a single platform that orchestrates proven tools, enforces authorization, reduces noise with transparent rules rather than opaque models, and uses AI only as an optional explanation layer on top of evidence that the tools themselves produced.'),

    H2('1.4 Aims and Objectives'),
    H3('1.4.1 Primary objectives'),
    ...numbered([
      'Build a web platform that plans and executes SAST, DAST, SCA and IaC analysis for a submitted target (live URL, uploaded source archive, or both) from a single request.',
      'Enforce authorization: no active test may run against a live host unless the requesting account has verified ownership (DNS TXT record or hosted file) or has a signed authorization letter approved by an administrator, with an expiry date.',
      'Normalize the output of all tools into one data model, de-duplicate findings by root cause, and correlate code-level and live findings of the same weakness class.',
      'Score every finding with a consistent severity model based on CVSS 3.1 and distinguish tool-proven findings from findings that still need human review.',
      'Produce executive and technical reports in English and Arabic, plus machine-readable exports (CSV and SARIF 2.1).',
    ], 'numbers'),
    H3('1.4.2 Secondary objectives'),
    ...numbered([
      'Provide an AI security assistant and per-finding AI explanations that are clearly labelled with their source and degrade gracefully to a curated knowledge base when no AI service is configured.',
      'Learn from analyst feedback: a finding marked as a false positive is suppressed automatically in later scans of the same target.',
      'Compare consecutive scans of the same target to show new, fixed and persisting findings.',
      'Keep the platform safe to operate: rate limiting, read-only behaviour on production targets, blocking of private and cloud-metadata addresses, and a full audit log.',
    ], 'numbers2'),

    H2('1.5 Scope'),
    ...tableBlock('Project scope', ['In scope (GP-1 and GP-2)', 'Out of scope'], [
      ['Web applications reachable over HTTP/HTTPS and their source code', 'Native mobile and desktop binaries, firmware'],
      ['Source code in the languages supported by the integrated SAST tools; JavaScript/TypeScript is the language evaluated in GP-1', 'Writing a new static-analysis engine from scratch'],
      ['Open-source dependency manifests and lock files (npm, PyPI, Maven, Go, Cargo, Composer, RubyGems ...)', 'Proprietary or binary-only component analysis'],
      ['Dockerfile, Kubernetes, Terraform and similar IaC files', 'Live cloud-account configuration auditing'],
      ['Authorization verification, scope control and audit logging', 'Exploitation beyond proof of a weakness (no data exfiltration, no persistence, no denial of service)'],
      ['Explanations and remediation advice (rule-based and AI-assisted)', 'Fully automatic patching of production systems'],
      ['English and Arabic user interface and reports', 'Other languages'],
    ], [4513, 4513]),

    H2('1.6 Target Users and Stakeholders'),
    ...tableBlock('Stakeholders and their interests', ['Stakeholder', 'Description', 'Main interest'], [
      ['Security analyst / developer (primary user)', 'Member of a small development team, freelance tester or student who assesses an application', 'One accurate, prioritized list of real findings with clear fixes'],
      ['Platform administrator', 'Operator of a Sential AI installation', 'Lawful use: review authorization letters, manage accounts, audit activity'],
      ['Application owner', 'Organization that owns the assessed system and grants permission', 'Assurance that testing stays within the agreed scope and rate'],
      ['Team lead / manager', 'Receives the executive report', 'Overall risk level, trend between scans, effort to fix'],
      ['Academic supervisors and examiners', 'Evaluate the graduation project', 'Sound methodology, honest evaluation, working prototype'],
    ], [2400, 3800, 2826]),

    H2('1.7 Expected Impact'),
    P('If successful, Sential AI lowers the entry cost of professional security testing for teams that cannot afford a dedicated security engineer or commercial suites. By making authorization a precondition for active testing, it also promotes lawful, ethical practice and protects the platform operator. The bilingual reports make the results accessible to Arabic-speaking teams and managers, and the measured, benchmark-driven evaluation gives a reusable method for judging scanner quality rather than relying on marketing claims.'),

    H2('1.8 Report Organization'),
    P('The rest of this report follows the structure required for the first graduation-project semester. **Chapter 2** reviews the background concepts, existing tools, benchmarks and published studies, and identifies the gap that Sential AI addresses. **Chapter 3** describes the data the platform consumes and produces, the functional and non-functional requirements, the use cases and the evaluation metrics. **Chapter 4** presents the methodology and the architecture, including the processing pipeline, the core algorithms and the design diagrams. **Chapter 5** reports the proof-of-concept prototype, the experimental setup, the preliminary results, an error analysis and the main risks. **Chapter 6** sets out the plan for the second semester and concludes the report. References and appendices follow.'),
  ];
}

module.exports = { titlePage, approvalPage, acknowledgments, abstract, abbreviations, chapter1 };
