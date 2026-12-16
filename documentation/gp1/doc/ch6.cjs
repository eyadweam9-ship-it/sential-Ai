const { P, H1, H2, H3, bullets, tableBlock, figure, chapter, state } = require('./lib.cjs');

function chapter6() {
  chapter(6);
  return [
    H1('Chapter 6: Plan for Graduation Project 2 and Conclusion'),
    P('GP-1 delivered a working platform and a measured baseline of its detection quality. GP-2 builds on this foundation with three aims: close the detection gaps identified in Section 5.4, make the platform ready for multi-user deployment, and evaluate it at a larger scale with real users.'),

    H2('6.1 GP-2 Objectives'),
    ...bullets([
      '**Detection quality.** Raise the code detection rate on the GP-1 benchmark from 75% to at least 90% and the live detection rate from 83% to at least 90%, while keeping zero false positives on the safe look-alikes, by adding the rules and auditors listed in Table 5.9.',
      '**Broader evaluation.** Repeat the measurements on public benchmarks (OWASP Juice Shop, DVWA and the OWASP Benchmark) and on at least one additional language, and compare the results with published single-tool figures.',
      '**Authenticated and API-aware testing.** Scan applications behind a login and test REST and GraphQL APIs from their specifications.',
      '**Scalable deployment.** Move scans to a job queue with worker processes, migrate the database to PostgreSQL, package the tools in containers and deploy the platform on a Linux server.',
      '**Developer integration.** Provide a ready-to-use GitHub Actions workflow that runs an assessment on every pull request, uploads SARIF results and enforces the security gate.',
      '**Grounded AI assistance.** Restrict the assistant\'s answers to the evidence of the current scan and measure the accuracy of its explanations.',
      '**User evaluation.** Run user-acceptance sessions with developers and security students and measure task completion time and satisfaction.',
    ]),

    H2('6.2 Work Breakdown'),
    ...tableBlock('GP-2 work breakdown', ['Workstream', 'Main tasks', 'Deliverable', 'Members'], [
      ['Security engine', 'Rules for insecure randomness, generic secrets, cookie configuration and deep-merge sinks; SQLite and engine-independent SQL-injection checks; CORS auditor; authenticated crawling; OpenAPI/GraphQL testing.', 'Extended engine with regression tests on every benchmark weakness', '[[Member names]]'],
      ['Backend and infrastructure', 'Job queue and workers; PostgreSQL migration; containerized tools; Linux deployment; GitHub Actions workflow with SARIF upload.', 'Deployed multi-user platform; CI integration guide', '[[Member names]]'],
      ['Frontend', 'Usability refinements from user feedback; accessibility review; complete Arabic coverage of all views and reports.', 'Refined bilingual interface', '[[Member names]]'],
      ['AI and reporting', 'Evidence-grounded assistant; evaluation of explanation accuracy; cross-tool merging of duplicate IaC findings (FR-36); grouping of dependency findings per package.', 'Grounded assistant; cleaner reports', '[[Member names]]'],
      ['QA and evaluation', 'Benchmark expansion; performance and load tests; user acceptance testing; final measurements.', 'Evaluation chapter of the final report', '[[Member names]]'],
    ], [1700, 3926, 2200, 1200]),

    H2('6.3 Timeline'),
    P('Figure 6.1 shows the planned schedule for the 16 weeks of GP-2. Work proceeds in two-week iterations, as in GP-1. Benchmark expansion starts first, so that every later change is measured against a larger answer key; deployment and CI integration follow the engine work; user acceptance testing and the final documentation close the semester.'),
    ...figure('gantt', 'GP-2 timeline (16 weeks)', 470),

    H2('6.4 Success Criteria for GP-2'),
    ...tableBlock('GP-2 success criteria', ['Criterion', 'GP-1 result', 'GP-2 target'], [
      ['Code detection rate (bench-shop)', '75.0%', '≥ 90%'],
      ['Live detection rate (bench-shop)', '83.3%', '≥ 90%'],
      ['False positives on safe look-alikes', '0 / 7', '0'],
      ['Public benchmarks evaluated', 'None (planned)', 'At least 3'],
      ['Code assessment time (small project)', '140 s', '≤ 120 s with caching'],
      ['Concurrent scans', 'One process', 'Several workers in parallel'],
      ['User acceptance', 'Not yet measured', 'Task completion ≥ 90%; satisfaction ≥ 4 / 5'],
    ], [3700, 2400, 2926], { center: true }),

    H2('6.5 Conclusion'),
    P('This report presented Sential AI, a platform that brings static code analysis, software composition analysis, infrastructure-as-code checks and dynamic application testing together behind a single, safety-first workflow. The problem it addresses is well documented: individual security tools each see part of the picture, their outputs disagree and overlap, and their findings are hard to trust and act on. At the same time, the ability to launch active tests against any address is itself a risk.'),
    P('GP-1 produced a working prototype that orchestrates fifteen external tools and twelve built-in auditors, normalizes their results into one data model, merges duplicates by root cause, separates proven findings from suspicions, scores them with CVSS 3.1 and reports them in English and Arabic. Active testing of live systems is allowed only after the owner\'s authorization has been verified, and all traffic to a target flows through a rate-limited, scope-enforcing gateway.'),
    P('The first evaluation, on a benchmark with a hidden answer key, showed that the combination of tools outperforms the best single tool in three of the four families and matches it in the fourth (IaC): 12 of 16 planted code weaknesses against 9 for the strongest single analyzer, and 10 of 12 live weaknesses against 7 for the strongest single scanner, with no false positive on safe code and one on the live application. The evaluation also exposed integration problems that were fixed, and identified the concrete rules and auditors needed to close the remaining gaps.'),
    H3('6.5.1 Contributions'),
    ...bullets([
      'A unified orchestration and normalization pipeline for fifteen heterogeneous security tools, with cross-platform execution.',
      'A verification model that distinguishes tool-proven findings from rule-based suspicions and keeps severity consistent with the evidence.',
      'An authorization gate and safe traffic gateway that make automated active testing accountable.',
      'Root-cause de-duplication, code-to-live correlation, scan-to-scan comparison and learning from analyst decisions.',
      'A reproducible benchmark with hidden answer keys and automatic scoring, providing a measured baseline for GP-2.',
    ]),
  ];
}

const REFS = [
  'Black Duck, "Balancing AI Usage and Risk in 2025: The Global State of DevSecOps," survey of more than 1,000 professionals by Censuswide, Jul.–Aug. 2025. [Online]. Available: https://www.blackduck.com/content/dam/black-duck/en-us/reports/rep-global-devsecops-report.pdf',
  'Latio, "Application Security Market Report 2026," survey results section. [Online]. Available: https://www.legitsecurity.com/hubfs/2026-Latio-Application-Security-Report.pdf',
  'Aikido Security, "State of AI in Security & Development 2026," survey of 450 respondents. [Online]. Available: https://www.aikido.dev/state-of-ai-security-development-2026',
  'Mend.io, "2026 State of AI in AppSec," survey of 500 security practitioners. [Online]. Available: https://mend.io/resources/research-reports/state-of-ai-in-appsec/',
  'Pentest-Tools.com, "The state of AI pentesting survey 2026," survey of 158 practitioners, Jun. 2026. [Online]. Available: https://pentest-tools.com/insights/ai-pentesting-survey',
  'OWASP Foundation, "OWASP Top 10:2025," 2025. [Online]. Available: https://owasp.org/Top10/2025/',
  'OWASP Foundation, "Application Security Verification Standard (ASVS), Version 5.0.0," 30 May 2025. [Online]. Available: https://asvs.owasp.org/',
  'OWASP Foundation, "Web Security Testing Guide (WSTG)." [Online]. Available: https://wstg.owasp.org/',
  'M. Souppaya, K. Scarfone, and D. Dodson, "Secure Software Development Framework (SSDF) Version 1.1," NIST SP 800-218, Feb. 2022. [Online]. Available: https://csrc.nist.gov/pubs/sp/800/218/final',
  'B. Johnson, Y. Song, E. Murphy-Hill, and R. Bowdidge, "Why don\'t software developers use static analysis tools to find bugs?," in Proc. 35th Int. Conf. Software Engineering (ICSE), San Francisco, CA, USA, 2013, pp. 672–681.',
  'Semgrep, Inc., "Semgrep OSS: static analysis engine," GitHub repository. [Online]. Available: https://github.com/semgrep/semgrep',
  'GitHub, "CodeQL documentation." [Online]. Available: https://codeql.github.com/docs/',
  'ZAP Dev Team, "ZAP Getting Started Guide, version 2.11." [Online]. Available: https://www.zaproxy.org/pdf/ZAPGettingStartedGuide-2.11.pdf',
  'PortSwigger Ltd., "Burp Suite: Professional, Community Edition and DAST." [Online]. Available: https://portswigger.net/buy',
  'PortSwigger Ltd., "Burp AT (agentic testing)," product and documentation pages, accessed 13 Dec. 2026. [Online]. Available: https://portswigger.net/burp/burp-at',
  'S. Qadir, E. Waheed, A. Khanum, and S. Jehan, "Comparative evaluation of approaches & tools for effective security testing of Web applications," PeerJ Computer Science, vol. 11, e2821, Apr. 2025, doi: 10.7717/peerj-cs.2821.',
  'The MITRE Corporation, "Common Weakness Enumeration (CWE)." [Online]. Available: https://cwe.mitre.org/',
  'The MITRE Corporation, "CWE Version 5.0 and Schema 8.0 now available," 28 Oct. 2026. [Online]. Available: https://cwe.mitre.org/news/archives/news2026.html',
  'FIRST.Org, Inc., "Common Vulnerability Scoring System v3.1: Specification Document, Revision 1." [Online]. Available: https://www.first.org/cvss/specification-document',
  'OASIS, "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," OASIS Standard, 27 Mar. 2020. [Online]. Available: https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html',
  'R. Barnes, J. Hoffman-Andrews, D. McCarney, and J. Kasten, "Automatic Certificate Management Environment (ACME)," IETF RFC 8555, Mar. 2019; and Let\'s Encrypt, "Challenge types." [Online]. Available: https://letsencrypt.org/docs/challenge-types/',
  'DefectDojo Inc., "DefectDojo: open-source vulnerability management," GitHub repository and documentation. [Online]. Available: https://github.com/DefectDojo/django-DefectDojo',
  'G. Deng et al., "PentestGPT: Evaluating and harnessing large language models for automated penetration testing," in Proc. 33rd USENIX Security Symp., Philadelphia, PA, USA, 2024, pp. 847–864.',
  'XBOW, "The road to Top 1: How XBOW did it," 2025, and XBOW product page. [Online]. Available: https://xbow.com/blog/top-1-how-xbow-did-it',
  'Horizon3.ai, "The NodeZero platform"; "Agentic defense at machine speed"; and "Horizon3.ai expands NodeZero with automated web application attack path testing," Help Net Security, 31 Jul. 2026.',
  'V. Mayoral-Vilches et al., "CAI: An open, bug bounty-ready cybersecurity AI," arXiv:2504.06017, 2025. [Online]. Available: https://arxiv.org/abs/2504.06017',
  'Invicti Security, "Enterprise application security testing with proof-based results" and "DAST FAQ." [Online]. Available: https://www.invicti.com/product/dast-faq/',
  'Invicti Security, "Verify target ownership," product documentation, accessed 15 Dec. 2026. [Online]. Available: https://docs.invicti.com/ie-is/verify-target-ownership',
  'Horizon3.ai, "Authorize assets," NodeZero documentation, accessed 15 Dec. 2026. [Online]. Available: https://docs.horizon3.ai/portal/test_types/external/authorize_assets/',
  'Verizon, "2024 Data Breach Investigations Report," Verizon Business, 2024.',
  'IBM Security, "Cost of a Data Breach Report 2024," IBM Corporation, 2024.',
  'M. Christakis and C. Bird, "What developers want and need from program analysis: An empirical study," in Proc. 31st IEEE/ACM Int. Conf. Automated Software Engineering (ASE), 2016, pp. 332–343.',
  'N. Imtiaz, S. Thorn, and L. Williams, "A comparative study of vulnerability reporting by software composition analysis tools," in Proc. 15th ACM/IEEE Int. Symp. Empirical Software Engineering and Measurement (ESEM), 2021, pp. 1–11.',
  'OWASP Foundation, "OWASP Juice Shop." [Online]. Available: https://owasp.org/www-project-juice-shop/',
  'OWASP Foundation, "OWASP Benchmark Project." [Online]. Available: https://owasp.org/www-project-benchmark/',
  'Google, "Gemini API documentation." [Online]. Available: https://ai.google.dev/gemini-api/docs',
];

function references() {
  const { Paragraph, TextRun } = require('docx');
  return [
    H1('References', { numbered: false }),
    ...REFS.map((r, i) => new Paragraph({
      spacing: { after: 100, line: 276 },
      indent: { left: 567, hanging: 567 },
      children: [new TextRun({ text: `[${i + 1}]\t`, font: 'Calibri', size: 21 }), new TextRun({ text: r, font: 'Calibri', size: 21 })],
      tabStops: [{ type: 'left', position: 567 }],
    })),
  ];
}

function appendices(endpoints) {
  return [
    ((chapter('A')), H1('Appendix A: REST API Endpoints', { numbered: false, appendix: true })),
    P(`The back end exposes ${endpoints.total} route handlers under nine mount points. All routes except login, registration and the blank authorization-letter template require a valid token, with the exception of the read-only threat-intelligence endpoints under \`/api/threat-intel\`, which are currently reachable without one; administrator routes require an administrator token. Table A.1 lists the main endpoints.`),
    ...tableBlock('Main REST API endpoints', ['Method', 'Endpoint', 'Purpose'], endpoints.rows, [1100, 3900, 4026], { size: 18 }),

    ((chapter('B')), H1('Appendix B: Benchmark Answer Keys', { numbered: false, appendix: true })),
    P('The keys below were kept separate from the benchmark source, which contains only neutral region markers. "Detected" refers to the three code runs (identical results) and to the live run.'),
    P('The answer key for the live application is given in Table 5.4. The seven safe look-alikes are a parameterized SQL query (S01), a command executed with a fixed argument list (S02), a file name checked against an allow-list (S03), HTML output encoding (S06), a redirect restricted to an allow-list (S07), SHA-256 used as a file checksum rather than a password hash (S09) and a session identifier generated with a cryptographically secure random source (S10).'),
    ...tableBlock('Answer key: planted code weaknesses', ['ID', 'File', 'Weakness', 'CWE', 'Detected'], [
      ['R01', 'src/routes/users.js', 'SQL injection (template string in query)', 'CWE-89', 'Yes'],
      ['R02', 'src/routes/tools.js', 'OS command injection', 'CWE-78', 'Yes'],
      ['R03', 'src/routes/tools.js', 'Path traversal', 'CWE-22', 'Yes'],
      ['R04', 'src/routes/tools.js', 'Code injection (eval of request body)', 'CWE-94/95', 'Yes'],
      ['R05', 'src/routes/tools.js', 'Server-side request forgery', 'CWE-918', 'Yes'],
      ['R06', 'src/routes/pages.js', 'Reflected cross-site scripting', 'CWE-79', 'Yes'],
      ['R07', 'src/routes/pages.js', 'Open redirect', 'CWE-601', 'Yes'],
      ['R08', 'src/auth.js', 'Hard-coded JWT signing secret', 'CWE-798', 'Yes'],
      ['R09', 'src/auth.js', 'Weak password hash (MD5)', 'CWE-327/916', 'Yes'],
      ['R10', 'src/auth.js', 'Insecure randomness for reset token', 'CWE-338', 'No'],
      ['R11', 'src/config.js', 'Hard-coded cloud access key', 'CWE-798', 'Yes'],
      ['R12', 'src/config.js', 'Hard-coded payment API key', 'CWE-798', 'No'],
      ['R13', 'keys/deploy_key.pem', 'Private key committed to the repository', 'CWE-321', 'Yes'],
      ['R14', 'src/routes/users.js', 'Insecure deserialization', 'CWE-502', 'Yes'],
      ['R15', 'src/auth.js', 'Session cookie without Secure/HttpOnly', 'CWE-614/1004', 'No'],
      ['R16', 'src/app.js', 'Prototype pollution (deep merge of query)', 'CWE-1321', 'No'],
    ], [700, 2300, 3426, 1500, 1100], { size: 18 }),
    ...tableBlock('Answer key: IaC misconfigurations (all detected)', ['ID', 'File', 'Misconfiguration'], [
      ['I01', 'Dockerfile', 'Base image uses the "latest" tag'],
      ['I02', 'Dockerfile', 'Container runs as root (no USER instruction)'],
      ['I03', 'Dockerfile', 'No HEALTHCHECK instruction'],
      ['I04', 'Dockerfile', 'ADD used instead of COPY'],
      ['I05', 'Dockerfile', 'SSH port 22 exposed'],
      ['I06', 'deploy/deployment.yaml', 'Privileged container'],
      ['I07', 'deploy/deployment.yaml', 'Privilege escalation allowed'],
      ['I08', 'deploy/deployment.yaml', 'Runs as UID 0 (root)'],
      ['I09', 'deploy/deployment.yaml', 'hostNetwork enabled'],
      ['I10', 'deploy/deployment.yaml', 'Image uses the "latest" tag'],
    ], [800, 2800, 5426], { size: 18 }),

    ((chapter('C')), H1('Appendix C: Running the Prototype', { numbered: false, appendix: true })),
    P('Source code repository: [[Repository URL]]'),
    P('Requirements: Node.js 24 or later, and the external tools listed in Table 5.2 (each tool that is not installed is reported as SKIPPED). On Windows, Linux-only tools are installed into WSL with `scripts/setup-wsl-tools.sh`.'),
    ...tableBlock('Commands', ['Step', 'Command'], [
      ['Install dependencies', '`npm install`'],
      ['Create the database schema', '`npx prisma db push`'],
      ['Create the initial accounts', '`npm run seed`'],
      ['Start the server (development)', '`npm run dev`'],
      ['Run the automated tests', '`npm test`'],
      ['Build and start (production)', '`npm run build` then `npm start`'],
    ], [3000, 6026]),
    P('Configuration is read from a `.env` file, which is excluded from version control. Its main settings are the JWT secret, the server port and, optionally, the Gemini API key and the alert webhooks.'),

    ((chapter('D')), H1('Appendix D: Repository Evidence Map', { numbered: false, appendix: true })),
    P('This appendix links the claims discussed in Chapter 2 to the exact repository paths that support them, and states how each piece of evidence should be read. Registry presence or the existence of a code path shows that a component is present in the reviewed snapshot; it does not by itself show that the component is accurate, secure or complete.'),
    ...tableBlock('Repository evidence map.', ['Claim discussed', 'Repository path(s)', 'How the evidence should be interpreted'], [
      ['Registered external adapters', '`src/tools/index.ts`; `src/tools/*.adapter.ts`', 'Registry presence; runtime execution still needs testing.'],
      ['Scan profiles and task selection', '`src/services/scan-planner.service.ts`', 'Planner logic; test all combinations and environment-specific exclusions.'],
      ['Scan orchestration', '`src/services/scan-orchestrator.service.ts`', 'Execution workflow; inspect error handling, timeouts and isolation.'],
      ['Authorization and scope', '`src/services/authorization.service.ts`; `src/routes/authorization.routes.ts`; `src/services/scope.service.ts`', 'Authorization workflow and scope checks; adversarial SSRF and scope testing is planned for GP-2.'],
      ['Evidence and false-positive handling', '`src/services/evidence-validator.service.ts`; `src/services/false-positive-filter.service.ts`', 'Heuristic implementation; benchmark true/false suppression.'],
      ['Normalization and deduplication', '`src/services/findings-normalizer.service.ts`; `src/services/findings-deduplication.service.ts`', 'Matching implementation; evaluate duplicate precision and recall.'],
      ['Attack graph', '`src/services/attack-graph.service.ts`', 'Model/rule implementation; validate paths and preconditions.'],
      ['Scan comparison, delta scanning and evolution', '`src/services/scan-diff.service.ts`; `GET /api/scans/:id/comparison`', 'Comparison of two scans exists (new, fixed, recurring); delta scanning and the evolution view are planned for GP-2.'],
      ['CWE-mapped knowledge base', '`src/data/sentinelai_vulnerability_knowledge_base.json`; `src/services/knowledge-base.service.ts`', '970 records in supplied snapshot; verify provenance and version migration.'],
      ['CVSS and SARIF', '`src/services/cvss-calculator.service.ts`; `src/services/sarif-exporter.service.ts`', 'Calculation/export paths; test against specification and schema.'],
      ['AI analysis', '`src/services/ai-analysis.service.ts`; `src/services/ai-reasoning.service.ts`', 'Evidence-grounded analysis path; evaluate factual faithfulness and safety.'],
      ['Remediation suggestions', '`src/services/git-remediation.service.ts`', 'Rule-based suggestions and diff preview are present. There is no pull-request component in GP-1; fix application, PR integration and verified post-fix retesting are GP-2 work.'],
      ['Automated tests', '`test/scanner.test.ts`, `test/access-control.test.ts`, `test/scan-control.test.ts`', 'Test files and scripts exist; report only test executions and outcomes actually recorded.'],
    ], [2200, 3400, 3426], { size: 16, boldFirst: true }),

    ((chapter('E')), H1('Appendix E: Metric Definitions and Confusion Matrix', { numbered: false, appendix: true })),
    P('The effectiveness metrics planned for GP-2 (Section 2.4) are defined against the standard confusion matrix.'),
    ...tableBlock('Confusion matrix.', ['', 'Actual positive', 'Actual negative'], [
      ['Predicted positive', 'True Positive (TP)', 'False Positive (FP)'],
      ['Predicted negative', 'False Negative (FN)', 'True Negative (TN)'],
    ], [3026, 3000, 3000], { boldFirst: true, center: [1, 2] }),
    P('**Precision** measures how many reported positives are correct. **Recall** measures how many known positives are detected. **F1** balances precision and recall. These metrics should be computed on clearly defined units (for example, vulnerability instances or finding records) and not mixed across units without explanation. A vulnerability missed by a scanner is a false negative only when the ground-truth set establishes that the tested target actually contains that vulnerability.'),

    ((chapter('F')), H1('Appendix F: Suggested Evidence Package for the Final Defense', { numbered: false, appendix: true })),
    P('The following artifacts are proposed as the evidence package to accompany the GP-2 defense. They turn the acceptance targets of Section 2.4.4 into reviewable deliverables.'),
    ...bullets([
      'Architecture diagram and a short explanation of trust boundaries.',
      'Tool registry export showing adapter names, versions and availability.',
      'Planner test matrix for all scan profiles and target/environment combinations.',
      'Authorization test report including negative and adversarial URL/DNS cases.',
      'Benchmark target list, ground-truth annotations and test configuration.',
      'Per-tool and per-profile confusion matrices with precision, recall and F1.',
      'Deduplication annotated-pair results and examples of false merges / missed duplicates.',
      'SARIF schema-validation logs and representative output.',
      'Before/after remediation evidence with a successful retest and regression check.',
      'Known limitations, failed tests, unsupported cases and future work.',
    ]),
  ];
}
module.exports = { chapter6, references, appendices, REFS };
