// Chapter 1 Supplement: Evidence and Survey Research (placed after Chapter 1).
// Figures and tables are numbered S.x (chapter('S')).
const { chapter, H1, H2, H3, P, bullets, figure, tableBlock, spacer } = require('./lib.cjs');

function chapter1Supplement() {
  chapter('S');
  return [
    H1('Chapter 1 Supplement: Evidence and Survey Research'),
    P('This supplement follows the Introduction. It checks the problem against published surveys and a small primary survey, and derives candidate requirements. Sections are numbered S.1–S.6 so they can be placed after the Introduction without clashing with its numbering.'),

    H2('S.1 Research Questions and Method'),
    P('We could not run a large survey in GP-1, so we combined published industry surveys (secondary evidence) with a small primary survey of 10 respondents (Section S.4). Four research questions guide the work.'),
    ...bullets([
      '**S-RQ1.** Which problems do practitioners meet when they use security-testing tools?',
      '**S-RQ2.** How do false positives, duplicates and remediation effort affect their workflow?',
      '**S-RQ3.** Which capabilities do they prioritize?',
      '**S-RQ4.** How can Sential AI help without overstating accuracy?',
    ]),
    P('Evidence is weighed by type before it is used.'),
    ...tableBlock('What each type of evidence can and cannot support.',
      ['Evidence class', 'What it can support', 'What it cannot establish'], [
        ['Published industry survey', 'Reported priorities and self-reported experiences inside the publisher’s sample', 'A universal view of all developers, or an evaluation of Sential AI'],
        ['Standards and peer-reviewed research', 'Definitions, methods and measured results under the study’s conditions', 'Results in our environment without our own tests'],
        ['Product documentation', 'What a vendor says a product does', 'Independent proof that it works as described'],
        ['Sential AI repository', 'That a component or code path exists in the reviewed snapshot', 'That it is secure, accurate, reliable or complete'],
        ['Sential AI pilot survey (n = 10)', 'Exploratory signals from a small convenience sample', 'Prevalence, or any statistical conclusion'],
        ['Project interpretation', 'Candidate requirements and design implications', 'Independent validation'],
      ], [2400, 3313, 3313], { boldFirst: true }),

    H2('S.2 Published Survey Evidence'),
    H3('S.2.1 Friction in application-security programs'),
    P('Black Duck’s 2025 survey (1,000+ professionals) reports that over 71% see much of their alert volume as noise, about 81% say security testing slows delivery and 61.64% test fewer than 60% of their applications; 27% would first improve integration with development workflows [1].'),
    ...figure('svy-s1', 'Friction points reported by respondents of the Black Duck 2025 survey. Publisher-reported results; this is not Sential AI data.', 430),
    H3('S.2.2 What practitioners ask for in a tool'),
    P('In Latio’s 2026 survey, developer experience ranked first among six features, followed by fewest false positives and integrations. A majority expect SCA (52%), SAST (51%) and secrets scanning (49%) in a core tool [2].'),
    ...figure('svy-s2', 'Practitioner priorities in the Latio 2026 report. Percentages are as reported; the sample size is not given in the extract we reviewed.', 430),
    H3('S.2.3 The workload behind the alerts'),
    P('Aikido’s 2026 survey (450 respondents) reports about 15% of engineering time lost to alert triage [3]. Mend.io’s 2026 survey (500 practitioners) reports that AI-assisted development increased findings (77%) and remediation workload (59%) [4]; Pentest-Tools.com’s 2026 survey (158 practitioners) reports that 88% of those who used AI to generate findings met results that needed significant manual validation [5].'),
    ...figure('svy-s3', 'Changes reported by respondents of the Mend.io 2026 survey after adopting AI-assisted development. Vendor survey; publisher-reported.', 430),
    H3('S.2.4 Evidence summary'),
    ...tableBlock('Summary of the published surveys.',
      ['Source', 'Sample', 'Main findings used here', 'Caution'], [
        ['Black Duck, 2025 [1]', 'More than 1,000 professionals worldwide (Censuswide)', 'Noise 71%; slows development 81%; manual intake 45.56%; under 60% coverage 61.64%', 'Published by a security vendor; global sample'],
        ['Latio, 2026 [2]', 'Practitioner survey; size not stated in the reviewed extract', 'Developer experience and false positives rank first; core stack SCA, SAST, secrets', 'Analyst report; method details limited'],
        ['Aikido, 2026 [3]', '450 respondents in Europe and the US', 'About 15% of engineering time on alert triage', 'Vendor report'],
        ['Mend.io, 2026 [4]', '500 practitioners at large organizations', 'More findings and heavier remediation workload with AI-assisted development', 'Vendor survey; large organizations only'],
        ['Pentest-Tools, 2026 [5]', '158 practitioners (June 2026)', '88% of those using AI for findings needed significant manual validation', 'Vendor survey; AI-pentesting context'],
      ], [1700, 2100, 3126, 2100], { size: 18, boldFirst: true }),
    H3('S.2.5 What the evidence means for Sential AI'),
    P('The surveys agree despite different samples: practitioners lack trustworthy findings that fit their workflow, not findings. This supports four priorities: fewer duplicates, evidence on every finding, workflow integration (GitHub in GP-2) and help with fixing. It does not show that Sential AI solves the problem, and the percentages must not be pooled.'),

    H2('S.3 From Evidence to Requirements'),
    P('Each observation became a candidate requirement, together with the evidence that will verify it in GP-2.'),
    ...tableBlock('Candidate requirements derived from secondary research and repository analysis. They should be reviewed with real users before they are treated as approved requirements.',
      ['ID', 'Observation', 'Candidate requirement', 'Verification evidence'], [
        ['UR-01', 'Tools create noise and duplicate findings', 'Normalize and deduplicate findings and keep the original scanner provenance', 'Labelled test set; duplicate precision and recall; review of false merges'],
        ['UR-02', 'Users need trustworthy results, not only more alerts', 'Show the evidence and the validation status of every finding', 'Expert review of evidence sufficiency'],
        ['UR-03', 'Integration is a top workflow priority', 'Choose and orchestrate tools by target type and scan profile', 'Planner test matrix for URL, repository and hybrid cases'],
        ['UR-04', 'Developers value actionable remediation', 'Link contextual remediation guidance to each finding', 'Reviewer-rated correctness of suggested fixes'],
        ['UR-05', 'Testing must stay inside legitimate scope', 'Require ownership or authorization checks before active testing', 'Negative tests for unverified targets, redirects and restricted addresses'],
        ['UR-06', 'Teams need to understand change between scans', 'Support delta and evolution views for new and resolved findings', 'Repeat-scan fixtures and change-detection accuracy'],
        ['UR-07', 'Different readers need usable output', 'Provide structured export and readable reports', 'SARIF schema validation and usability review'],
      ], [900, 2500, 2800, 2826], { size: 18, boldFirst: true }),
    ...tableBlock('Research-to-design traceability.',
      ['Published evidence', 'User problem', 'Sential AI design response', 'Planned validation'], [
        ['Noise and duplicate alerts', 'Too much triage effort', 'Evidence validation (Partial), normalization and exact-duplicate merging (Implemented), root-cause grouping (Partial)', 'Precision, recall, false suppression, duplicate merge tests'],
        ['Need for integration', 'Fragmented scanning workflow', 'Profile-based planner and 15 registered adapters (Implemented)', 'Tool-selection correctness and end-to-end tests'],
        ['Need for context', 'Hard to prioritize', 'CVSS-based severity (Implemented); attack graph and what-if concepts (Partial)', 'Expert agreement and risk-ranking review'],
        ['Need for remediation', 'Time lost locating and fixing issues', 'AI-assisted analysis (Implemented); rule-based code suggestions (Partial); verified fixes (planned for GP-2)', 'Fix validity and human approval checks'],
        ['Trust and authorization', 'Risk of testing an unintended target', 'DNS, file and written authorization paths with a scan-start gate (Implemented)', 'Abuse-case and boundary testing'],
      ], [2000, 1700, 3326, 2000], { size: 18, boldFirst: true }),

    H2('S.4 Primary Survey (Pilot, n = 10)'),
    P('The published surveys describe other people, so we also ran a short anonymous Google Forms survey. It received 10 responses: 6 cybersecurity specialists, 2 software developers, 1 DevOps engineer and 1 IT or computer science student. With ten answers this is a pilot, not a representative sample, so counts are shown next to percentages and results are read only as exploratory signals.'),
    ...tableBlock('Questions of the primary survey.',
      ['No.', 'Question', 'Response format'], [
        ['Q1', 'What best describes your role?', 'Developer / Cybersecurity / DevOps / QA / IT or CS student'],
        ['Q2', 'How familiar are you with application security testing?', 'Very / Somewhat / Limited / Not familiar'],
        ['Q3', 'Which security testing tools or methods have you used?', 'SAST / DAST / SCA / Secrets / Infrastructure / Not used / Other'],
        ['Q4', 'What is the biggest challenge when reviewing security findings?', 'False positives / Duplicates / Unclear details / Unclear severity / Hard to fix'],
        ['Q5', 'How often do you encounter false positives?', 'Never to Very often / Not sure'],
        ['Q6', 'How much extra time do security findings add to your workflow?', 'Under 15 min / 15–60 min / 1–3 h / Over 3 h / Not sure'],
        ['Q7', 'How important is integrating security testing into GitHub or CI/CD?', '5-point importance scale'],
        ['Q8', 'How important is clear evidence explaining each finding?', '5-point importance scale'],
        ['Q9', 'Which features would be most valuable in one platform?', 'Seven features (multi-select)'],
      ], [700, 4500, 3826], { size: 18, boldFirst: true }),
    P('Respondents were mostly cybersecurity specialists (6 of 10); none was unfamiliar with security testing (4 very, 4 somewhat, 2 limited).'),
    ...figure('svy-s4', 'Respondent profile (n = 10).', 400),
    P('DAST (3) and SAST (2) were the most used categories; three Q3 answers were free-text entries that name no tool category. False positives (4 of 10) were the most cited difficulty, followed by unclear vulnerability details and difficulty fixing issues (2 each).'),
    ...figure('svy-s5', 'Tools used and biggest difficulty (n = 10).', 430),
    P('Nine of 10 met false positives at least rarely (4 often or very often), and six of 10 reported that findings add 15 minutes or more.'),
    ...figure('svy-s6', 'False-positive frequency and time added to the workflow (n = 10).', 430),
    P('Seven of 10 rated integration moderately or more important, and seven of 10 rated evidence very or extremely important.'),
    ...figure('svy-s7', 'Importance of integration and of evidence (n = 10).', 430),
    P('Attack paths were chosen most (at least 6 of 10), followed by evidence validation (at least 2) and AI remediation (at least 2).'),
    ...figure('svy-s8', 'Features respondents would value most (n = 10, multi-select; minimum counts).', 430),
    P('Reading across the figures, false positives, fixing effort, evidence and attack paths matter to these respondents, which is consistent with the requirements in Table S.3 but cannot confirm them. Interviews (eight short prompts, anonymized codes P01, P02…) are planned for GP-2 and have not been conducted.'),

    H2('S.5 Limitations of the Evidence'),
    P('The surveys use different populations and questions, so their percentages are not pooled, and our own survey has only 10 respondents. Most come from security vendors with an interest in the problems they describe. They show recurring concerns; they do not show that Sential AI solves them, which has to be tested with a labelled benchmark and real users, as planned in Section 2.4.'),

    H2('S.6 Summary of the Supplement'),
    P('The published surveys show that practitioners struggle less with finding vulnerabilities than with trusting, prioritizing and fixing what the tools report. This supports the design priorities of Sential AI: fewer duplicate and unsupported alerts, evidence attached to every finding, integration with the development workflow and help with remediation. Our pilot survey (n = 10) points the same way. The evidence was translated into candidate requirements to be validated in GP-2. Chapter 2 reviews the related work and states the research gap.'),
  ];
}

module.exports = { chapter1Supplement };
