export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type ConfidenceLevel = 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NEEDS_REVIEW' | 'LIKELY_FALSE_POSITIVE';
export type VerificationStatus = 'VERIFIED' | 'UNVERIFIED' | 'NEEDS_REVIEW';

export interface ScopeRuleSet {
  includedPaths: string[];
  excludedPaths: string[];
}

export interface ToolInput {
  scanId: number;
  targetId: number;
  targetUrl: string;
  targetType: 'URL' | 'FILE_ZIP' | 'HYBRID';
  environment: 'DEVELOPMENT' | 'STAGING' | 'PRODUCTION';
  sourcePath?: string;
  scope?: ScopeRuleSet;
  rateLimitRps?: number;
  timeoutMs?: number;
  sessionCookie?: string;
  authHeader?: string;
  /** A second identity (different logged-in user) used only for horizontal access / IDOR checks. */
  sessionCookieB?: string;
  authHeaderB?: string;
  /** Pages, forms, parameters and API endpoints found by the shared crawl, for URL-driven tools. */
  discoveredUrls?: string[];
  /** Non-GET API calls the crawl found in the site's scripts (e.g. POST /rest/user/login). */
  discoveredRequests?: Array<{ url: string; method: string }>;
  /** URL or local path of an OpenAPI/Swagger description supplied by the user. */
  openApiUrl?: string;
  /** The home page response already fetched by the shared crawl, reused by the fingerprinter so it
   *  does not make a second request that a site under scan load may throttle. */
  prefetchedHomepage?: { url: string; headers: Record<string, string>; setCookies: string[]; body: string };
}

export interface RawToolFinding {
  title: string;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  verificationStatus?: VerificationStatus;
  category: string;
  sourceRuleId?: string;
  targetUrl?: string;
  filePath?: string;
  lineStart?: number;
  lineEnd?: number;
  evidenceSummary: string;
  rawSnippet?: string;
  remediation?: string;
  cwe?: string;
  cve?: string;
  relatedFindings?: Array<{ id?: number; tool?: string; title: string }>;
}

export interface ToolExecutionResult {
  toolName: string;
  toolVersion: string;
  success: boolean;
  exitCode: number;
  durationMs: number;
  findings: RawToolFinding[];
  errorSummary?: string;
  resultPath?: string;
  skippedReason?: string;
}

export interface SecurityToolAdapter {
  readonly name: string;
  readonly version: string;
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'>;

  isAvailable(): Promise<boolean>;
  run(input: ToolInput): Promise<ToolExecutionResult>;
}
