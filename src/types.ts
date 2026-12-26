export type RiskLevel = 'critical' | 'high' | 'medium' | 'advisory';

export type RetirementTrack = 'oauth-retirement' | 'soap-login-retirement' | 'shared-migration';

export type MatchContext = 'runtime' | 'config' | 'test' | 'comment' | 'doc';

export type RecommendedTarget =
  | 'client_credentials'
  | 'jwt_bearer'
  | 'web_server_pkce'
  | 'client_credentials_or_jwt_bearer';

export type SupportedLanguage =
  | 'node'
  | 'python'
  | 'php'
  | 'go'
  | 'config'
  | 'shell'
  | 'xml'
  | 'doc'
  | 'other';

export interface DetectionRule {
  id: string;
  title: string;
  track: RetirementTrack;
  deadline: string;
  baseRisk: Exclude<RiskLevel, 'advisory'>;
  recommendedTarget: RecommendedTarget;
  rationale: string;
  remediation: string;
  languages: SupportedLanguage[] | 'any';
  matchLine: (line: string, lineIndex: number, allLines: string[]) => boolean;
}

export interface Finding {
  ruleId: string;
  title: string;
  file: string;
  line: number;
  column: number;
  language: SupportedLanguage;
  context: MatchContext;
  risk: RiskLevel;
  track: RetirementTrack;
  deadline: string;
  recommendedTarget: RecommendedTarget;
  snippet: string;
  redacted: boolean;
  falsePositiveHint?: string;
  rationale: string;
  remediation: string;
}

export interface FileSummary {
  file: string;
  language: SupportedLanguage;
  findingCount: number;
  runtimeCount: number;
  advisoryCount: number;
}

export interface ScanSummary {
  scannedFiles: number;
  skippedFiles: number;
  totalFindings: number;
  actionableFindings: number;
  advisoryFindings: number;
  redactedSnippets: number;
  byRisk: Record<RiskLevel, number>;
  byTrack: Record<RetirementTrack, number>;
  byRecommendedTarget: Record<RecommendedTarget, number>;
  recommendedPrimaryFlow: RecommendedTarget | 'none';
}

export interface ScanReport {
  tool: string;
  version: string;
  generatedAt: string;
  targetDir: string;
  deadlines: {
    oauthUsernamePasswordAndUserAgent: string;
    soapUseAnyApiAuth: string;
    soapBroadIpAndInactiveCheckSandbox: string;
    soapBroadIpAndInactiveCheckProduction: string;
    soapFullRetirement: string;
  };
  summary: ScanSummary;
  findings: Finding[];
  files: FileSummary[];
}

export interface ScanOptions {
  rootDir: string;
  ignoreDirs?: string[];
  includeDocs?: boolean;
  includeTests?: boolean;
  maxFileSizeBytes?: number;
}

export type ScaffoldFlow = 'jwt-bearer' | 'client-credentials' | 'both';
export type ScaffoldLang = 'node' | 'python' | 'both';

export interface ScaffoldResult {
  outDir: string;
  filesWritten: string[];
  flow: ScaffoldFlow;
  lang: ScaffoldLang;
}
