export type RiskLevel = 'Safe' | 'Suspicious' | 'Malicious';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export type RuleCategory =
  | 'EXTERNAL_REQUIRE'
  | 'OBFUSCATION_ENV'
  | 'HIDDEN_INJECTION'
  | 'DATA_EXFILTRATION'
  | 'SUSPICIOUS_HIDING';

export type ScriptClassName = 'Script' | 'LocalScript' | 'ModuleScript' | 'CoreScript';

export interface ExtractedScript {
  id: string;
  name: string;
  className: ScriptClassName;
  path: string;
  parentName: string;
  parentClass: string;
  source: string;
  disabled: boolean;
  lineCount: number;
  charCount: number;
}

export interface HierarchyNode {
  id: string;
  name: string;
  className: string;
  path: string;
  isScript: boolean;
  scriptId?: string;
  riskLevel?: RiskLevel;
  flaggedCount: number;
  children: HierarchyNode[];
}

export interface ThreatFinding {
  id: string;
  ruleId: RuleCategory;
  ruleName: string;
  severity: Severity;
  riskPoints: number;
  line: number;
  column: number;
  snippet: string;
  description: string;
  extractedValue?: string;
}

export interface ExternalDependency {
  id: string;
  kind: 'require' | 'http';
  target: string;
  scriptPath: string;
  line: number;
  riskNote: string;
}

export interface ScannedScriptReport {
  scriptId: string;
  name: string;
  className: ScriptClassName;
  path: string;
  parentClass: string;
  lineCount: number;
  charCount: number;
  source: string;
  riskLevel: RiskLevel;
  riskPoints: number;
  findings: ThreatFinding[];
  aiVerdict?: RiskLevel;
  aiExplanation?: string;
  aiRecommendedAction?: string;
}

export interface ScanReport {
  id: string;
  fileHash?: string;
  assetId?: string;
  assetName: string;
  sourceType: 'file' | 'asset';
  riskLevel: RiskLevel;
  trustScore: number;
  totalScripts: number;
  totalInstances: number;
  flaggedCount: number;
  summary: string;
  aiAnalyzed: boolean;
  aiError?: string;
  scripts: ScannedScriptReport[];
  hierarchy: HierarchyNode[];
  externalDependencies: ExternalDependency[];
  scannedAt: string;
}

export interface PublicFeedItem {
  id: string;
  assetId?: string;
  fileHash?: string;
  assetName: string;
  sourceType: 'file' | 'asset';
  riskLevel: RiskLevel;
  trustScore: number;
  totalScripts: number;
  flaggedCount: number;
  summary: string;
  lastScannedAt: string;
}

export interface AssetWatcherRecord {
  id: string;
  assetId: string;
  assetName: string;
  channel: 'discord' | 'email';
  discordWebhookUrl?: string;
  alertEmail?: string;
  createdAt: string;
}
