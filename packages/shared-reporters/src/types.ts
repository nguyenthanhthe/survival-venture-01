export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ToolId = 'redactrail' | 'pipeguard';

export const SEVERITY_ORDER: readonly Severity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
] as const;

export interface AuditFinding {
  id: string;
  tool: ToolId;
  severity: Severity;
  category: string;
  title: string;
  message: string;
  file: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
  standards: string[];
  remediation: string;
  fixable?: boolean;
  maskedExcerpt?: string;
}

export interface SarifExportOptions {
  tool: ToolId;
  version: string;
  findings: AuditFinding[];
}

export interface ComplianceReceiptInput {
  tool: ToolId;
  generatedAt: string;
  files: Array<{
    name: string;
    inputSha256: string;
    outputSha256: string;
    findingCount: number;
  }>;
  findings: AuditFinding[];
  postureScore?: { score: number; grade: 'A' | 'B' | 'C' | 'D' | 'F' };
  monthlyCostSummary?: { currentUsd: number; optimizedUsd: number; savingsUsd: number };
}

export interface InvoiceInput {
  invoiceNumber: string;
  issueDate: string;
  buyerName: string;
  buyerEmail: string;
  buyerCompany?: string;
  buyerTaxId?: string;
  productName: string;
  tier: 'pro' | 'team';
  seats: number;
  amountUsd: number;
  licenseReference?: string;
}

export type SarifLevel = 'error' | 'warning' | 'note';

export interface SarifMessage {
  text: string;
  markdown?: string;
}

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: SarifMessage;
  fullDescription: SarifMessage;
  help: SarifMessage;
  defaultConfiguration: { level: SarifLevel };
  properties: {
    tags: string[];
    category: string;
    severity: Severity;
    'security-severity': string;
  };
}

export interface SarifRegion {
  startLine: number;
  startColumn: number;
  endLine?: number;
  endColumn?: number;
  snippet?: { text: string };
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: SarifRegion;
    };
  }>;
  properties: {
    severity: Severity;
    category: string;
    standards: string[];
    remediation: string;
    fixable: boolean;
    tool: ToolId;
  };
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        semanticVersion?: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
  }>;
}
