export type Certainty = 'D' | 'P' | 'I' | 'E';

export type Severity =
  | 'Critique'
  | 'Élevée'
  | 'Moyenne'
  | 'Faible'
  | 'Informatif';

export type Category = 'Sécurité' | 'Dépendances' | 'Qualité' | 'Fonctionnel';

export type TriageStatus =
  | 'À corriger'
  | 'En cours'
  | 'Résolu'
  | 'Faux positif';

export type AppView =
  | 'home'
  | 'dash'
  | 'new'
  | 'res'
  | 'map'
  | 'chain';

export interface EvidenceItem {
  id: string;
  src: string;
  loc: string;
  nat: 'Statique' | 'Dynamique' | 'Documentaire' | 'SCA (OSV)';
  w: string;
  sha: string;
  fileSha?: string;
  snippetSha?: string;
  lineStart?: number;
  lineEnd?: number;
  collectionMethod?: string;
}

export interface DecisionHistoryItem {
  s: Certainty;
  w: string;
  r: string;
  author: 'Agent' | 'Vérification auto' | 'Humain';
}

export interface RemediationProposal {
  explanation: string;
  diff: string;
  verificationSteps: string[];
  regressionRisk: string;
  status: 'proposée';
  note: string;
  createdAt: string;
}

export type AgentId =
  | 'exploration'
  | 'architecture'
  | 'security'
  | 'quality'
  | 'tests'
  | 'synthesis';

export type AuditMode = 'autonomous' | 'hybrid';

export type MissionStatus =
  | 'pending'
  | 'running'
  | 'completed'
  | 'skipped'
  | 'failed';

export interface AuditPlanItem {
  id: string;
  agentId: AgentId;
  title: string;
  reason: string;
  required: boolean;
  enabled: boolean;
  scopeCount?: number;
}

export interface AgentMission {
  id: string;
  agentId: AgentId;
  title: string;
  reason: string;
  stage: number;
  dependsOn: AgentId[];
  status: MissionStatus;
  durationMs?: number;
  findingsProduced?: number;
  summary?: string;
}

export interface VerificationRequest {
  id: string;
  fromAgent: AgentId;
  toAgent: AgentId;
  kind:
    | 'CHECK_UPSTREAM_AUTH'
    | 'CHECK_TEST_COVERAGE'
    | 'CHECK_SECURITY_IMPACT'
    | 'CHECK_FILE_TRACKING'
    | 'CHECK_MODULE_COUPLING';
  targetFile: string;
  targetLine?: number | null;
  findingId?: string;
  question: string;
  round?: number;
}

export interface VerificationResolution {
  requestId: string;
  fromAgent: AgentId;
  toAgent: AgentId;
  targetFile: string;
  kind: VerificationRequest['kind'];
  outcome: 'CONFIRMED' | 'CONTRADICTED' | 'INCONCLUSIVE' | 'MISSING_DATA';
  summary: string;
  evidenceNote: string;
  durationMs: number;
  round?: number;
}

export interface ConflictRecord {
  id: string;
  type:
    | 'DUPLICATE_MERGE'
    | 'CATEGORY_PRECEDENCE'
    | 'CONTEXT_CONTRADICTION'
    | 'CONTEXT_NOTE'
    | 'SECURITY_QUALITY_OVERLAP'
    | 'CERTAINTY_CAP';
  target: string;
  agentsInvolved: AgentId[];
  description: string;
  resolution: string;
  finalCertainty?: Certainty;
}

export interface ProposedTestCase {
  id: string;
  findingId?: string;
  targetFile: string;
  title: string;
  type: 'Unitaire' | 'Intégration' | 'Sécurité' | 'Fonctionnel';
  objective: string;
  steps: string[];
  expectedResult: string;
  executed: false;
}

export interface Finding {
  id: string;
  fingerprint?: string;
  ruleId: string;
  mergedRuleIds?: string[];
  ref: string;
  t: string; // Title
  q: Certainty;
  s: Severity;
  c: Category;
  f: string; // File path
  l: number | null; // Line number
  code: string[];
  hl: number; // Highlighted index inside code array
  cwe: string;
  ow: string;
  cv: number | null;
  ag: string; // Agent name
  agentId?: AgentId;
  p: string; // Proof / technical rationale
  cs: string; // Consequences
  r: string; // Recommendation
  v: string; // Verification procedure
  ec?: string; // Justification if discarded
  ev: EvidenceItem[];
  hist: DecisionHistoryItem[];
  remediation?: RemediationProposal;
  proposedTests?: ProposedTestCase[];
  proofScope?: 'fact' | 'defect' | 'exploit';
  upstreamContextNote?: string;
}

export interface ModuleCard {
  nom: string;
  src: 'routes' | 'dossiers';
  ops: string[];
  fichiers: string[];
  tables: string[];
  deps: string[];
  prot: boolean;
  tst: boolean;
  decl: boolean;
  obj: string;
  rulesHint: string;
}

export interface ImportCycle {
  nodes: string[];
}

export interface ProjectFacts {
  fichiers: number;
  langages: Record<string, number>;
  deps: Record<string, string>;
  pyDeps: Array<{ name: string; version: string }>;
  pile: string[];
  scripts: Record<string, string>;
  entrees: string[];
  edges: Array<[string, string]>;
  resolvedEdges?: Array<[string, string]>;
  importCycles?: ImportCycle[];
  allRoutes: string[];
  routes: string[];
  variables_env: string[];
  appels_externes: string[];
  tables: string[];
  modules_centraux: string[];
  readme: string;
  readmePath?: string;
  modules: ModuleCard[];
  hasDeployConfig: boolean;
  hasDbSchema: boolean;
  hasPkgJson: boolean;
  manifests?: Array<{ path: string; type: 'npm' | 'python' }>;
  osvRangeCount?: number;
}

export interface CoverageItem {
  label: string;
  ratio: number; // 0..1
  detail: string;
  status?: 'audited' | 'detected_only' | 'unavailable' | 'not_executed';
  weight?: number;
}

export interface AuditLogEntry {
  level: 't' | 'o' | 'w' | 'e';
  time: string;
  message: string;
  agentIndex: number;
}

export interface AgentDiscovery {
  agentIndex: number;
  name: string;
  code: string;
  status: 'idle' | 'run' | 'done';
  logs: Array<{ level: 't' | 'o' | 'w' | 'e'; message: string }>;
}

export interface ChatMessage {
  role: 'user' | 'assistant';
  text: string;
  time: string;
  error?: boolean;
}

export interface AttackChainResult {
  title: string;
  description: string;
  linkReason: string;
  linkStrength: 'direct' | 'module' | 'global';
  chain: Finding[];
}

export interface AuditResult {
  runId: string;
  projectName: string;
  sourceType: 'github' | 'zip' | 'folder' | 'sample';
  date: string;
  projectSha: string;
  commitSha?: string;
  engineMeta: string;
  filesTotal: number;
  filesRead: number;
  filesSkipped: number;
  notFetchedCount?: number;
  sourceExcludedSummary?: string;
  manifestsCount?: number;
  osvQueried: number;
  osvOk: boolean;
  osvError?: string;
  facts: ProjectFacts;
  findings: Finding[];
  explanation: string;
  explanationSource: 'ai' | 'local';
  explanationError?: string;
  plan: string[];
  auditMode?: AuditMode;
  missions?: AgentMission[];
  verifications?: VerificationResolution[];
  conflicts?: ConflictRecord[];
  proposedTests?: ProposedTestCase[];
  missingInfo?: string[];
  coverage: CoverageItem[];
  coverageScore: number;
  logs: AuditLogEntry[];
  agentLogs: Array<Array<{ level: 't' | 'o' | 'w' | 'e'; message: string }>>;
  prevIds?: string[];
  prevDate?: string;
}

export interface AuditHistorySummary {
  runId: string;
  projectName: string;
  sourceType: AuditResult['sourceType'];
  date: string;
  findingIds: string[];
  total: number;
  d: number;
  p: number;
  i: number;
  e: number;
  coverageScore: number;
  projectSha: string;
}

export interface VirtualFile {
  path: string;
  size: number;
  notFetched?: boolean;
  skipReason?: string;
  read: () => Promise<string>;
}

export interface UserPreferences {
  country: string;
  countryName: string;
  language: string;
  profile: string;
  aiConsent: boolean;
  auditMode?: AuditMode;
}

export const CERTAINTY_LABEL: Record<Certainty, string> = {
  D: 'Démontré',
  P: 'Probable',
  I: 'Inconnu',
  E: 'Écarté',
};

export const SEVERITY_RANK: Record<Severity, number> = {
  Critique: 0,
  Élevée: 1,
  Moyenne: 2,
  Faible: 3,
  Informatif: 4,
};

export const TRIAGE_STATUSES: TriageStatus[] = [
  'À corriger',
  'En cours',
  'Résolu',
  'Faux positif',
];
