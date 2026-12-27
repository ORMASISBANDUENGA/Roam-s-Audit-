import type {
  AgentId,
  AgentMission,
  AuditLogEntry,
  AuditMode,
  AuditPlanItem,
  AuditResult,
  ConflictRecord,
  CoverageItem,
  Finding,
  ImportCycle,
  ProjectFacts,
  ProposedTestCase,
  VerificationRequest,
  VerificationResolution,
  VirtualFile,
} from '../../types/audit';
import { AGENT_INDEX_BY_ID, AGENT_REGISTRY } from './registry';

export interface AgentEnvelope {
  agentId: AgentId;
  status: 'succeeded' | 'partial' | 'skipped' | 'failed';
  durationMs: number;
  factsSummary: string;
  findingsCount: number;
  hypotheses: string[];
  coverageNotes: string[];
  verificationRequestsEmitted: number;
}

export interface UpstreamGuardInfo {
  filePath: string;
  guardedBy: string;
  guardFile: string;
  mountPath: string;
}

export interface TestIndexEntry {
  filePath: string;
  importedTargets: string[];
  normalizedText: string;
}

export interface BlackboardCallbacks {
  onProgress?: (pct: number, activeAgents: AgentId[]) => void;
  onLog?: (entry: AuditLogEntry) => void;
  onMissionUpdate?: (missions: AgentMission[]) => void;
  onVerificationUpdate?: (resolutions: VerificationResolution[]) => void;
  onConflictUpdate?: (conflicts: ConflictRecord[]) => void;
  onUnderstanding?: (
    facts: ProjectFacts,
    plan: string[],
    explanation: string,
    planItems: AuditPlanItem[],
    missingInfo: string[],
  ) => void;
}

/**
 * Shared Blackboard coordinating facts, artifacts, missions, cross-agent verification requests,
 * conflicts, and evidence across the 6 specialized agents.
 */
export class AuditBlackboard {
  readonly runId: string;
  readonly projectName: string;
  readonly sourceType: AuditResult['sourceType'];
  readonly auditMode: AuditMode;
  readonly aiConsent: boolean;
  readonly t0: number;

  // Source inventory
  readonly virtualFiles: VirtualFile[];
  allFiles: VirtualFile[] = [];
  readableFiles: VirtualFile[] = [];
  knownPaths: Set<string> = new Set();
  fileContents: Record<string, string> = {};
  strippedContents: Record<string, string> = {};
  fileHashes: Record<string, string> = {};
  oversizedCount = 0;
  skippedCount = 0;
  notFetchedCount = 0;
  commitSha?: string;
  envFiles: VirtualFile[] = [];
  hasGitignore = false;
  hasLockfile = false;

  // Architecture & SCA facts
  facts: ProjectFacts = {
    fichiers: 0,
    langages: {},
    deps: {},
    pyDeps: [],
    pile: [],
    scripts: {},
    entrees: [],
    edges: [],
    resolvedEdges: [],
    importCycles: [],
    allRoutes: [],
    routes: [],
    variables_env: [],
    appels_externes: [],
    tables: [],
    modules_centraux: [],
    readme: '',
    modules: [],
    hasDeployConfig: false,
    hasDbSchema: false,
    hasPkgJson: false,
  };
  resolvedEdges: Array<[string, string]> = [];
  importCycles: ImportCycle[] = [];
  importersByTarget: Map<string, string[]> = new Map();
  upstreamGuards: Map<string, UpstreamGuardInfo[]> = new Map();
  osvQueried = 0;
  osvOk = false;
  osvError?: string;
  osvRangeCount = 0;

  // Understanding & dynamic plan
  explanation = '';
  explanationSource: 'ai' | 'local' = 'local';
  explanationError?: string;
  planItems: AuditPlanItem[] = [];
  planLabels: string[] = [];
  missingInfo: string[] = [];

  // Test inventory index (built by Agent 5 for real cross-agent verification)
  testIndex: TestIndexEntry[] = [];

  // Orchestration artifacts
  missions: AgentMission[] = [];
  envelopes: Partial<Record<AgentId, AgentEnvelope>> = {};
  rawFindings: Finding[] = [];
  finalFindings: Finding[] = [];
  verificationRequests: VerificationRequest[] = [];
  verificationResolutions: VerificationResolution[] = [];
  conflicts: ConflictRecord[] = [];
  proposedTests: ProposedTestCase[] = [];
  coverageNotes: string[] = [];
  coverage: CoverageItem[] = [];
  coverageScore = 0;
  activeAgents: Set<AgentId> = new Set();
  disabledAgents: Set<AgentId> = new Set();
  failedAgents: Set<AgentId> = new Set();

  // Logs
  logs: AuditLogEntry[] = [];
  agentLogs: Array<Array<{ level: 't' | 'o' | 'w' | 'e'; message: string }>> =
    AGENT_REGISTRY.map(() => []);

  private readonly callbacks: BlackboardCallbacks;
  private reqCounter = 0;
  private conflictCounter = 0;

  constructor(params: {
    runId: string;
    projectName: string;
    sourceType: AuditResult['sourceType'];
    virtualFiles: VirtualFile[];
    aiConsent: boolean;
    auditMode: AuditMode;
    callbacks?: BlackboardCallbacks;
  }) {
    this.runId = params.runId;
    this.projectName = params.projectName;
    this.sourceType = params.sourceType;
    this.virtualFiles = params.virtualFiles;
    this.aiConsent = params.aiConsent;
    this.auditMode = params.auditMode;
    this.callbacks = params.callbacks || {};
    this.t0 = performance.now();
  }

  private formatElapsed(): string {
    const s = Math.max(0, Math.floor((performance.now() - this.t0) / 1000));
    return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
  }

  emit(agentId: AgentId, level: 't' | 'o' | 'w' | 'e', message: string): void {
    const agentIndex = AGENT_INDEX_BY_ID[agentId];
    const entry: AuditLogEntry = {
      level,
      time: this.formatElapsed(),
      message,
      agentIndex,
    };
    this.logs.push(entry);
    this.agentLogs[agentIndex].push({ level, message });
    this.callbacks.onLog?.(entry);
  }

  setProgress(pct: number): void {
    this.callbacks.onProgress?.(pct, [...this.activeAgents]);
  }

  markAgentActive(agentId: AgentId, active: boolean): void {
    if (active) this.activeAgents.add(agentId);
    else this.activeAgents.delete(agentId);
  }

  addMission(mission: AgentMission): void {
    this.missions.push(mission);
    this.callbacks.onMissionUpdate?.([...this.missions]);
  }

  updateMission(id: string, patch: Partial<AgentMission>): void {
    const idx = this.missions.findIndex((m) => m.id === id);
    if (idx === -1) return;
    this.missions[idx] = { ...this.missions[idx], ...patch };
    this.callbacks.onMissionUpdate?.([...this.missions]);
  }

  addMissingInfo(note: string): void {
    if (!this.missingInfo.includes(note)) {
      this.missingInfo.push(note);
    }
  }

  addCoverageNote(note: string): void {
    this.coverageNotes.push(note);
  }

  addFinding(finding: Finding): void {
    this.rawFindings.push(finding);
  }

  addVerificationRequest(req: Omit<VerificationRequest, 'id'>): VerificationRequest {
    this.reqCounter += 1;
    const full: VerificationRequest = {
      id: `VR-${String(this.reqCounter).padStart(3, '0')}`,
      ...req,
    };
    this.verificationRequests.push(full);
    return full;
  }

  recordVerificationResolution(res: VerificationResolution): void {
    this.verificationResolutions.push(res);
    this.callbacks.onVerificationUpdate?.([...this.verificationResolutions]);
  }

  recordConflict(conflict: Omit<ConflictRecord, 'id'>): ConflictRecord {
    this.conflictCounter += 1;
    const full: ConflictRecord = {
      id: `CF-${String(this.conflictCounter).padStart(3, '0')}`,
      ...conflict,
    };
    this.conflicts.push(full);
    this.callbacks.onConflictUpdate?.([...this.conflicts]);
    return full;
  }

  recordEnvelope(env: AgentEnvelope): void {
    this.envelopes[env.agentId] = env;
  }

  getReadOnlyFacts(): Readonly<ProjectFacts> {
    return Object.freeze({
      ...this.facts,
      langages: Object.freeze({ ...this.facts.langages }),
      deps: Object.freeze({ ...this.facts.deps }),
      pyDeps: Object.freeze([...this.facts.pyDeps]),
      pile: Object.freeze([...this.facts.pile]),
      modules: Object.freeze([...this.facts.modules]),
    }) as Readonly<ProjectFacts>;
  }

  getReadOnlyRawFindings(): readonly Readonly<Finding>[] {
    return Object.freeze(this.rawFindings.map((f) => Object.freeze({ ...f })));
  }

  getReadOnlyFileHash(filePath: string): string | undefined {
    return this.fileHashes[filePath];
  }

  getReadOnlyConflicts(): readonly Readonly<ConflictRecord>[] {
    return Object.freeze(this.conflicts.map((c) => Object.freeze({ ...c })));
  }

  notifyUnderstanding(): void {
    this.callbacks.onUnderstanding?.(
      this.facts,
      this.planLabels,
      this.explanation,
      this.planItems,
      this.missingInfo,
    );
  }
}
