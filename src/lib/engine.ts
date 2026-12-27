import type {
  AuditHistorySummary,
  AuditMode,
  AuditResult,
  Finding,
  VirtualFile,
} from '../types/audit';
import { sha256 } from './agents/codeUtils';
import {
  AuditCancelledError,
  runMultiAgentOrchestrator,
  type OrchestratorCallbacks,
} from './agents/orchestrator';
import { AGENT_INDEX_BY_ID } from './agents/registry';
import { buildCoverage, computeAttackChains } from './agents/synthesisAgent';

export { sha256, buildCoverage, computeAttackChains, AuditCancelledError };

const HISTORY_KEY = 'ra-history-v2';
const LAST_AUDIT_KEY = 'ra-last-audit-v1';

export function saveLastAudit(audit: AuditResult): void {
  try {
    // Strip overly large raw logs if approaching quota
    const serialized = JSON.stringify(audit);
    if (serialized.length <= 3_500_000) {
      localStorage.setItem(LAST_AUDIT_KEY, serialized);
    } else {
      const compact: AuditResult = {
        ...audit,
        logs: audit.logs.slice(-200),
        agentLogs: audit.agentLogs.map((arr) => arr.slice(-40)),
      };
      localStorage.setItem(LAST_AUDIT_KEY, JSON.stringify(compact));
    }
  } catch {
    // Ignore storage quota errors cleanly
  }
}

export function loadLastAudit(): AuditResult | null {
  try {
    const raw = localStorage.getItem(LAST_AUDIT_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AuditResult;
    if (!parsed || typeof parsed !== 'object' || !parsed.runId || !Array.isArray(parsed.findings)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function loadAuditHistory(): AuditHistorySummary[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveAuditHistory(summary: AuditHistorySummary): void {
  try {
    const current = loadAuditHistory();
    const updated = [summary, ...current.filter((h) => h.runId !== summary.runId)].slice(0, 30);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage quota errors
  }
}

export function deleteAuditHistoryItem(runId: string): void {
  try {
    const current = loadAuditHistory().filter((h) => h.runId !== runId);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(current));
  } catch {
    // Ignore
  }
}

export interface RunAuditCallbacks {
  onProgress: (pct: number, activeAgent: number, activeAgentIndices?: number[]) => void;
  onLog: OrchestratorCallbacks['onLog'];
  onUnderstanding?: OrchestratorCallbacks['onUnderstanding'];
  onMissionUpdate?: OrchestratorCallbacks['onMissionUpdate'];
  onVerificationUpdate?: OrchestratorCallbacks['onVerificationUpdate'];
  onConflictUpdate?: OrchestratorCallbacks['onConflictUpdate'];
  onPlanApprovalRequired?: OrchestratorCallbacks['onPlanApprovalRequired'];
}

export async function runAuditPipeline(params: {
  projectName: string;
  sourceType: AuditResult['sourceType'];
  virtualFiles: VirtualFile[];
  aiConsent: boolean;
  auditMode?: AuditMode;
  commitSha?: string;
  callbacks: RunAuditCallbacks;
}): Promise<AuditResult> {
  const prevHistory = loadAuditHistory().find((h) => h.projectName === params.projectName);

  const result = await runMultiAgentOrchestrator({
    projectName: params.projectName,
    sourceType: params.sourceType,
    virtualFiles: params.virtualFiles,
    aiConsent: params.aiConsent,
    auditMode: params.auditMode || 'hybrid',
    commitSha: params.commitSha,
    prevHistory: prevHistory
      ? { findingIds: prevHistory.findingIds, date: prevHistory.date }
      : undefined,
    callbacks: {
      onProgress: (pct, activeAgents) => {
        const indices = activeAgents.map((id) => AGENT_INDEX_BY_ID[id]);
        const primary = pct >= 100 ? 6 : indices.length > 0 ? indices[0] : 0;
        params.callbacks.onProgress(pct, primary, indices);
      },
      onLog: params.callbacks.onLog,
      onUnderstanding: params.callbacks.onUnderstanding,
      onMissionUpdate: params.callbacks.onMissionUpdate,
      onVerificationUpdate: params.callbacks.onVerificationUpdate,
      onConflictUpdate: params.callbacks.onConflictUpdate,
      onPlanApprovalRequired: params.callbacks.onPlanApprovalRequired,
    },
  });

  const count = (q: 'D' | 'P' | 'I' | 'E') => result.findings.filter((f) => f.q === q).length;
  saveAuditHistory({
    runId: result.runId,
    projectName: result.projectName,
    sourceType: result.sourceType,
    date: result.date,
    findingIds: result.findings.map((f) => f.id),
    total: result.findings.length,
    d: count('D'),
    p: count('P'),
    i: count('I'),
    e: count('E'),
    coverageScore: result.coverageScore,
    projectSha: result.projectSha,
  });
  saveLastAudit(result);

  return result;
}

export function buildSarif(audit: AuditResult): string {
  const ruleMap = new Map<
    string,
    { id: string; shortDescription: { text: string }; help: { text: string } }
  >();
  for (const x of audit.findings) {
    const id = x.cwe !== '—' ? x.cwe : x.ruleId || x.ref;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: x.t },
        help: { text: x.r },
      });
    }
  }

  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'ROAM’S AUDIT',
            version: '2.0',
            rules: [...ruleMap.values()],
          },
        },
        results: audit.findings.map((x) => ({
          ruleId: x.cwe !== '—' ? x.cwe : x.ruleId || x.ref,
          level:
            x.q === 'E'
              ? 'none'
              : x.s === 'Critique' || x.s === 'Élevée'
                ? 'error'
                : x.s === 'Moyenne'
                  ? 'warning'
                  : 'note',
          message: { text: `[${x.q}] ${x.p}` },
          locations:
            x.f && x.f !== '—'
              ? [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: x.f },
                      region: { startLine: x.l || 1 },
                    },
                  },
                ]
              : [],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function buildMarkdownFinding(x: Finding): string {
  return [
    `## ${x.ref} — ${x.t}`,
    `- Gravité : ${x.s}`,
    `- Certitude : ${x.q === 'D' ? 'Démontré' : x.q === 'P' ? 'Probable' : x.q === 'I' ? 'Inconnu' : 'Écarté'}`,
    `- Fichier : ${x.f}${x.l ? `:${x.l}` : ''}`,
    `- Références : ${x.cwe} · ${x.ow}${x.cv ? ` · CVSS ${x.cv}` : ''}`,
    `- Agent : ${x.ag}`,
    '',
    `**Preuve** : ${x.p}`,
    x.ec ? `\n**Justification de l’écart** : ${x.ec}` : '',
    '',
    `**Conséquences possibles** : ${x.cs}`,
    `**Recommandation** : ${x.r}`,
    `**Procédure de vérification** : ${x.v}`,
  ]
    .filter(Boolean)
    .join('\n');
}

export function downloadTextFile(filename: string, content: string, mime = 'application/json') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
