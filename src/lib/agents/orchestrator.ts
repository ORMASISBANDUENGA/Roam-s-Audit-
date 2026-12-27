import type {
  AgentId,
  AuditMode,
  AuditPlanItem,
  AuditResult,
  ProjectFacts,
  VerificationRequest,
  VerificationResolution,
  VirtualFile,
} from '../../types/audit';
import {
  AuditBlackboard,
  type AgentEnvelope,
  type BlackboardCallbacks,
} from './blackboard';
import { fnvHash, sha256 } from './codeUtils';
import {
  resolveExplorationVerification,
  runExplorationAgent,
} from './explorationAgent';
import {
  resolveArchitectureVerification,
  runArchitectureAgent,
} from './architectureAgent';
import {
  resolveSecurityVerification,
  runSecurityAgent,
} from './securityAgent';
import { runQualityAgent } from './qualityAgent';
import { resolveTestsVerification, runTestsAgent } from './testsAgent';
import { runSynthesisAgent } from './synthesisAgent';
import { AGENT_BY_ID } from './registry';

export interface PlanApprovalPayload {
  planItems: AuditPlanItem[];
  missingInfo: string[];
  explanation: string;
  facts: ProjectFacts;
}

export interface OrchestratorCallbacks extends BlackboardCallbacks {
  onPlanApprovalRequired?: (
    payload: PlanApprovalPayload,
  ) => Promise<{ approved: boolean; selectedIds: string[] }>;
}

export class AuditCancelledError extends Error {
  constructor() {
    super('Analyse annulée par l’utilisateur lors de la validation du plan.');
    this.name = 'AuditCancelledError';
  }
}

function dispatchVerification(
  bb: AuditBlackboard,
  req: VerificationRequest,
): VerificationResolution {
  switch (req.toAgent) {
    case 'exploration':
      return resolveExplorationVerification(bb, req);
    case 'architecture':
      return resolveArchitectureVerification(bb, req);
    case 'security':
      return resolveSecurityVerification(bb, req);
    case 'tests':
      return resolveTestsVerification(bb, req);
    default:
      return {
        requestId: req.id,
        fromAgent: req.fromAgent,
        toAgent: req.toAgent,
        targetFile: req.targetFile,
        kind: req.kind,
        outcome: 'INCONCLUSIVE',
        summary: `L’agent ${req.toAgent} ne prend pas encore en charge ce type de vérification.`,
        evidenceNote: 'Aucune exécution effectuée.',
        durationMs: 0,
      };
  }
}

/**
 * Real Dynamic DAG Multi-Agent Orchestrator.
 * - Stage 1: Exploration & Inventory
 * - Stage 2: Architecture, Dependencies (OSV.dev), Understanding & Dynamic Plan
 * - Optional Hybrid Gate: user inspects/toggles missions before deep investigations
 * - Stage 3: True parallel execution (Promise.all) of enabled Agents 3, 4, 5
 * - Stage 4: Real cross-agent verification dispatch & resolution
 * - Stage 5: Synthesis, fingerprint deduplication, conflict arbitration & SHA-256 evidences
 */
export async function runMultiAgentOrchestrator(params: {
  projectName: string;
  sourceType: AuditResult['sourceType'];
  virtualFiles: VirtualFile[];
  aiConsent: boolean;
  auditMode: AuditMode;
  prevHistory?: { findingIds: string[]; date: string };
  callbacks?: OrchestratorCallbacks;
}): Promise<AuditResult> {
  const nowIso = new Date().toISOString();
  const runId = fnvHash(`${params.projectName}-${nowIso}`).slice(0, 6).toUpperCase();

  const bb = new AuditBlackboard({
    runId,
    projectName: params.projectName,
    sourceType: params.sourceType,
    virtualFiles: params.virtualFiles,
    aiConsent: params.aiConsent,
    auditMode: params.auditMode,
    callbacks: params.callbacks,
  });

  // Helper to run an agent wrapped in real mission tracking
  const executeMission = async (
    missionId: string,
    agentId: AgentId,
    title: string,
    reason: string,
    stage: number,
    dependsOn: AgentId[],
    runner: () => Promise<AgentEnvelope>,
  ): Promise<AgentEnvelope> => {
    bb.addMission({
      id: missionId,
      agentId,
      title,
      reason,
      stage,
      dependsOn,
      status: 'running',
    });
    bb.markAgentActive(agentId, true);
    try {
      const env = await runner();
      bb.updateMission(missionId, {
        status: 'completed',
        durationMs: env.durationMs,
        findingsProduced: env.findingsCount,
        summary: env.factsSummary,
      });
      return env;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Erreur inattendue';
      bb.updateMission(missionId, { status: 'failed', summary: msg });
      bb.emit(agentId, 'e', `Échec de mission (${title}) : ${msg}`);
      throw err;
    } finally {
      bb.markAgentActive(agentId, false);
    }
  };

  // === STAGE 1: Exploration & inventory ===
  bb.setProgress(10);
  await executeMission(
    'm-exploration',
    'exploration',
    'Exploration & inventaire initial',
    'Cartographier les fichiers, technologies, configurations sensibles et empreintes SHA-256.',
    1,
    [],
    () => runExplorationAgent(bb),
  );

  // === STAGE 2: Architecture, dependencies, understanding & dynamic plan ===
  bb.setProgress(28);
  await executeMission(
    'm-architecture',
    'architecture',
    'Architecture, dépendances & plan d’investigation',
    'Résoudre le graphe d’imports, interroger OSV.dev et adapter les missions suivantes.',
    2,
    ['exploration'],
    () => runArchitectureAgent(bb),
  );

  // === HYBRID GATE: optional user approval of the generated plan ===
  let selectedPlanIds = bb.planItems.map((p) => p.id);
  if (params.auditMode === 'hybrid' && params.callbacks?.onPlanApprovalRequired) {
    bb.emit(
      'architecture',
      't',
      'Mode hybride contrôlé : en attente de validation du plan d’investigation par l’utilisateur…',
    );
    const decision = await params.callbacks.onPlanApprovalRequired({
      planItems: bb.planItems,
      missingInfo: bb.missingInfo,
      explanation: bb.explanation,
      facts: bb.facts,
    });
    if (!decision.approved) {
      bb.emit('architecture', 'w', 'Audit interrompu par l’utilisateur avant les investigations approfondies.');
      throw new AuditCancelledError();
    }
    selectedPlanIds = decision.selectedIds;
    bb.planItems = bb.planItems.map((item) => ({
      ...item,
      enabled: item.required || selectedPlanIds.includes(item.id),
    }));
    const skippedCount = bb.planItems.filter((p) => !p.enabled).length;
    bb.emit(
      'architecture',
      'o',
      `Plan validé par l’utilisateur (${bb.planItems.filter((p) => p.enabled).length} mission(s) active(s)${skippedCount ? `, ${skippedCount} écartée(s)` : ''}).`,
    );
  }

  const isEnabled = (planId: string) =>
    bb.planItems.find((p) => p.id === planId)?.enabled !== false;

  // === STAGE 3: Parallel execution of Agents 3, 4 and 5 ===
  const parallelSpecs: Array<{
    planId: string;
    missionId: string;
    agentId: AgentId;
    title: string;
    reason: string;
    run: () => Promise<AgentEnvelope>;
  }> = [
    {
      planId: 'plan-security',
      missionId: 'm-security',
      agentId: 'security',
      title: 'Sécurité statique & secrets',
      reason: bb.planItems.find((p) => p.id === 'plan-security')?.reason || '',
      run: () => runSecurityAgent(bb),
    },
    {
      planId: 'plan-quality',
      missionId: 'm-quality',
      agentId: 'quality',
      title: 'Diagnostic & qualité',
      reason: bb.planItems.find((p) => p.id === 'plan-quality')?.reason || '',
      run: () => runQualityAgent(bb),
    },
    {
      planId: 'plan-tests',
      missionId: 'm-tests',
      agentId: 'tests',
      title: 'Tests fonctionnels & README',
      reason: bb.planItems.find((p) => p.id === 'plan-tests')?.reason || '',
      run: () => runTestsAgent(bb),
    },
  ];

  const activeSpecs = parallelSpecs.filter((s) => isEnabled(s.planId));
  for (const s of parallelSpecs) {
    if (!isEnabled(s.planId)) {
      bb.addMission({
        id: s.missionId,
        agentId: s.agentId,
        title: s.title,
        reason: s.reason,
        stage: 3,
        dependsOn: ['architecture'],
        status: 'skipped',
        summary: 'Mission désactivée lors de la validation du plan.',
      });
      bb.emit(s.agentId, 'w', `Mission ignorée par choix utilisateur : ${s.title}.`);
    }
  }

  if (activeSpecs.length > 0) {
    bb.setProgress(48);
    bb.emit(
      'architecture',
      't',
      `Exécution parallèle de ${activeSpecs.length} agent(s) : ${activeSpecs.map((s) => AGENT_BY_ID[s.agentId].shortName).join(', ')}…`,
    );
    await Promise.all(
      activeSpecs.map((s) =>
        executeMission(s.missionId, s.agentId, s.title, s.reason, 3, ['architecture'], s.run),
      ),
    );
  }

  // === STAGE 4: Real cross-agent verification round ===
  bb.setProgress(78);
  const requests = [...bb.verificationRequests];
  if (requests.length > 0) {
    bb.emit(
      'synthesis',
      't',
      `Traitement de ${requests.length} demande(s) de vérification croisée inter-agents…`,
    );
    const verMissionId = 'm-verifications';
    bb.addMission({
      id: verMissionId,
      agentId: 'synthesis',
      title: 'Vérifications croisées inter-agents',
      reason: `${requests.length} demande(s) transmise(s) entre agents avant la synthèse.`,
      stage: 4,
      dependsOn: activeSpecs.map((s) => s.agentId),
      status: 'running',
    });

    const tVer = performance.now();
    for (const req of requests) {
      // Only dispatch if target agent wasn't disabled (or handle gracefully with MISSING_DATA)
      if (req.toAgent === 'tests' && !isEnabled('plan-tests')) {
        bb.recordVerificationResolution({
          requestId: req.id,
          fromAgent: req.fromAgent,
          toAgent: req.toAgent,
          targetFile: req.targetFile,
          kind: req.kind,
          outcome: 'MISSING_DATA',
          summary: 'Agent Tests désactivé par l’utilisateur : vérification non effectuée.',
          evidenceNote: 'Mission tests exclue du plan validé.',
          durationMs: 0,
        });
        continue;
      }
      const resolution = dispatchVerification(bb, req);
      bb.recordVerificationResolution(resolution);
      const level = resolution.outcome === 'CONTRADICTED' ? 'o' : resolution.outcome === 'CONFIRMED' ? 'w' : 't';
      bb.emit(
        resolution.toAgent,
        level,
        `[${AGENT_BY_ID[resolution.fromAgent].code} → ${AGENT_BY_ID[resolution.toAgent].code}] ${resolution.summary}`,
      );
    }

    bb.updateMission(verMissionId, {
      status: 'completed',
      durationMs: Math.round(performance.now() - tVer),
      summary: `${bb.verificationResolutions.length} vérification(s) résolue(s)`,
    });
  }

  // === STAGE 5: Synthesis, deduplication, conflict arbitration & SHA-256 ===
  bb.setProgress(92);
  await executeMission(
    'm-synthesis',
    'synthesis',
    'Synthèse, arbitrage & preuves SHA-256',
    'Fusionner les doublons, arbitrer les contradictions et produire le rapport traçable.',
    5,
    ['exploration', 'architecture', ...activeSpecs.map((s) => s.agentId)],
    () => runSynthesisAgent(bb),
  );

  const projectSha = await sha256(
    bb.readableFiles
      .slice(0, 120)
      .map((f) => `${f.path}\n${bb.fileContents[f.path]}`)
      .join('\0'),
  );

  bb.setProgress(100);

  return {
    runId,
    projectName: bb.projectName,
    sourceType: bb.sourceType,
    date: nowIso,
    projectSha,
    engineMeta: `Orchestrateur DAG (6 agents, ${bb.missions.filter((m) => m.status === 'completed').length} mission(s) exécutée(s), ${bb.verificationResolutions.length} vérification(s) croisée(s), ${bb.conflicts.length} arbitrage(s)) · OSV.dev : ${bb.osvOk ? `${bb.osvQueried} paquet(s)` : 'indisponible'}`,
    filesTotal: bb.allFiles.length,
    filesRead: bb.readableFiles.length,
    filesSkipped: bb.skippedCount,
    osvQueried: bb.osvQueried,
    osvOk: bb.osvOk,
    osvError: bb.osvError,
    facts: bb.facts,
    findings: bb.finalFindings,
    explanation: bb.explanation,
    explanationSource: bb.explanationSource,
    explanationError: bb.explanationError,
    plan: bb.planLabels,
    auditMode: bb.auditMode,
    missions: bb.missions,
    verifications: bb.verificationResolutions,
    conflicts: bb.conflicts,
    proposedTests: bb.proposedTests,
    missingInfo: bb.missingInfo,
    coverage: bb.coverage,
    coverageScore: bb.coverageScore,
    logs: bb.logs,
    agentLogs: bb.agentLogs,
    prevIds: params.prevHistory?.findingIds,
    prevDate: params.prevHistory?.date,
  };
}
