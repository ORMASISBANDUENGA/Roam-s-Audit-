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

const MAX_VERIFICATION_ROUNDS = 2;

function computeVerificationKey(req: Pick<VerificationRequest, 'kind' | 'toAgent' | 'targetFile' | 'targetLine'>): string {
  return `${req.kind}|${req.toAgent}|${req.targetFile}|${req.targetLine || 0}`;
}

/**
 * Real Dynamic DAG Multi-Agent Orchestrator.
 * - Executes ready agents dynamically according to AGENT_REGISTRY `dependsOn` graph
 * - Optional Hybrid Gate right after Architecture completes (before deep investigations)
 * - Uses Promise.allSettled so one failing parallel agent preserves other agents' results
 * - Runs a bounded 2-round cross-agent verification loop with generalized MISSING_DATA handling
 * - Computes canonical projectSha across ALL readable files (sorted by path)
 */
export async function runMultiAgentOrchestrator(params: {
  projectName: string;
  sourceType: AuditResult['sourceType'];
  virtualFiles: VirtualFile[];
  aiConsent: boolean;
  auditMode: AuditMode;
  commitSha?: string;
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
  bb.commitSha = params.commitSha;

  const runnerByAgent: Record<AgentId, () => Promise<AgentEnvelope>> = {
    exploration: () => runExplorationAgent(bb),
    architecture: () => runArchitectureAgent(bb),
    security: () => runSecurityAgent(bb),
    quality: () => runQualityAgent(bb),
    tests: () => runTestsAgent(bb),
    synthesis: () => runSynthesisAgent(bb),
  };

  const titleByAgent: Record<AgentId, string> = {
    exploration: 'Exploration & inventaire initial',
    architecture: 'Architecture, dépendances & plan d’investigation',
    security: 'Sécurité statique & secrets',
    quality: 'Diagnostic & qualité',
    tests: 'Tests fonctionnels & README',
    synthesis: 'Synthèse, arbitrage & preuves SHA-256',
  };

  const executeMission = async (
    agentId: AgentId,
    stage: number,
    reason: string,
    dependsOn: AgentId[],
  ): Promise<AgentEnvelope | null> => {
    const missionId = `m-${agentId}`;
    bb.addMission({
      id: missionId,
      agentId,
      title: titleByAgent[agentId],
      reason,
      stage,
      dependsOn,
      status: 'running',
    });
    bb.markAgentActive(agentId, true);
    try {
      const env = await runnerByAgent[agentId]();
      bb.updateMission(missionId, {
        status: 'completed',
        durationMs: env.durationMs,
        findingsProduced: env.findingsCount,
        summary: env.factsSummary,
      });
      return env;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Erreur inattendue';
      bb.failedAgents.add(agentId);
      bb.updateMission(missionId, { status: 'failed', summary: msg });
      bb.addCoverageNote(`Échec partiel de l’agent ${AGENT_BY_ID[agentId].shortName} : ${msg}`);
      bb.emit(agentId, 'e', `Échec de mission (${titleByAgent[agentId]}) : ${msg}`);
      return null;
    } finally {
      bb.markAgentActive(agentId, false);
    }
  };

  // Helper to run cross-agent verification loop (strictly bounded to MAX_VERIFICATION_ROUNDS)
  const runVerificationLoop = (activeDeps: AgentId[]) => {
    if (bb.verificationRequests.length === 0) return;

    const verMissionId = 'm-verifications';
    bb.addMission({
      id: verMissionId,
      agentId: 'synthesis',
      title: 'Vérifications croisées inter-agents',
      reason: `Traitement borné (max ${MAX_VERIFICATION_ROUNDS} tours) des demandes inter-agents.`,
      stage: 4,
      dependsOn: activeDeps,
      status: 'running',
    });

    const tVer = performance.now();
    const seenKeys = new Set<string>();
    const pending: VerificationRequest[] = [];
    for (const req of bb.verificationRequests) {
      const r: VerificationRequest = { ...req, round: req.round ?? 1 };
      const k = computeVerificationKey(r);
      if (!seenKeys.has(k)) {
        seenKeys.add(k);
        pending.push(r);
      }
    }

    bb.emit(
      'synthesis',
      't',
      `Traitement de ${pending.length} demande(s) de vérification croisée inter-agents…`,
    );

    let cursor = 0;
    while (cursor < pending.length) {
      const req = pending[cursor++];
      const round = req.round ?? 1;

      if (bb.disabledAgents.has(req.toAgent) || bb.failedAgents.has(req.toAgent)) {
        const why = bb.disabledAgents.has(req.toAgent) ? 'désactivé par l’utilisateur' : 'en échec partiel';
        bb.recordVerificationResolution({
          requestId: req.id,
          fromAgent: req.fromAgent,
          toAgent: req.toAgent,
          targetFile: req.targetFile,
          kind: req.kind,
          outcome: 'MISSING_DATA',
          summary: `Agent ${AGENT_BY_ID[req.toAgent].shortName} ${why} : vérification non effectuée.`,
          evidenceNote: `Mission ${req.toAgent} non disponible pour cette vérification.`,
          durationMs: 0,
          round,
        });
        continue;
      }

      const resolution: VerificationResolution = {
        ...dispatchVerification(bb, req),
        round,
      };
      bb.recordVerificationResolution(resolution);
      const level =
        resolution.outcome === 'CONTRADICTED'
          ? 'o'
          : resolution.outcome === 'CONFIRMED'
            ? 'w'
            : 't';
      bb.emit(
        resolution.toAgent,
        level,
        `[T${round} ${AGENT_BY_ID[resolution.fromAgent].code} → ${AGENT_BY_ID[resolution.toAgent].code}] ${resolution.summary}`,
      );

      // Bounded round-2 follow-up: if Architecture spotted an upstream guard file for S9,
      // request Functional Tests to check whether that guard file itself has tests!
      if (
        round < MAX_VERIFICATION_ROUNDS &&
        req.kind === 'CHECK_UPSTREAM_AUTH' &&
        resolution.outcome === 'CONTRADICTED'
      ) {
        const guards = bb.upstreamGuards.get(req.targetFile) || [];
        if (guards.length > 0) {
          const guardFile = guards[0].guardFile;
          const followUp: Omit<VerificationRequest, 'id'> = {
            fromAgent: 'architecture',
            toAgent: 'tests',
            kind: 'CHECK_TEST_COVERAGE',
            targetFile: guardFile,
            targetLine: 1,
            findingId: req.findingId,
            question: `Le middleware d’accès monté dans ${guardFile} (protégeant ${req.targetFile}) est-il couvert par un test automatisé ?`,
            round: round + 1,
          };
          const fk = computeVerificationKey(followUp);
          if (!seenKeys.has(fk)) {
            seenKeys.add(fk);
            const saved = bb.addVerificationRequest(followUp);
            pending.push(saved);
          }
        }
      }
    }

    bb.updateMission(verMissionId, {
      status: 'completed',
      durationMs: Math.round(performance.now() - tVer),
      summary: `${bb.verificationResolutions.length} vérification(s) résolue(s)`,
    });
  };

  // === DYNAMIC DEPENDENCY-DRIVEN DAG SCHEDULER ===
  const terminal = new Set<AgentId>();
  const nonSynthesisIds: AgentId[] = [
    'exploration',
    'architecture',
    'security',
    'quality',
    'tests',
  ];
  let stageCounter = 0;

  while (nonSynthesisIds.some((id) => !terminal.has(id))) {
    const ready = nonSynthesisIds.filter((id) => {
      if (terminal.has(id)) return false;
      const deps = AGENT_BY_ID[id].dependsOn;
      return deps.every((d) => terminal.has(d));
    });

    if (ready.length === 0) {
      // Defensive cycle breaker
      break;
    }

    stageCounter += 1;
    const runnable: AgentId[] = [];
    for (const id of ready) {
      if (bb.disabledAgents.has(id)) {
        terminal.add(id);
        bb.addMission({
          id: `m-${id}`,
          agentId: id,
          title: titleByAgent[id],
          reason: bb.planItems.find((p) => p.agentId === id)?.reason || '',
          stage: stageCounter,
          dependsOn: [...AGENT_BY_ID[id].dependsOn],
          status: 'skipped',
          summary: 'Mission désactivée lors de la validation du plan.',
        });
        bb.emit(id, 'w', `Mission ignorée par choix utilisateur : ${titleByAgent[id]}.`);
      } else {
        runnable.push(id);
      }
    }

    if (runnable.length > 0) {
      if (runnable.includes('exploration')) bb.setProgress(10);
      else if (runnable.includes('architecture')) bb.setProgress(28);
      else bb.setProgress(48);

      if (runnable.length > 1) {
        bb.emit(
          'architecture',
          't',
          `Exécution parallèle (DAG) de ${runnable.length} agent(s) : ${runnable.map((id) => AGENT_BY_ID[id].shortName).join(', ')}…`,
        );
      }

      // Promise.allSettled isolates failures so remaining parallel agents complete normally
      await Promise.allSettled(
        runnable.map((id) => {
          const reason =
            bb.planItems.find((p) => p.agentId === id)?.reason || AGENT_BY_ID[id].mission;
          return executeMission(id, stageCounter, reason, [...AGENT_BY_ID[id].dependsOn]);
        }),
      );
      runnable.forEach((id) => terminal.add(id));

      // Hybrid validation gate right after Architecture completes
      if (
        runnable.includes('architecture') &&
        params.auditMode === 'hybrid' &&
        params.callbacks?.onPlanApprovalRequired
      ) {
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
          bb.emit(
            'architecture',
            'w',
            'Audit interrompu par l’utilisateur avant les investigations approfondies.',
          );
          throw new AuditCancelledError();
        }
        bb.planItems = bb.planItems.map((item) => ({
          ...item,
          enabled: item.required || decision.selectedIds.includes(item.id),
        }));
        for (const item of bb.planItems) {
          if (!item.enabled && !item.required) {
            bb.disabledAgents.add(item.agentId);
          }
        }
        const activeCount = bb.planItems.filter((p) => p.enabled).length;
        const skippedCount = bb.planItems.filter((p) => !p.enabled).length;
        bb.emit(
          'architecture',
          'o',
          `Plan validé par l’utilisateur (${activeCount} mission(s) active(s)${skippedCount ? `, ${skippedCount} écartée(s)` : ''}).`,
        );
      }
    }
  }

  // === STAGE 4: Bounded cross-agent verification loop ===
  bb.setProgress(78);
  const completedAnalysisAgents = (['security', 'quality', 'tests'] as AgentId[]).filter(
    (id) => !bb.disabledAgents.has(id) && !bb.failedAgents.has(id),
  );
  runVerificationLoop(completedAnalysisAgents);

  // === STAGE 5: Synthesis, deduplication, conflict arbitration & SHA-256 ===
  bb.setProgress(92);
  await executeMission(
    'synthesis',
    stageCounter + 1,
    'Fusionner les doublons, arbitrer les contradictions et produire le rapport traçable.',
    ['exploration', 'architecture', ...completedAnalysisAgents],
  );

  // Canonical SHA-256 over ALL included readable files (sorted by path — no truncation!)
  const sortedPaths = bb.readableFiles.map((f) => f.path).sort((a, b) => a.localeCompare(b));
  const projectSha = await sha256(
    sortedPaths
      .map((p) => `${p}:${bb.fileHashes[p] || ''}`)
      .join('\n'),
  );

  const excludedParts: string[] = [];
  if (bb.notFetchedCount > 0) excludedParts.push(`${bb.notFetchedCount} non téléchargé(s)`);
  if (bb.oversizedCount > 0) excludedParts.push(`${bb.oversizedCount} > 300 Ko`);
  const otherSkipped = Math.max(0, bb.skippedCount - bb.notFetchedCount - bb.oversizedCount);
  if (otherSkipped > 0) excludedParts.push(`${otherSkipped} binaire(s)/ignoré(s)`);

  bb.setProgress(100);

  return {
    runId,
    projectName: bb.projectName,
    sourceType: bb.sourceType,
    date: nowIso,
    projectSha,
    commitSha: bb.commitSha,
    engineMeta: `Orchestrateur DAG (6 agents, ${bb.missions.filter((m) => m.status === 'completed').length} mission(s) exécutée(s), ${bb.verificationResolutions.length} vérification(s) croisée(s), ${bb.conflicts.length} note(s)/arbitrage(s)) · OSV.dev : ${bb.osvOk ? `${bb.osvQueried} paquet(s)` : 'indisponible'}`,
    filesTotal: bb.allFiles.length,
    filesRead: bb.readableFiles.length,
    filesSkipped: bb.skippedCount,
    notFetchedCount: bb.notFetchedCount,
    sourceExcludedSummary: excludedParts.length ? excludedParts.join(', ') : undefined,
    manifestsCount: bb.facts.manifests?.length || 0,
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
