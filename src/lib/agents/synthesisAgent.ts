import type {
  AttackChainResult,
  Category,
  Certainty,
  CoverageItem,
  Finding,
  ProjectFacts,
} from '../../types/audit';
import { SEVERITY_RANK } from '../../types/audit';
import { ATTACK_CHAIN_PATTERNS } from '../dossierData';
import type { AgentEnvelope, AuditBlackboard } from './blackboard';
import { fnvHash, shortFileLabel, sha256 } from './codeUtils';
import { CONTRADICTION_VERIFIERS, hasLocalRouterAuthGuard, makeFinding } from './rules';
import { buildProposedTests } from './testsAgent';

export function buildCoverage(params: {
  allCount: number;
  readCount: number;
  hasPkgJson: boolean;
  osvOk: boolean;
  osvQueried: number;
  hasDeployConfig: boolean;
  hasDbSchema: boolean;
  verificationsCount?: number;
  testFilesCount?: number;
  notFetchedCount?: number;
  osvRangeCount?: number;
}): { items: CoverageItem[]; score: number } {
  const effectiveTotal = params.allCount + (params.notFetchedCount || 0);
  const fileRatio = effectiveTotal > 0 ? Math.min(1, params.readCount / effectiveTotal) : 0;
  const items: CoverageItem[] = [
    {
      label: 'Fichiers du projet lus',
      ratio: fileRatio,
      detail: `${params.readCount}/${effectiveTotal} (${Math.round(fileRatio * 100)} %)${params.notFetchedCount ? ` · ${params.notFetchedCount} non téléchargé(s)` : ''}`,
      status: fileRatio >= 0.9 ? 'audited' : fileRatio > 0 ? 'audited' : 'unavailable',
      weight: 3,
    },
    {
      label: 'Analyse statique (règles ROAM S1–S13, Q1–Q6)',
      ratio: params.readCount > 0 ? 1 : 0,
      detail: params.readCount > 0 ? 'Exécutée (heuristiques statiques)' : 'Aucun fichier analysé',
      status: params.readCount > 0 ? 'audited' : 'unavailable',
      weight: 2.5,
    },
    {
      label: 'Base de vulnérabilités OSV.dev (SCA)',
      ratio:
        params.osvOk && params.osvQueried > 0
          ? params.osvRangeCount
            ? 0.75
            : 1
          : params.hasPkgJson
            ? 0.15
            : 0,
      detail:
        params.osvOk && params.osvQueried > 0
          ? `${params.osvQueried} dépendance(s) vérifiée(s)${params.osvRangeCount ? ` (${params.osvRangeCount} plage(s) de versions)` : ''}`
          : params.hasPkgJson
            ? 'Indisponible (service non joignable)'
            : 'Aucun manifeste détecté',
      status:
        params.osvOk && params.osvQueried > 0
          ? 'audited'
          : params.hasPkgJson
            ? 'unavailable'
            : 'unavailable',
      weight: 2,
    },
    {
      label: 'Vérifications croisées inter-agents',
      ratio: params.verificationsCount && params.verificationsCount > 0 ? 1 : 0,
      detail: params.verificationsCount
        ? `${params.verificationsCount} vérification(s) enregistrée(s)`
        : 'Aucune requise sur ce périmètre',
      status: params.verificationsCount && params.verificationsCount > 0 ? 'audited' : 'not_executed',
      weight: 1,
    },
    {
      label: 'Configuration de déploiement',
      ratio: params.hasDeployConfig ? 0.3 : 0,
      detail: params.hasDeployConfig
        ? 'Détectée uniquement (audit infra non exécuté)'
        : 'Non fournie',
      status: params.hasDeployConfig ? 'detected_only' : 'unavailable',
      weight: 0.75,
    },
    {
      label: 'Schéma de base de données',
      ratio: params.hasDbSchema ? 0.3 : 0,
      detail: params.hasDbSchema
        ? 'Détecté uniquement (audit SQL/droits non exécuté)'
        : 'Non fourni',
      status: params.hasDbSchema ? 'detected_only' : 'unavailable',
      weight: 0.75,
    },
    {
      label: 'Exécution des tests automatisés',
      ratio: 0,
      detail: params.testFilesCount
        ? `${params.testFilesCount} fichier(s) détecté(s), non exécuté(s)`
        : 'Non exécutés (pas de sandbox)',
      status: 'not_executed',
      weight: 1.5,
    },
    {
      label: 'Analyse dynamique (DAST)',
      ratio: 0,
      detail: 'Non exécutée (hors périmètre statique)',
      status: 'not_executed',
      weight: 1.5,
    },
  ];
  const totalWeight = items.reduce((acc, item) => acc + (item.weight ?? 1), 0);
  const score =
    totalWeight > 0
      ? Math.round(
          (items.reduce((acc, item) => acc + item.ratio * (item.weight ?? 1), 0) / totalWeight) *
            100,
        )
      : 0;
  return { items, score };
}

/**
 * Structurally grounded attack-chain correlator.
 * Requires a verifiable structural link (same file, same module, direct import edge,
 * or explicitly marked project-wide risk such as global CORS or prompt injection).
 */
export function computeAttackChains(
  findings: Finding[],
  facts?: ProjectFacts,
): AttackChainResult[] {
  const active = findings.filter((f) => f.q !== 'E');
  const results: AttackChainResult[] = [];
  const GLOBAL_RULES = new Set(['S5', 'S11', 'E1', 'S8']);

  const edgeSet = new Set<string>();
  if (facts?.resolvedEdges) {
    for (const [a, b] of facts.resolvedEdges) {
      edgeSet.add(`${a}→${b}`);
      edgeSet.add(`${b}→${a}`);
    }
  } else if (facts?.edges) {
    for (const [a, b] of facts.edges) {
      edgeSet.add(`${a}→${b}`);
      edgeSet.add(`${b}→${a}`);
    }
  }

  const moduleByFile = new Map<string, string>();
  if (facts?.modules) {
    for (const m of facts.modules) {
      for (const fp of m.fichiers) {
        moduleByFile.set(fp, m.nom);
      }
    }
  }

  const checkLink = (
    a: Finding,
    b: Finding,
  ): { ok: boolean; strength: 'direct' | 'module' | 'global'; reason: string } => {
    if (a.f && b.f && a.f !== '—' && a.f === b.f) {
      return {
        ok: true,
        strength: 'direct',
        reason: `Même fichier (${a.f})`,
      };
    }
    if (a.f && b.f && edgeSet.has(`${a.f}→${b.f}`)) {
      return {
        ok: true,
        strength: 'direct',
        reason: `Lien d’import direct (${a.f} ↔ ${b.f})`,
      };
    }
    const shortA = shortFileLabel(a.f);
    const shortB = shortFileLabel(b.f);
    if (shortA && shortB && edgeSet.has(`${shortA}→${shortB}`)) {
      return {
        ok: true,
        strength: 'direct',
        reason: `Lien d’import (${shortA} ↔ ${shortB})`,
      };
    }
    const modA = moduleByFile.get(a.f);
    const modB = moduleByFile.get(b.f);
    if (modA && modB && modA === modB) {
      return {
        ok: true,
        strength: 'module',
        reason: `Même module fonctionnel (« ${modA} »)`,
      };
    }
    // One-hop import link (e.g. route -> service -> db)
    if (facts?.resolvedEdges && a.f && b.f) {
      for (const [x, y] of facts.resolvedEdges) {
        if (x === a.f && edgeSet.has(`${y}→${b.f}`)) {
          return {
            ok: true,
            strength: 'direct',
            reason: `Chaîne d’import à 1 saut (${shortFileLabel(a.f)} → ${shortFileLabel(y)} → ${shortFileLabel(b.f)})`,
          };
        }
      }
    }
    if (GLOBAL_RULES.has(a.ruleId) || GLOBAL_RULES.has(b.ruleId)) {
      return {
        ok: true,
        strength: 'global',
        reason: `Portée transversale (${a.ruleId} / ${b.ruleId} affecte l’ensemble du projet)`,
      };
    }
    return { ok: false, strength: 'global', reason: '' };
  };

  for (const pat of ATTACK_CHAIN_PATTERNS) {
    if (pat.steps.length < 2) continue;
    const step0 = active.filter((f) => pat.steps[0].includes(f.ruleId));
    const step1 = active.filter((f) => pat.steps[1].includes(f.ruleId));
    if (step0.length === 0 || step1.length === 0) continue;

    let best: { a: Finding; b: Finding; strength: 'direct' | 'module' | 'global'; reason: string } | null =
      null;
    const rank = { direct: 0, module: 1, global: 2 };

    for (const a of step0) {
      for (const b of step1) {
        if (a.id === b.id) continue;
        const link = checkLink(a, b);
        if (!link.ok) continue;
        if (!best || rank[link.strength] < rank[best.strength]) {
          best = { a, b, strength: link.strength, reason: link.reason };
        }
      }
    }

    if (best) {
      results.push({
        title: pat.title,
        description: pat.description,
        linkReason: best.reason,
        linkStrength: best.strength,
        chain: [best.a, best.b],
      });
    }
  }

  return results;
}

const CERTAINTY_RANK: Record<Certainty, number> = {
  D: 0,
  P: 1,
  I: 2,
  E: 3,
};

export async function runSynthesisAgent(bb: AuditBlackboard): Promise<AgentEnvelope> {
  const start = performance.now();
  const nowIso = new Date().toISOString();

  bb.emit(
    'synthesis',
    't',
    'Fusion par empreinte canonique, arbitrage des contradictions et hachage SHA-256…',
  );

  // Add honest transparency findings when key axes are missing
  if (!bb.facts.hasDeployConfig) {
    bb.addFinding(
      makeFinding({
        id: 'Y1:deploiement:0',
        ruleId: 'Y1',
        title: 'Chiffrement et configuration de production non déterminés',
        q: 'I',
        s: 'Informatif',
        c: 'Sécurité',
        cwe: 'CWE-311',
        ow: 'A02:2021',
        cv: null,
        agentId: 'synthesis',
        file: '—',
        line: null,
        proof: 'Aucun fichier de déploiement (Dockerfile, CI, Vercel, Fly, Render) n’a été fourni.',
        consequences:
          'Impossible de conclure sur HTTPS, en-têtes de sécurité et isolation en production.',
        recommendation: 'Fournir les fichiers de déploiement pour compléter le périmètre.',
        verification: 'Ajouter la configuration de production et relancer l’audit.',
      }),
    );
  }

  if (!bb.osvOk) {
    bb.addFinding(
      makeFinding({
        id: 'Y2:sca:0',
        ruleId: 'Y2',
        title: 'Base complète de vulnérabilités OSV non consultée',
        q: 'I',
        s: 'Informatif',
        c: 'Dépendances',
        cwe: 'CWE-1104',
        ow: 'A06:2021',
        cv: null,
        agentId: 'synthesis',
        file: '—',
        line: null,
        proof: bb.osvError || 'Aucun manifeste npm/PyPI ou service OSV indisponible.',
        consequences: 'Des CVE connues peuvent ne pas apparaître dans ce rapport.',
        recommendation: 'Exécuter npm audit, pip-audit ou OSV-Scanner en complément.',
        verification: 'Relancer l’analyse lorsque la passerelle OSV.dev est joignable.',
      }),
    );
  }

  // 1. Deduplicate & merge overlapping findings by canonical fingerprint (or exact id)
  const byKey = new Map<string, Finding>();
  const deduped: Finding[] = [];
  let mergedCount = 0;

  for (const item of bb.rawFindings) {
    const key =
      item.l && item.f !== '—' && item.cwe !== '—' && item.fingerprint
        ? item.fingerprint
        : item.id;

    const existing = byKey.get(key);
    if (!existing) {
      item.hist.push({
        s: item.q,
        w: nowIso,
        r: `Détection initiale par l’agent ${item.ag} (règle ${item.ruleId}).`,
        author: 'Agent',
      });
      byKey.set(key, item);
      deduped.push(item);
      continue;
    }

    // Real merge of duplicate/overlapping signals
    if (existing.id !== item.id) {
      mergedCount += 1;
      const mergedRules = new Set([...(existing.mergedRuleIds || [existing.ruleId]), item.ruleId]);
      existing.mergedRuleIds = [...mergedRules];

      // Category precedence: Sécurité > Dépendances > Fonctionnel > Qualité
      const catRank: Record<Category, number> = {
        Sécurité: 0,
        Dépendances: 1,
        Fonctionnel: 2,
        Qualité: 3,
      };
      const prevCat = existing.c;
      if (catRank[item.c] < catRank[existing.c]) {
        existing.c = item.c;
      }
      if (SEVERITY_RANK[item.s] < SEVERITY_RANK[existing.s]) {
        existing.s = item.s;
      }
      if (CERTAINTY_RANK[item.q] < CERTAINTY_RANK[existing.q]) {
        existing.q = item.q;
      }

      const mergeReason = `Fusionné avec ${item.ruleId} (${item.ag}) sur ${item.f}:${item.l || '—'}.`;
      existing.hist.push({
        s: existing.q,
        w: nowIso,
        r: mergeReason,
        author: 'Vérification auto',
      });

      bb.recordConflict({
        type: prevCat !== item.c ? 'CATEGORY_PRECEDENCE' : 'DUPLICATE_MERGE',
        target: `${existing.f}${existing.l ? `:${existing.l}` : ''}`,
        agentsInvolved: [
          existing.agentId || 'synthesis',
          item.agentId || 'synthesis',
        ],
        description: `Deux règles (${existing.ruleId} et ${item.ruleId}) signalent le même emplacement.`,
        resolution: `Fusion en un constat unique (catégorie retenue : ${existing.c}, certitude : ${existing.q}).`,
        finalCertainty: existing.q,
      });
    }
  }

  // 2. Detect Security + Quality overlap on the same file (e.g. silent catch in a file with security risk)
  const securityFiles = new Set(
    deduped.filter((f) => f.c === 'Sécurité' && f.f !== '—').map((f) => f.f),
  );
  for (const qItem of deduped.filter((f) => f.ruleId === 'Q1' && securityFiles.has(f.f))) {
    bb.recordConflict({
      type: 'SECURITY_QUALITY_OVERLAP',
      target: `${qItem.f}:${qItem.l || 1}`,
      agentsInvolved: ['quality', 'security'],
      description: `Exception silencieuse détectée dans ${qItem.f}, fichier qui présente déjà des alertes de sécurité.`,
      resolution:
        'Catégorie Qualité conservée séparément, avec lien d’attention sécurité ajouté dans l’historique.',
      finalCertainty: qItem.q,
    });
    qItem.hist.push({
      s: qItem.q,
      w: nowIso,
      r: 'Corrélation Synthèse : ce fichier contient aussi des alertes Sécurité — priorité de relecture accrue.',
      author: 'Vérification auto',
    });
  }

  // 3. Apply contradiction verifiers + real cross-agent verification resolutions
  let discardedCount = 0;
  for (const item of deduped) {
    // Check deterministic contradiction verifier
    const verifier = CONTRADICTION_VERIFIERS[item.ruleId];
    if (verifier && (item.q === 'P' || item.q === 'D')) {
      const reason = verifier(item, bb.strippedContents, bb.fileContents);
      if (reason) {
        item.q = 'E';
        item.ec = reason;
        item.hist.push({
          s: 'E',
          w: nowIso,
          r: reason,
          author: 'Vérification auto',
        });
        bb.recordConflict({
          type: 'CONTEXT_CONTRADICTION',
          target: `${item.f}${item.l ? `:${item.l}` : ''}`,
          agentsInvolved: [item.agentId || 'security', 'synthesis'],
          description: `Motif ${item.ruleId} contredit par le contexte du code.`,
          resolution: `Statut abaissé à ÉCARTÉ : ${reason}`,
          finalCertainty: 'E',
        });
        discardedCount += 1;
        bb.emit(
          'synthesis',
          'o',
          `Écarté après vérification : ${item.t} (${item.f}${item.l ? `:${item.l}` : ''}).`,
        );
      }
    }

    // Apply cross-agent verification results linked to this specific finding/line
    const linkedResolutions = bb.verificationResolutions.filter((r) => {
      if (r.targetFile !== item.f) return false;
      const matchesRule =
        (item.ruleId === 'S9' && r.kind === 'CHECK_UPSTREAM_AUTH') ||
        (r.kind === 'CHECK_TEST_COVERAGE' &&
          (item.ruleId === 'S9' ||
            item.ruleId === 'S4' ||
            item.ruleId === 'S12' ||
            item.ruleId === 'S3')) ||
        (r.kind === 'CHECK_FILE_TRACKING' && (item.ruleId === 'S1' || item.ruleId === 'S2'));
      if (!matchesRule) return false;
      const reqObj = bb.verificationRequests.find((vr) => vr.id === r.requestId);
      if (reqObj?.findingId) return reqObj.findingId === item.id;
      return !item.l || !reqObj?.targetLine || reqObj.targetLine === item.l;
    });

    for (const res of linkedResolutions) {
      item.hist.push({
        s: item.q,
        w: nowIso,
        r: `[${res.fromAgent} → ${res.toAgent}] ${res.summary}`,
        author: 'Vérification auto',
      });

      // If Architecture found an upstream auth guard for S9, KEEP Probable ('P') and attach context note!
      // The mere presence of a middleware name does not prove authentication or role enforcement works.
      if (
        item.ruleId === 'S9' &&
        res.kind === 'CHECK_UPSTREAM_AUTH' &&
        res.outcome === 'CONTRADICTED' &&
        item.q !== 'E'
      ) {
        item.upstreamContextNote = res.summary;
        item.hist.push({
          s: item.q,
          w: nowIso,
          r: `Contrôle d’accès amont repéré : statut maintenu à PROBABLE tant qu’un test d’autorisation ou une revue humaine ne confirme pas son efficacité.`,
          author: 'Vérification auto',
        });
        bb.recordConflict({
          type: 'CONTEXT_NOTE',
          target: `${item.f}${item.l ? `:${item.l}` : ''}`,
          agentsInvolved: ['security', 'architecture'],
          description: `Sécurité signale une route admin sans garde explicite ; Architecture repère un middleware monté en amont.`,
          resolution: `Statut maintenu à PROBABLE (la présence du middleware ne prouve pas le bon contrôle du rôle ; test proposé).`,
          finalCertainty: item.q,
        });
      }
    }

    // Also inspect local router middleware for S9 purely as context note (NEVER auto-discard!)
    if (item.ruleId === 'S9' && item.q !== 'E' && !item.upstreamContextNote) {
      const localGuard = hasLocalRouterAuthGuard(bb.strippedContents[item.f] || '', item.l || 1);
      if (localGuard) {
        item.upstreamContextNote = `${localGuard} Efficacité à vérifier par test dynamique ou revue humaine.`;
        item.hist.push({
          s: item.q,
          w: nowIso,
          r: `Note contextuelle : ${localGuard} Statut maintenu à PROBABLE.`,
          author: 'Vérification auto',
        });
        bb.recordConflict({
          type: 'CONTEXT_NOTE',
          target: `${item.f}${item.l ? `:${item.l}` : ''}`,
          agentsInvolved: ['security', 'synthesis'],
          description: `Un middleware au nom d’authentification est visible sur ${item.f}:${item.l || 1}.`,
          resolution: `Statut maintenu à PROBABLE (vérification de rôle et de contournement requise).`,
          finalCertainty: item.q,
        });
      }
    }

    // Evidence item with both full original file SHA-256 (when available) AND excerpt SHA-256
    const snippetSha = await sha256(item.code.join('\n') || item.p);
    const fullFileSha = item.f && item.f !== '—' ? bb.getReadOnlyFileHash(item.f) : undefined;
    const sources = item.mergedRuleIds?.length
      ? `Règles ${item.mergedRuleIds.join(' + ')} (moteur statique ROAM)`
      : item.ruleId === 'A5'
        ? 'API publique OSV.dev'
        : `Règle ${item.ruleId} (agent ${item.ag})`;
    const lineStart = item.l ? Math.max(1, item.l - item.hl) : undefined;
    const lineEnd = lineStart !== undefined ? lineStart + Math.max(0, item.code.length - 1) : undefined;
    const collectionMethod =
      item.ruleId === 'A5'
        ? 'Requête SCA OSV.dev sur dépendances déclarées'
        : item.ruleId === 'Y1' || item.ruleId === 'Y2'
          ? 'Constat de couverture documentaire'
          : item.ruleId.startsWith('Q') || item.ruleId.startsWith('A') || item.ruleId.startsWith('T')
            ? 'Analyse structurelle / heuristique statique'
            : 'Correspondance statique hors commentaires (caviardée)';

    item.ev.push({
      id: `EV-${fnvHash(item.id).toUpperCase()}`,
      src: sources,
      loc: item.f + (item.l ? `:${item.l}` : ''),
      nat: item.ruleId === 'A5' ? 'SCA (OSV)' : 'Statique',
      w: nowIso,
      sha: fullFileSha || snippetSha,
      fileSha: fullFileSha,
      snippetSha,
      lineStart,
      lineEnd,
      collectionMethod,
    });
  }

  // 4. Generate concrete proposed tests (Agent 5 -> attached to active findings & report)
  const proposedTests = buildProposedTests(bb, deduped);
  bb.proposedTests = proposedTests;
  for (const tc of proposedTests) {
    if (!tc.findingId) continue;
    const match = deduped.find((f) => f.id === tc.findingId);
    if (match) {
      match.proposedTests = [...(match.proposedTests || []), tc];
    }
  }

  // 5. Sort & assign stable readable references
  const prefixMap: Record<Category, string> = {
    Sécurité: 'SEC',
    Dépendances: 'DEP',
    Qualité: 'QUA',
    Fonctionnel: 'FON',
  };
  const counters: Record<string, number> = {};
  deduped.sort((a, b) => SEVERITY_RANK[a.s] - SEVERITY_RANK[b.s] || a.q.localeCompare(b.q));
  deduped.forEach((item) => {
    const px = prefixMap[item.c] || 'GEN';
    counters[px] = (counters[px] || 0) + 1;
    item.ref = `ROAM-${px}-${String(counters[px]).padStart(3, '0')}`;
  });

  bb.finalFindings = deduped;

  const { items: coverage, score: coverageScore } = buildCoverage({
    allCount: bb.allFiles.length,
    readCount: bb.readableFiles.length,
    hasPkgJson: bb.facts.hasPkgJson,
    osvOk: bb.osvOk,
    osvQueried: bb.osvQueried,
    hasDeployConfig: bb.facts.hasDeployConfig,
    hasDbSchema: bb.facts.hasDbSchema,
    verificationsCount: bb.verificationResolutions.length,
    testFilesCount: bb.testIndex.length,
    notFetchedCount: bb.notFetchedCount,
    osvRangeCount: bb.osvRangeCount,
  });
  bb.coverage = coverage;
  bb.coverageScore = coverageScore;

  const count = (q: Certainty) => deduped.filter((f) => f.q === q).length;
  bb.emit(
    'synthesis',
    'o',
    `Synthèse terminée : ${deduped.length} constat(s) (${count('D')} démontrés, ${count('P')} probables, ${count('I')} inconnus, ${discardedCount} écarté(s)), ${mergedCount} doublon(s) fusionné(s), ${bb.conflicts.length} conflit(s) arbitré(s), ${proposedTests.length} test(s) proposé(s).`,
  );

  const env: AgentEnvelope = {
    agentId: 'synthesis',
    status: 'succeeded',
    durationMs: Math.round(performance.now() - start),
    factsSummary: `${deduped.length} constats · ${bb.conflicts.length} arbitrages · couverture ${coverageScore} %`,
    findingsCount: deduped.length,
    hypotheses: [],
    coverageNotes: bb.coverageNotes,
    verificationRequestsEmitted: 0,
  };
  bb.recordEnvelope(env);
  return env;
}
