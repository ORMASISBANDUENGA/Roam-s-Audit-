import type { VerificationRequest, VerificationResolution } from '../../types/audit';
import type { AgentEnvelope, AuditBlackboard } from './blackboard';
import {
  getExt,
  isExampleOrFixturePath,
  isTestFilePath,
} from './codeUtils';
import { STATIC_RULES, makeFinding } from './rules';

const MAX_HITS_PER_RULE = 20;

export async function runSecurityAgent(bb: AuditBlackboard): Promise<AgentEnvelope> {
  const start = performance.now();
  const coverageNotes: string[] = [];
  const hypotheses: string[] = [];
  let findingsCount = 0;
  let emittedReqs = 0;

  bb.emit(
    'security',
    't',
    `Inspection de sécurité statique (S1–S13, hors commentaires) sur ${bb.readableFiles.length} fichier(s)…`,
  );

  for (const rule of STATIC_RULES.filter((r) => r.agentId === 'security')) {
    const hits: Array<{ file: string; lineIdx: number; rawLines: string[] }> = [];

    for (const f of bb.readableFiles) {
      const ext = getExt(f.path);
      if (ext === 'md' && !rule.includeMd) continue;
      if (isExampleOrFixturePath(f.path) || isTestFilePath(f.path)) continue;
      if (rule.codeOnly && !/^(js|jsx|ts|tsx|mjs|cjs|py|php|rb|go|java|html)$/.test(ext)) {
        continue;
      }

      const rawLines = (bb.fileContents[f.path] || '').split('\n');
      const scanLines = rule.scanComments
        ? rawLines
        : (bb.strippedContents[f.path] || '').split('\n');

      scanLines.forEach((line, i) => {
        if (line.length < 2000 && rule.re.test(line)) {
          hits.push({ file: f.path, lineIdx: i, rawLines });
        }
      });
    }

    if (hits.length > MAX_HITS_PER_RULE) {
      const note = `Règle ${rule.id} : ${hits.length - MAX_HITS_PER_RULE} occurrence(s) supplémentaire(s) non listée(s) (plafond ${MAX_HITS_PER_RULE}).`;
      coverageNotes.push(note);
      bb.addCoverageNote(note);
    }

    hits.slice(0, MAX_HITS_PER_RULE).forEach((h) => {
      const winStart = Math.max(0, h.lineIdx - 2);
      const rawSlice = h.rawLines
        .slice(winStart, h.lineIdx + 3)
        .map((l) => (l.length > 160 ? `${l.slice(0, 160)}…` : l));
      const hl = h.lineIdx - winStart;
      const lineNumber = h.lineIdx + 1;
      const id = `${rule.id}:${h.file}:${lineNumber}`;

      const extra =
        hits.length > MAX_HITS_PER_RULE
          ? ` (${hits.length - MAX_HITS_PER_RULE} autre(s) occurrence(s) au-delà du plafond).`
          : '';

      const finding = makeFinding({
        id,
        ruleId: rule.id,
        title: rule.title,
        q: rule.q,
        s: rule.s,
        c: rule.c,
        cwe: rule.cwe,
        ow: rule.ow,
        cv: rule.cv,
        agentId: 'security',
        file: h.file,
        line: lineNumber,
        proof: `La ligne ${lineNumber} de ${h.file} correspond au motif « ${rule.title} ».${extra}`,
        consequences: rule.cs,
        recommendation: rule.r,
        verification: rule.v,
        code: rawSlice,
        hl,
        rawLineForFingerprint: h.rawLines[h.lineIdx] || '',
        proofScope: rule.proofScope,
      });
      bb.addFinding(finding);
      findingsCount += 1;

      // Emit real cross-agent verification requests based on findings
      if (rule.id === 'S9') {
        bb.addVerificationRequest({
          fromAgent: 'security',
          toAgent: 'architecture',
          kind: 'CHECK_UPSTREAM_AUTH',
          targetFile: h.file,
          targetLine: lineNumber,
          findingId: id,
          question: `Existe-t-il un middleware d’authentification monté en amont sur le routeur de ${h.file} ?`,
        });
        bb.addVerificationRequest({
          fromAgent: 'security',
          toAgent: 'tests',
          kind: 'CHECK_TEST_COVERAGE',
          targetFile: h.file,
          targetLine: lineNumber,
          findingId: id,
          question: `Existe-t-il un test automatisé vérifiant le contrôle d’accès de ${h.file}:${lineNumber} ?`,
        });
        emittedReqs += 2;
      } else if (rule.id === 'S1' || rule.id === 'S2') {
        bb.addVerificationRequest({
          fromAgent: 'security',
          toAgent: 'exploration',
          kind: 'CHECK_FILE_TRACKING',
          targetFile: h.file,
          targetLine: lineNumber,
          findingId: id,
          question: `Confirmer si ${h.file} est un fichier applicatif actif ou un fichier d’exemple / test.`,
        });
        emittedReqs += 1;
      } else if (rule.id === 'S4' || rule.id === 'S12' || rule.id === 'S3') {
        bb.addVerificationRequest({
          fromAgent: 'security',
          toAgent: 'tests',
          kind: 'CHECK_TEST_COVERAGE',
          targetFile: h.file,
          targetLine: lineNumber,
          findingId: id,
          question: `Vérifier si des tests couvrent le comportement de ${h.file}:${lineNumber} (${rule.id}).`,
        });
        emittedReqs += 1;
      }
    });

    if (hits.length > 0) {
      bb.emit(
        'security',
        rule.q === 'D' ? 'e' : 'w',
        `${rule.title} : ${hits.length} occurrence(s), première dans ${hits[0].file}:${hits[0].lineIdx + 1}.`,
      );
    }
  }

  if (emittedReqs > 0) {
    bb.emit(
      'security',
      't',
      `${emittedReqs} demande(s) de vérification croisée émises (Architecture, Exploration, Tests).`,
    );
  }

  const env: AgentEnvelope = {
    agentId: 'security',
    status: coverageNotes.length > 0 ? 'partial' : 'succeeded',
    durationMs: Math.round(performance.now() - start),
    factsSummary: `${findingsCount} constat(s) brut(s) · ${emittedReqs} vérification(s) demandée(s)`,
    findingsCount,
    hypotheses,
    coverageNotes,
    verificationRequestsEmitted: emittedReqs,
  };
  bb.recordEnvelope(env);
  return env;
}

/**
 * Answers cross-agent verification requests addressed to Security.
 */
export function resolveSecurityVerification(
  bb: AuditBlackboard,
  req: VerificationRequest,
): VerificationResolution {
  const start = performance.now();

  if (req.kind === 'CHECK_SECURITY_IMPACT') {
    const fileFindings = bb.rawFindings.filter(
      (f) => f.f === req.targetFile && f.c === 'Sécurité',
    );
    const content = bb.strippedContents[req.targetFile] || '';
    const hasSecretRef = /(apiKey|jwtSecret|secret|token|password|process\.env)/i.test(content);

    if (fileFindings.length > 0) {
      return {
        requestId: req.id,
        fromAgent: req.fromAgent,
        toAgent: 'security',
        targetFile: req.targetFile,
        kind: req.kind,
        outcome: 'CONFIRMED',
        summary: `Impact sécurité confirmé : ${fileFindings.length} alerte(s) sécurité active(s) sur ${req.targetFile}.`,
        evidenceNote: `Règles concernées : ${[...new Set(fileFindings.map((f) => f.ruleId))].join(', ')}.`,
        durationMs: Math.round(performance.now() - start),
      };
    }

    if (hasSecretRef) {
      return {
        requestId: req.id,
        fromAgent: req.fromAgent,
        toAgent: 'security',
        targetFile: req.targetFile,
        kind: req.kind,
        outcome: 'INCONCLUSIVE',
        summary: `${req.targetFile} manipule des références sensibles potentielles mais aucune faille directe n’a été détectée.`,
        evidenceNote: 'Revue manuelle conseillée.',
        durationMs: Math.round(performance.now() - start),
      };
    }

    return {
      requestId: req.id,
      fromAgent: req.fromAgent,
      toAgent: 'security',
      targetFile: req.targetFile,
      kind: req.kind,
      outcome: 'INCONCLUSIVE',
      summary: `Aucun motif statique de sécurité déclenché sur ${req.targetFile}.`,
      evidenceNote:
        'L’absence de correspondance regex ne constitue pas une preuve d’absence de vulnérabilité (revue logique et analyse de flux non exécutées).',
      durationMs: Math.round(performance.now() - start),
    };
  }

  return {
    requestId: req.id,
    fromAgent: req.fromAgent,
    toAgent: 'security',
    targetFile: req.targetFile,
    kind: req.kind,
    outcome: 'INCONCLUSIVE',
    summary: 'Vérification non prise en charge par Sécurité.',
    evidenceNote: 'Type de requête non mappé.',
    durationMs: Math.round(performance.now() - start),
  };
}
