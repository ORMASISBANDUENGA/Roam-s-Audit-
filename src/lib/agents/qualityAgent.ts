import type { AgentEnvelope, AuditBlackboard } from './blackboard';
import { getExt, isSensitiveFilePath, isTestFilePath } from './codeUtils';
import { STATIC_RULES, makeFinding } from './rules';

const MAX_HITS_PER_RULE = 15;
const LONG_FUNCTION_LINES = 80;
const DUP_WINDOW = 5;

/**
 * Detects long functions using brace/indent tracking (lightweight heuristic, no full AST).
 */
function detectLongFunctions(
  strippedContent: string,
  ext: string,
): Array<{ name: string; startLine: number; length: number }> {
  const lines = strippedContent.split('\n');
  const results: Array<{ name: string; startLine: number; length: number }> = [];

  if (ext === 'py') {
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^(\s*)def\s+([A-Za-z_]\w*)\s*\(/);
      if (!m) continue;
      const baseIndent = m[1].length;
      let end = i;
      for (let j = i + 1; j < lines.length; j++) {
        const l = lines[j];
        if (!l.trim()) continue;
        const indent = l.match(/^(\s*)/)?.[1].length ?? 0;
        if (indent <= baseIndent) break;
        end = j;
      }
      const len = end - i + 1;
      if (len >= LONG_FUNCTION_LINES) {
        results.push({ name: m[2], startLine: i + 1, length: len });
      }
    }
    return results;
  }

  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(
      /(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{)/,
    );
    if (!m) continue;
    const name = m[1] || m[2] || 'anonyme';
    let depth = 0;
    let opened = false;
    let end = i;
    for (let j = i; j < Math.min(lines.length, i + 400); j++) {
      const l = lines[j];
      for (const ch of l) {
        if (ch === '{') {
          depth += 1;
          opened = true;
        } else if (ch === '}' && opened) {
          depth -= 1;
          if (depth === 0) {
            end = j;
            j = lines.length;
            break;
          }
        }
      }
      if (opened && depth === 0) break;
      end = j;
    }
    const len = end - i + 1;
    if (opened && len >= LONG_FUNCTION_LINES) {
      results.push({ name, startLine: i + 1, length: len });
    }
  }
  return results;
}

/**
 * Detects duplicated non-trivial 5-line code blocks across readable source files.
 */
function detectDuplicatedBlocks(
  bb: AuditBlackboard,
): Array<{ fileA: string; lineA: number; fileB: string; lineB: number; preview: string }> {
  const seen = new Map<string, { file: string; line: number; preview: string }>();
  const duplicates: Array<{
    fileA: string;
    lineA: number;
    fileB: string;
    lineB: number;
    preview: string;
  }> = [];
  const reportedPairs = new Set<string>();

  for (const f of bb.readableFiles) {
    const ext = getExt(f.path);
    if (!/^(js|jsx|ts|tsx|mjs|cjs|py)$/.test(ext) || isTestFilePath(f.path)) continue;
    const lines = (bb.strippedContents[f.path] || '')
      .split('\n')
      .map((l) => l.trim().replace(/\s+/g, ' '));

    for (let i = 0; i <= lines.length - DUP_WINDOW; i++) {
      const win = lines.slice(i, i + DUP_WINDOW);
      // Skip imports/empty/boilerplate windows
      if (win.some((l) => !l || l.length < 10 || /^(import |export |from )/.test(l))) continue;
      const joined = win.join('\n');
      if (joined.length < 110) continue;

      const existing = seen.get(joined);
      if (!existing) {
        seen.set(joined, { file: f.path, line: i + 1, preview: win[0].slice(0, 100) });
      } else if (existing.file !== f.path || Math.abs(existing.line - (i + 1)) >= DUP_WINDOW) {
        const pairKey = `${existing.file}|${f.path}`;
        if (!reportedPairs.has(pairKey)) {
          reportedPairs.add(pairKey);
          duplicates.push({
            fileA: existing.file,
            lineA: existing.line,
            fileB: f.path,
            lineB: i + 1,
            preview: existing.preview,
          });
          if (duplicates.length >= 4) return duplicates;
        }
      }
    }
  }
  return duplicates;
}

export async function runQualityAgent(bb: AuditBlackboard): Promise<AgentEnvelope> {
  const start = performance.now();
  const coverageNotes: string[] = [];
  let findingsCount = 0;
  let emittedReqs = 0;

  bb.emit(
    'quality',
    't',
    'Analyse qualité (exceptions silencieuses, fonctions longues, duplications et dette)…',
  );

  // Q1, Q2 static rules (comment-stripped)
  for (const rule of STATIC_RULES.filter((r) => r.agentId === 'quality')) {
    const hits: Array<{ file: string; lineIdx: number; rawLines: string[] }> = [];
    for (const f of bb.readableFiles) {
      const ext = getExt(f.path);
      if (isTestFilePath(f.path)) continue;
      if (rule.codeOnly && !/^(js|jsx|ts|tsx|mjs|cjs|py|php|rb|go|java|html)$/.test(ext)) {
        continue;
      }
      const rawLines = (bb.fileContents[f.path] || '').split('\n');
      const scanLines = (bb.strippedContents[f.path] || '').split('\n');
      scanLines.forEach((line, i) => {
        if (line.length < 2000 && rule.re.test(line)) {
          hits.push({ file: f.path, lineIdx: i, rawLines });
        }
      });
    }

    if (hits.length > MAX_HITS_PER_RULE) {
      coverageNotes.push(
        `Règle ${rule.id} : ${hits.length - MAX_HITS_PER_RULE} occurrence(s) non listée(s).`,
      );
    }

    hits.slice(0, MAX_HITS_PER_RULE).forEach((h) => {
      const winStart = Math.max(0, h.lineIdx - 2);
      const rawSlice = h.rawLines
        .slice(winStart, h.lineIdx + 3)
        .map((l) => (l.length > 160 ? `${l.slice(0, 160)}…` : l));
      const hl = h.lineIdx - winStart;
      const lineNumber = h.lineIdx + 1;
      const id = `${rule.id}:${h.file}:${lineNumber}`;

      bb.addFinding(
        makeFinding({
          id,
          ruleId: rule.id,
          title: rule.title,
          q: rule.q,
          s: rule.s,
          c: rule.c,
          cwe: rule.cwe,
          ow: rule.ow,
          cv: rule.cv,
          agentId: 'quality',
          file: h.file,
          line: lineNumber,
          proof: `La ligne ${lineNumber} de ${h.file} correspond au motif « ${rule.title} ».`,
          consequences: rule.cs,
          recommendation: rule.r,
          verification: rule.v,
          code: rawSlice,
          hl,
          rawLineForFingerprint: h.rawLines[h.lineIdx] || '',
          proofScope: rule.proofScope,
        }),
      );
      findingsCount += 1;

      // Cross-agent escalation: silent catch in a sensitive file -> ask Security to verify impact
      if (rule.id === 'Q1' && isSensitiveFilePath(h.file)) {
        bb.addVerificationRequest({
          fromAgent: 'quality',
          toAgent: 'security',
          kind: 'CHECK_SECURITY_IMPACT',
          targetFile: h.file,
          targetLine: lineNumber,
          findingId: id,
          question: `Exception silencieuse détectée dans un fichier sensible (${h.file}:${lineNumber}) : vérifier si un échec sécurité peut être masqué.`,
        });
        emittedReqs += 1;
      }
    });

    if (hits.length > 0) {
      bb.emit(
        'quality',
        rule.q === 'D' ? 'e' : 'w',
        `${rule.title} : ${hits.length} occurrence(s), première dans ${hits[0].file}:${hits[0].lineIdx + 1}.`,
      );
    }
  }

  // Q3: long files (> 600 lines)
  const longFiles = bb.readableFiles.filter(
    (f) =>
      /^(js|jsx|ts|tsx|py)$/.test(getExt(f.path)) &&
      (bb.fileContents[f.path] || '').split('\n').length > 600,
  );
  longFiles.slice(0, 5).forEach((f) => {
    const lc = (bb.fileContents[f.path] || '').split('\n').length;
    bb.addFinding(
      makeFinding({
        id: `Q3:${f.path}:1`,
        ruleId: 'Q3',
        title: 'Fichier très long (> 600 lignes)',
        q: 'D',
        s: 'Faible',
        c: 'Qualité',
        cwe: 'CWE-1121',
        ow: '—',
        cv: null,
        agentId: 'quality',
        file: f.path,
        line: 1,
        proof: `${f.path} contient ${lc} lignes.`,
        consequences: 'Relecture sécurité et maintenance plus difficiles.',
        recommendation: 'Découper le fichier en modules cohésifs à responsabilité unique.',
        verification: 'Mesurer le nombre de lignes après refactorisation.',
        proofScope: 'fact',
      }),
    );
    findingsCount += 1;
    bb.emit('quality', 'w', `Fichier volumineux : ${f.path} (${lc} lignes).`);
  });

  // Q4: excessive TODO/FIXME
  let todoCount = 0;
  bb.readableFiles.forEach((f) => {
    todoCount += ((bb.fileContents[f.path] || '').match(/\b(TODO|FIXME)\b/g) || []).length;
  });
  if (todoCount > 5) {
    bb.addFinding(
      makeFinding({
        id: 'Q4:projet:0',
        ruleId: 'Q4',
        title: `Marqueurs TODO ou FIXME nombreux (${todoCount})`,
        q: 'D',
        s: 'Faible',
        c: 'Qualité',
        cwe: '—',
        ow: '—',
        cv: null,
        agentId: 'quality',
        file: '—',
        line: null,
        proof: `${todoCount} marqueurs TODO ou FIXME ont été comptabilisés dans les fichiers lus.`,
        consequences: 'Signal de tâches inachevées pouvant masquer des contrôles manquants.',
        recommendation: 'Traiter les éléments critiques ou les suivre dans un gestionnaire de tickets.',
        verification: 'Rechercher TODO et FIXME dans le dépôt.',
        proofScope: 'fact',
      }),
    );
    findingsCount += 1;
    bb.emit('quality', 'w', `${todoCount} marqueurs TODO/FIXME repérés.`);
  }

  // Q5: long functions (> 80 lines)
  let longFnCount = 0;
  for (const f of bb.readableFiles) {
    const ext = getExt(f.path);
    if (!/^(js|jsx|ts|tsx|mjs|cjs|py)$/.test(ext) || isTestFilePath(f.path)) continue;
    const found = detectLongFunctions(bb.strippedContents[f.path] || '', ext);
    for (const fn of found.slice(0, 2)) {
      if (longFnCount >= 4) break;
      bb.addFinding(
        makeFinding({
          id: `Q5:${f.path}:${fn.startLine}`,
          ruleId: 'Q5',
          title: `Fonction longue : ${fn.name} (${fn.length} lignes)`,
          q: 'P',
          s: 'Faible',
          c: 'Qualité',
          cwe: 'CWE-1121',
          ow: '—',
          cv: null,
          agentId: 'quality',
          file: f.path,
          line: fn.startLine,
          proof: `La fonction « ${fn.name} » s’étend sur environ ${fn.length} lignes à partir de la ligne ${fn.startLine}.`,
          consequences: 'Complexité cognitive accrue, risque élevé de régression lors des modifications.',
          recommendation: 'Décomposer la fonction en sous-fonctions ciblées et testables.',
          verification: 'Vérifier la longueur et la couverture de tests après découpage.',
        }),
      );
      findingsCount += 1;
      longFnCount += 1;
    }
  }
  if (longFnCount > 0) {
    bb.emit('quality', 'w', `${longFnCount} fonction(s) longue(s) (≥ ${LONG_FUNCTION_LINES} lignes).`);
  }

  // Q6: duplicated code blocks
  const dups = detectDuplicatedBlocks(bb);
  for (const dup of dups) {
    bb.addFinding(
      makeFinding({
        id: `Q6:${dup.fileA}:${dup.lineA}:${dup.fileB}`,
        ruleId: 'Q6',
        title: 'Bloc de code dupliqué détecté',
        q: 'D',
        s: 'Faible',
        c: 'Qualité',
        cwe: 'CWE-1041',
        ow: '—',
        cv: null,
        agentId: 'quality',
        file: dup.fileA,
        line: dup.lineA,
        proof: `Un bloc identique de ${DUP_WINDOW} lignes est présent dans ${dup.fileA}:${dup.lineA} et ${dup.fileB}:${dup.lineB}.`,
        consequences: 'Les corrections doivent être appliquées à plusieurs endroits, favorisant les incohérences.',
        recommendation: 'Factoriser la logique commune dans une fonction ou un module partagé.',
        verification: 'Comparer les deux blocs puis relancer le scan après factorisation.',
        code: [`${dup.preview}… (dupliqué avec ${dup.fileB}:${dup.lineB})`],
        hl: 0,
        proofScope: 'fact',
      }),
    );
    findingsCount += 1;
  }
  if (dups.length > 0) {
    bb.emit('quality', 'w', `${dups.length} duplication(s) de blocs détectée(s).`);
  }

  if (emittedReqs > 0) {
    bb.emit('quality', 't', `${emittedReqs} escalade(s) envoyée(s) à Sécurité (fichiers sensibles).`);
  }

  const env: AgentEnvelope = {
    agentId: 'quality',
    status: coverageNotes.length > 0 ? 'partial' : 'succeeded',
    durationMs: Math.round(performance.now() - start),
    factsSummary: `${findingsCount} anomalie(s) qualité · ${dups.length} duplication(s) · ${longFnCount} fonction(s) longue(s)`,
    findingsCount,
    hypotheses: [],
    coverageNotes,
    verificationRequestsEmitted: emittedReqs,
  };
  bb.recordEnvelope(env);
  return env;
}
