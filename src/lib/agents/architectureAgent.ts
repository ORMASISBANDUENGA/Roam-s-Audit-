import type {
  AuditPlanItem,
  ModuleCard,
  Severity,
  VerificationRequest,
  VerificationResolution,
} from '../../types/audit';
import type { AgentEnvelope, AuditBlackboard, UpstreamGuardInfo } from './blackboard';
import {
  detectImportCycles,
  getExt,
  isTestFilePath,
  normalize,
  resolveImportPath,
  shortFileLabel,
} from './codeUtils';
import { makeFinding } from './rules';

function buildLocalExplanation(bb: AuditBlackboard): string {
  const { facts } = bb;
  const readmeSummary = facts.readme
    ? facts.readme
        .split('\n')
        .map((l) => l.trim())
        .find((l) => l.length > 20 && !l.startsWith('#') && !l.startsWith('<!--'))
    : null;
  const langs = Object.entries(facts.langages)
    .map(([k, v]) => `${k} (${v})`)
    .join(', ');
  const cycleNote =
    bb.importCycles.length > 0
      ? ` ${bb.importCycles.length} cycle(s) d’import détecté(s).`
      : '';
  return [
    readmeSummary
      ? `Synthèse documentaire : ${readmeSummary}`
      : 'Aucun README exploitable n’a été trouvé : le rôle exact de l’application reste une hypothèse déduite de sa structure.',
    `Architecture détectée : langages ${langs || 'non identifiés'}, pile ${facts.pile.join(', ') || 'non identifiée'}. Points d’entrée : ${facts.entrees.join(', ') || 'non trouvés'}. ${facts.allRoutes.length} route(s) HTTP, ${bb.resolvedEdges.length} lien(s) d’import résolu(s), ${facts.tables.length} table(s) repérée(s) et ${facts.appels_externes.length} appel(s) externe(s).${cycleNote}`,
    'Limites : cette synthèse repose uniquement sur une lecture statique. Aucun test ni scénario d’exécution n’a été lancé ; le comportement réel en production reste à confirmer.',
  ].join('\n\n');
}

function buildModuleCards(bb: AuditBlackboard): ModuleCard[] {
  const { facts } = bb;
  const rdNorm = facts.readme ? normalize(facts.readme) : '';
  const map: Record<string, { nom: string; ops: Set<string>; fichiers: Set<string> }> = {};

  let src: 'routes' | 'dossiers' = 'routes';
  facts.allRoutes.forEach((r) => {
    const m = r.match(/^(\w+) (\S+) \((.+)\)$/);
    if (!m) return;
    const seg = m[2].split('/').filter((x) => x && !/^(api|v\d+)$/i.test(x))[0] || 'racine';
    const key = seg.replace(/^:/, '').toLowerCase();
    const entry = map[key] || (map[key] = { nom: key, ops: new Set(), fichiers: new Set() });
    entry.ops.add(`${m[1]} ${m[2]}`);
    entry.fichiers.add(m[3]);
  });

  if (Object.keys(map).length === 0) {
    src = 'dossiers';
    const groups: Record<string, Set<string>> = {};
    bb.readableFiles
      .filter((f) => /^(js|jsx|ts|tsx|mjs|py)$/.test(getExt(f.path)))
      .forEach((f) => {
        const parts = f.path.split('/');
        const dir = parts.length > 1 ? parts[parts.length - 2] : 'racine';
        if (dir && !/^(src|app|lib)$/i.test(dir)) {
          (groups[dir] = groups[dir] || new Set()).add(f.path);
        }
      });
    Object.keys(groups)
      .slice(0, 12)
      .forEach((k) => {
        map[k] = { nom: k, ops: new Set(), fichiers: groups[k] };
      });
  }

  // Real auth middleware call check (on comment-stripped code only)
  const AUTH_CALL_RE =
    /\b(authenticate|requireAuth|requireRole|isAdmin|verifyToken|jwt\.verify|passport\.authenticate|req\.isAuthenticated|Depends\s*\()/;

  return Object.values(map)
    .slice(0, 15)
    .map((entry) => {
      const fl = [...entry.fichiers];
      const strippedCombined = fl.map((p) => bb.strippedContents[p] || '').join('\n');
      const tables = new Set<string>();
      const deps = new Set<string>();
      let m: RegExpExecArray | null;
      const r1 = /\.from\(\s*["'](\w+)["']\)|\b(?:FROM|INTO|UPDATE)\s+([a-z_][a-z0-9_]*)/gi;
      while ((m = r1.exec(strippedCombined))) {
        const t = (m[1] || m[2] || '').toLowerCase();
        if (t && !/^(select|where|values|set|the|null)$/.test(t)) tables.add(t);
      }

      for (const [from, to] of bb.resolvedEdges) {
        if (fl.includes(from)) {
          deps.add(shortFileLabel(to));
        }
      }

      const decl = entry.nom.length >= 4 && rdNorm.includes(normalize(entry.nom));
      let obj = 'À confirmer : non mentionné explicitement dans le README.';
      if (decl && facts.readme) {
        const line = facts.readme
          .split('\n')
          .find((l) => normalize(l).includes(normalize(entry.nom)));
        if (line) obj = line.replace(/^[#\-*\s]+/, '').slice(0, 140);
      }

      const hasTest = bb.readableFiles.some(
        (f) =>
          isTestFilePath(f.path) &&
          normalize(bb.fileContents[f.path] || '').includes(normalize(entry.nom)),
      );

      const hasUpstreamGuard = fl.some((p) => (bb.upstreamGuards.get(p)?.length || 0) > 0);
      const prot = AUTH_CALL_RE.test(strippedCombined) || hasUpstreamGuard;

      return {
        nom: entry.nom,
        src,
        ops: [...entry.ops].slice(0, 8),
        fichiers: fl.slice(0, 6),
        tables: [...tables].slice(0, 6),
        deps: [...deps].slice(0, 6),
        prot,
        tst: hasTest,
        decl,
        obj,
        rulesHint: /\bunique\b/i.test(strippedCombined)
          ? 'Contrainte d’unicité repérée ; autres règles métier non déterminées.'
          : 'Règles métier non déterminées par analyse statique.',
      };
    });
}

/**
 * Detects upstream router mounts in app/server files (e.g., app.use('/api/admin', auth, adminRouter)).
 */
function indexUpstreamRouterGuards(bb: AuditBlackboard): void {
  const AUTH_RE = /\b(auth|authenticate|requireAuth|requireRole|isAdmin|verifyToken|jwt|passport|guard)\b/i;

  for (const file of bb.readableFiles) {
    const ext = getExt(file.path);
    if (!/^(js|jsx|ts|tsx|mjs|cjs)$/.test(ext)) continue;
    const content = bb.strippedContents[file.path] || '';

    // Map imported symbol -> resolved relative file path
    const symbolToFile = new Map<string, string>();
    const impRe = /import\s+(?:\{([^}]+)\}|(\w+))\s+from\s+["'](\.{1,2}\/[^"']+)["']/g;
    let m: RegExpExecArray | null;
    while ((m = impRe.exec(content))) {
      const resolved = resolveImportPath(file.path, m[3], bb.knownPaths);
      if (!resolved) continue;
      if (m[2]) {
        symbolToFile.set(m[2].trim(), resolved);
      }
      if (m[1]) {
        m[1].split(',').forEach((part) => {
          const alias = part.split(/\s+as\s+/i).pop()?.trim();
          if (alias) symbolToFile.set(alias, resolved);
        });
      }
    }

    // Scan app.use('/path', ...middlewares..., routerSymbol)
    const useRe = /\.use\(\s*["'`]([^"'`]+)["'`]\s*,([^;\n)]+)\)/g;
    while ((m = useRe.exec(content))) {
      const mountPath = m[1];
      const args = m[2].split(',').map((a) => a.trim());
      if (args.length < 2) continue;
      const routerSym = args[args.length - 1];
      const middlewareArgs = args.slice(0, -1).join(', ');
      const targetFile = symbolToFile.get(routerSym);
      if (targetFile && AUTH_RE.test(middlewareArgs)) {
        const info: UpstreamGuardInfo = {
          filePath: targetFile,
          guardedBy: middlewareArgs.slice(0, 80),
          guardFile: file.path,
          mountPath,
        };
        const existing = bb.upstreamGuards.get(targetFile) || [];
        existing.push(info);
        bb.upstreamGuards.set(targetFile, existing);
      }
    }
  }
}

export async function runArchitectureAgent(bb: AuditBlackboard): Promise<AgentEnvelope> {
  const start = performance.now();
  const coverageNotes: string[] = [];
  const hypotheses: string[] = [];
  let findingsCount = 0;
  let emittedReqs = 0;

  // 1. Resolve real import graph (full POSIX paths + display short edges)
  const resolvedEdges: Array<[string, string]> = [];
  const displayEdges: Array<[string, string]> = [];
  const seenResolved = new Set<string>();
  const impCount: Record<string, number> = {};

  for (const f of bb.readableFiles) {
    const ext = getExt(f.path);
    if (!/^(js|jsx|ts|tsx|mjs|cjs|py)$/.test(ext)) continue;
    const content = bb.strippedContents[f.path] || '';
    const rImp = /(?:from|require\()\s*["'](\.{1,2}\/[^"']+)["']/g;
    let m: RegExpExecArray | null;
    while ((m = rImp.exec(content))) {
      const target = resolveImportPath(f.path, m[1], bb.knownPaths);
      if (target && target !== f.path) {
        const key = `${f.path}→${target}`;
        if (!seenResolved.has(key)) {
          seenResolved.add(key);
          resolvedEdges.push([f.path, target]);
          const fromShort = shortFileLabel(f.path);
          const toShort = shortFileLabel(target);
          displayEdges.push([fromShort, toShort]);
          impCount[target] = (impCount[target] || 0) + 1;
          const importers = bb.importersByTarget.get(target) || [];
          importers.push(f.path);
          bb.importersByTarget.set(target, importers);
        }
      }
    }
  }

  bb.resolvedEdges = resolvedEdges;
  bb.facts.edges = displayEdges;
  bb.facts.resolvedEdges = resolvedEdges;
  bb.importCycles = detectImportCycles(resolvedEdges, 5);
  bb.facts.importCycles = bb.importCycles;
  bb.facts.modules_centraux = Object.entries(impCount)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([target, count]) => `${target} (importé ${count} fois)`);

  // Index upstream router guards across files for real cross-agent verification
  indexUpstreamRouterGuards(bb);

  const depNames = Object.keys(bb.facts.deps);
  bb.emit(
    'architecture',
    't',
    `Graphe d’imports résolu (${resolvedEdges.length} lien(s), ${bb.importCycles.length} cycle(s)) et analyse de ${depNames.length + bb.facts.pyDeps.length} dépendance(s)…`,
  );

  // Architectural inconsistency 1: import cycles
  for (const cycle of bb.importCycles) {
    const first = cycle.nodes[0];
    bb.addFinding(
      makeFinding({
        id: `A6:${cycle.nodes.join('->')}:1`,
        ruleId: 'A6',
        title: 'Cycle de dépendances internes détecté',
        q: 'D',
        s: 'Moyenne',
        c: 'Qualité',
        cwe: 'CWE-1047',
        ow: '—',
        cv: null,
        agentId: 'architecture',
        file: first,
        line: 1,
        proof: `Cycle d’imports statiques observé : ${cycle.nodes.join(' → ')}.`,
        consequences:
          'Risque d’initialisation incomplète des modules, couplage fort et maintenance difficile.',
        recommendation:
          'Extraire les types ou utilitaires partagés dans un module feuille sans dépendance inverse.',
        verification: 'Relancer la cartographie après extraction pour confirmer la disparition du cycle.',
        proofScope: 'fact',
      }),
    );
    findingsCount += 1;
    bb.emit('architecture', 'w', `Cycle d’imports détecté : ${cycle.nodes.join(' → ')}`);
  }

  // Architectural inconsistency 2: frontend importing directly from server/backend
  for (const [from, to] of resolvedEdges) {
    if (
      /^(src|client|frontend|web|app\/components)\//i.test(from) &&
      /^(server|backend|api)\//i.test(to)
    ) {
      bb.addFinding(
        makeFinding({
          id: `A7:${from}:${to}`,
          ruleId: 'A7',
          title: 'Couplage frontal direct vers un module serveur',
          q: 'P',
          s: 'Moyenne',
          c: 'Qualité',
          cwe: 'CWE-1061',
          ow: '—',
          cv: null,
          agentId: 'architecture',
          file: from,
          line: 1,
          proof: `Le module client ${from} importe directement le fichier serveur ${to}.`,
          consequences:
            'Risque d’inclure de la logique ou des dépendances serveur dans le bundle client.',
          recommendation:
            'Déplacer les fonctions partagées neutres dans un dossier shared/ et vérifier les imports client.',
          verification: 'Inspecter le bundle généré et les imports du module serveur.',
        }),
      );
      findingsCount += 1;
      bb.addVerificationRequest({
        fromAgent: 'architecture',
        toAgent: 'security',
        kind: 'CHECK_SECURITY_IMPACT',
        targetFile: to,
        targetLine: 1,
        question: `Le fichier serveur « ${to} » est importé par le client « ${from} » : vérifier s’il expose des secrets ou une logique sensible.`,
      });
      emittedReqs += 1;
      bb.emit(
        'architecture',
        'w',
        `Incohérence de couche : ${from} importe ${to} (demande de vérification envoyée à Sécurité).`,
      );
    }
  }

  // Lockfile & unpinned versions
  const pkgFile = bb.allFiles.find((f) => /(^|\/)package\.json$/.test(f.path));
  if (pkgFile && !bb.hasLockfile) {
    bb.addFinding(
      makeFinding({
        id: `A1:${pkgFile.path}:1`,
        ruleId: 'A1',
        title: 'Aucun fichier de verrouillage des dépendances',
        q: 'D',
        s: 'Faible',
        c: 'Dépendances',
        cwe: 'CWE-1104',
        ow: 'A06:2021',
        cv: null,
        agentId: 'architecture',
        file: pkgFile.path,
        line: 1,
        proof: 'package.json est présent sans package-lock.json, yarn.lock ni pnpm-lock.yaml.',
        consequences: 'Les versions installées peuvent varier entre deux environnements de build.',
        recommendation:
          'Générer et versionner le fichier de verrouillage correspondant au gestionnaire de paquets.',
        verification: 'Vérifier la présence du lockfile à la racine du projet.',
        proofScope: 'fact',
      }),
    );
    findingsCount += 1;
    bb.addMissingInfo('Aucun lockfile détecté : les versions transitives exactes sont inconnues.');
  }

  if (pkgFile) {
    depNames
      .filter((n) => /^(\*|latest)$/.test(bb.facts.deps[n]))
      .forEach((n) => {
        bb.addFinding(
          makeFinding({
            id: `A2:${pkgFile.path}:${n}`,
            ruleId: 'A2',
            title: `Dépendance sans version fixée : ${n}`,
            q: 'D',
            s: 'Moyenne',
            c: 'Dépendances',
            cwe: 'CWE-1104',
            ow: 'A06:2021',
            cv: 5.3,
            agentId: 'architecture',
            file: pkgFile.path,
            line: 1,
            proof: `${n} est déclarée avec « ${bb.facts.deps[n]} ».`,
            consequences: 'Une mise à jour majeure ou compromise peut être tirée automatiquement.',
            recommendation: 'Épingler une plage sémantique précise et vérifier le lockfile.',
            verification: 'Inspecter la section dependencies de package.json.',
            proofScope: 'fact',
          }),
        );
        findingsCount += 1;
      });
  }

  // Live OSV.dev SCA lookup
  const osvDeps = [
    ...depNames.map((name) => ({ ecosystem: 'npm' as const, name, version: bb.facts.deps[name] })),
    ...bb.facts.pyDeps.map((d) => ({ ecosystem: 'PyPI' as const, name: d.name, version: d.version })),
  ].slice(0, 100);
  const rangeCount = osvDeps.filter((d) => /^[\^~><=]|x|\*/i.test(d.version.trim())).length;
  bb.osvRangeCount = rangeCount;
  bb.facts.osvRangeCount = rangeCount;

  if (osvDeps.length > 0) {
    bb.emit(
      'architecture',
      't',
      `Interrogation de la base publique OSV.dev (${osvDeps.length} paquets${rangeCount ? `, dont ${rangeCount} plage(s) de versions` : ''})…`,
    );
    try {
      const resp = await fetch('/api/osv/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dependencies: osvDeps }),
      });
      const json = (await resp.json()) as {
        ok?: boolean;
        queried?: number;
        error?: string;
        rangeVersions?: number;
        advisories?: Array<{
          id: string;
          cve: string | null;
          ecosystem: string;
          packageName: string;
          version: string;
          versionIsRange?: boolean;
          summary: string;
          severity: string;
        }>;
      };
      if (resp.ok && json.ok) {
        bb.osvOk = true;
        bb.osvQueried = json.queried || osvDeps.length;
        if (typeof json.rangeVersions === 'number') {
          bb.osvRangeCount = json.rangeVersions;
          bb.facts.osvRangeCount = json.rangeVersions;
        }
        const advisories = json.advisories || [];
        advisories.forEach((adv) => {
          const sev: Severity =
            adv.severity === 'CRITICAL'
              ? 'Critique'
              : adv.severity === 'HIGH'
                ? 'Élevée'
                : adv.severity === 'LOW'
                  ? 'Faible'
                  : 'Moyenne';
          const label = adv.cve ? `${adv.cve} (${adv.id})` : adv.id;
          const rangeNote = adv.versionIsRange
            ? ' (version déduite d’une plage déclarée sans lockfile — à confirmer avec la version installée).'
            : '';
          bb.addFinding(
            makeFinding({
              id: `A5:${adv.packageName}:${adv.id}`,
              ruleId: 'A5',
              title: `Dépendance avec avis public : ${adv.packageName}@${adv.version} (${label})`,
              q: 'P',
              s: sev,
              c: 'Dépendances',
              cwe: 'CWE-1104',
              ow: 'A06:2021',
              cv: sev === 'Critique' ? 9.0 : sev === 'Élevée' ? 7.5 : 5.9,
              agentId: 'architecture',
              file: pkgFile?.path || 'requirements.txt',
              line: 1,
              proof: `OSV.dev signale ${label} sur ${adv.packageName} ${adv.version} : ${adv.summary}${rangeNote}`,
              consequences:
                'L’exploitabilité réelle dépend de l’usage effectif de la fonction vulnérable dans votre code.',
              recommendation: `Mettre à jour ${adv.packageName} vers une version corrigée puis relancer vos tests.`,
              verification: `Consulter la fiche officielle OSV (${adv.id}) et vérifier la version exacte dans le lockfile.`,
            }),
          );
          findingsCount += 1;
        });
        bb.emit(
          'architecture',
          advisories.length ? 'w' : 'o',
          `OSV.dev : ${bb.osvQueried} paquet(s) analysé(s), ${advisories.length} avis public(s).`,
        );
      } else {
        bb.osvError = json.error || 'OSV.dev indisponible.';
        coverageNotes.push(`OSV.dev indisponible : ${bb.osvError}`);
        bb.emit('architecture', 'w', `OSV.dev indisponible (${bb.osvError}). Fallback local restreint.`);
      }
    } catch {
      bb.osvError = 'Échec réseau vers OSV.dev.';
      coverageNotes.push(bb.osvError);
      bb.emit('architecture', 'w', 'Échec réseau vers OSV.dev. Vérification locale restreinte.');
    }
  }

  // Fallback local check on well-known legacy advisories only if OSV failed
  if (!bb.osvOk && pkgFile) {
    const LEGACY_OLD: Record<string, [[number, number, number], string]> = {
      lodash: [[4, 17, 21], 'CVE-2021-23337'],
      minimist: [[1, 2, 6], 'CVE-2021-44906'],
      jsonwebtoken: [[9, 0, 0], 'CVE-2022-23529'],
      'node-fetch': [[2, 6, 7], 'CVE-2022-0235'],
    };
    depNames.forEach((n) => {
      const ref = LEGACY_OLD[n];
      const match = (bb.facts.deps[n] || '').match(/(\d+)\.(\d+)\.(\d+)/);
      if (!ref || !match) return;
      const [ma, mi, pa] = match.slice(1).map(Number);
      const [rma, rmi, rpa] = ref[0];
      if (ma < rma || (ma === rma && (mi < rmi || (mi === rmi && pa < rpa)))) {
        bb.addFinding(
          makeFinding({
            id: `A3:${pkgFile.path}:${n}`,
            ruleId: 'A3',
            title: `Version ancienne de ${n} (${ref[1]})`,
            q: 'P',
            s: 'Moyenne',
            c: 'Dépendances',
            cwe: 'CWE-1104',
            ow: 'A06:2021',
            cv: 6.5,
            agentId: 'architecture',
            file: pkgFile.path,
            line: 1,
            proof: `${n} ${bb.facts.deps[n]} est inférieure à ${ref[0].join('.')}, version corrigeant ${ref[1]}.`,
            consequences: 'Dépend de l’usage réel de la fonction concernée.',
            recommendation: `Mettre à jour ${n} puis relancer les tests.`,
            verification: 'Exécuter npm audit pour confirmer l’avis complet.',
          }),
        );
        findingsCount += 1;
      }
    });
  }

  // Unused dependencies check
  if (pkgFile) {
    const jsCorpus = bb.readableFiles
      .filter((f) => /^(js|jsx|ts|tsx|mjs|cjs)$/.test(getExt(f.path)))
      .map((f) => bb.strippedContents[f.path] || '')
      .join('\n');
    depNames
      .filter(
        (n) =>
          !/^(@types\/|eslint|prettier|typescript|jest|babel|webpack|nodemon|vite|mocha|vitest|tsx|autoprefixer|tailwindcss|dotenv)/.test(
            n,
          ) && !jsCorpus.includes(n),
      )
      .slice(0, 5)
      .forEach((n) => {
        bb.addFinding(
          makeFinding({
            id: `A4:${pkgFile.path}:${n}`,
            ruleId: 'A4',
            title: `Dépendance déclarée mais jamais importée : ${n}`,
            q: 'P',
            s: 'Faible',
            c: 'Dépendances',
            cwe: '—',
            ow: '—',
            cv: null,
            agentId: 'architecture',
            file: pkgFile.path,
            line: 1,
            proof: `Le nom « ${n} » n’apparaît dans aucun fichier source JS/TS lu (hors commentaires).`,
            consequences: 'Surface d’attaque et poids de déploiement potentiellement inutiles.',
            recommendation:
              'Retirer la dépendance si elle n’est ni chargée dynamiquement ni utilisée par un outil externe.',
            verification: 'Rechercher le paquet dans les fichiers de configuration et scripts.',
          }),
        );
        findingsCount += 1;
      });
  }

  // Build functional module cards
  bb.facts.modules = buildModuleCards(bb);

  // Build dynamic executable audit plan adapted to real discoveries
  const planItems: AuditPlanItem[] = [
    {
      id: 'plan-security',
      agentId: 'security',
      title: 'Audit de sécurité statique et secrets',
      reason:
        bb.envFiles.length > 0 || bb.facts.allRoutes.length > 0
          ? `${bb.envFiles.length} fichier(s) .env et ${bb.facts.allRoutes.length} route(s) HTTP nécessitent un examen approfondi.`
          : `Examen des ${bb.readableFiles.length} fichier(s) lisibles contre les règles S1–S13.`,
      required: false,
      enabled: true,
      scopeCount: bb.readableFiles.length,
    },
    {
      id: 'plan-quality',
      agentId: 'quality',
      title: 'Diagnostic qualité, fonctions longues et duplications',
      reason:
        bb.importCycles.length > 0
          ? `${bb.importCycles.length} cycle(s) d’import détecté(s) : vérifier la maintenabilité et les erreurs silencieuses.`
          : `Détection des exceptions silencieuses, duplications de blocs et fonctions longues.`,
      required: false,
      enabled: true,
      scopeCount: bb.readableFiles.length,
    },
    {
      id: 'plan-tests',
      agentId: 'tests',
      title: 'Vérification des tests et écarts README ↔ code',
      reason: bb.facts.readmePath
        ? `Confronter ${bb.facts.readmePath} au code réel, inventorier les tests et proposer des vérifications.`
        : 'Inventorier les tests présents et proposer des scénarios de vérification ciblés.',
      required: false,
      enabled: true,
      scopeCount: bb.facts.modules.length,
    },
    {
      id: 'plan-synthesis',
      agentId: 'synthesis',
      title: 'Consolidation, vérifications croisées et preuves SHA-256',
      reason:
        'Arbitrer les contradictions, fusionner les doublons et produire le rapport traçable.',
      required: true,
      enabled: true,
    },
  ];
  bb.planItems = planItems;
  bb.planLabels = planItems.map((p) => `${p.title} (${p.reason})`);

  // Functional understanding (optional AI synthesis with strict fallback)
  bb.explanation = buildLocalExplanation(bb);
  bb.explanationSource = 'local';
  if (bb.aiConsent) {
    bb.emit('architecture', 't', 'Synthèse fonctionnelle en cours…');
    try {
      const resp = await fetch('/api/ai/explain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          facts: {
            modules: bb.facts.modules.slice(0, 12).map((m) => ({
              nom: m.nom,
              operations: m.ops,
              declare: m.decl,
              tables: m.tables,
              protection: m.prot,
            })),
            fichiers: bb.facts.fichiers,
            langages: bb.facts.langages,
            pile: bb.facts.pile,
            points_entree: bb.facts.entrees,
            routes: bb.facts.routes,
            variables_env: bb.facts.variables_env,
            appels_externes: bb.facts.appels_externes,
            tables: bb.facts.tables,
            modules_centraux: bb.facts.modules_centraux,
            cycles_imports: bb.importCycles.map((c) => c.nodes.join(' -> ')),
            readme: bb.facts.readme,
          },
        }),
      });
      const json = (await resp.json()) as { text?: string; error?: string };
      if (resp.ok && json.text) {
        bb.explanation = json.text;
        bb.explanationSource = 'ai';
        hypotheses.push('Synthèse fonctionnelle IA marquée comme interprétation non exécutée.');
        bb.emit('architecture', 'o', 'Synthèse fonctionnelle générée (hypothèses identifiées).');
      } else {
        bb.explanationError = json.error || 'Synthèse IA indisponible.';
        bb.emit(
          'architecture',
          'w',
          `Synthèse IA indisponible (${bb.explanationError}) — synthèse déterministe conservée.`,
        );
      }
    } catch {
      bb.explanationError = 'Erreur réseau vers le service IA.';
      bb.emit('architecture', 'w', 'Service IA injoignable — synthèse déterministe conservée.');
    }
  } else {
    bb.emit('architecture', 'o', 'Mode local : aucun extrait envoyé à l’API IA.');
  }

  bb.emit(
    'architecture',
    'o',
    `${bb.facts.modules.length} module(s) cartographié(s) · Plan adaptable préparé (${planItems.length} mission(s)).`,
  );
  bb.notifyUnderstanding();

  const env: AgentEnvelope = {
    agentId: 'architecture',
    status: coverageNotes.length > 0 ? 'partial' : 'succeeded',
    durationMs: Math.round(performance.now() - start),
    factsSummary: `${resolvedEdges.length} liens résolus · ${bb.importCycles.length} cycle(s) · ${bb.facts.modules.length} module(s)`,
    findingsCount,
    hypotheses,
    coverageNotes,
    verificationRequestsEmitted: emittedReqs,
  };
  bb.recordEnvelope(env);
  return env;
}

/**
 * Answers cross-agent verification requests addressed to Architecture & Dependencies.
 */
export function resolveArchitectureVerification(
  bb: AuditBlackboard,
  req: VerificationRequest,
): VerificationResolution {
  const start = performance.now();

  if (req.kind === 'CHECK_UPSTREAM_AUTH') {
    const guards = bb.upstreamGuards.get(req.targetFile) || [];
    if (guards.length > 0) {
      const g = guards[0];
      return {
        requestId: req.id,
        fromAgent: req.fromAgent,
        toAgent: 'architecture',
        targetFile: req.targetFile,
        kind: req.kind,
        outcome: 'CONTRADICTED',
        summary: `Garde d’accès amont trouvé dans ${g.guardFile} sur « ${g.mountPath} » (${g.guardedBy}).`,
        evidenceNote: `Graphe d’imports : ${g.guardFile} → ${req.targetFile}. Efficacité dynamique non testée.`,
        durationMs: Math.round(performance.now() - start),
      };
    }
    const importers = bb.importersByTarget.get(req.targetFile) || [];
    return {
      requestId: req.id,
      fromAgent: req.fromAgent,
      toAgent: 'architecture',
      targetFile: req.targetFile,
      kind: req.kind,
      outcome: 'CONFIRMED',
      summary: `Aucun middleware d’authentification amont détecté dans ${importers.length || 0} fichier(s) importateur(s).`,
      evidenceNote: importers.length
        ? `Importé par : ${importers.join(', ')}`
        : 'Aucun importateur relatif résolu.',
      durationMs: Math.round(performance.now() - start),
    };
  }

  if (req.kind === 'CHECK_MODULE_COUPLING') {
    const importers = bb.importersByTarget.get(req.targetFile) || [];
    return {
      requestId: req.id,
      fromAgent: req.fromAgent,
      toAgent: 'architecture',
      targetFile: req.targetFile,
      kind: req.kind,
      outcome: importers.length >= 2 ? 'CONFIRMED' : 'INCONCLUSIVE',
      summary: `${req.targetFile} est importé par ${importers.length} module(s) interne(s).`,
      evidenceNote: importers.length ? importers.join(', ') : 'Couplage entrant nul.',
      durationMs: Math.round(performance.now() - start),
    };
  }

  return {
    requestId: req.id,
    fromAgent: req.fromAgent,
    toAgent: 'architecture',
    targetFile: req.targetFile,
    kind: req.kind,
    outcome: 'INCONCLUSIVE',
    summary: 'Vérification non prise en charge par Architecture.',
    evidenceNote: 'Type de requête non mappé.',
    durationMs: Math.round(performance.now() - start),
  };
}
