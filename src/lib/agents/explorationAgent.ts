import type { VerificationRequest, VerificationResolution } from '../../types/audit';
import type { AgentEnvelope, AuditBlackboard } from './blackboard';
import {
  IGNORE_RE,
  LANG_MAP,
  SKIP_RE,
  STACK_MARKERS,
  TEXT_EXT_RE,
  getExt,
  isExampleOrFixturePath,
  isTestFilePath,
  sha256,
  stripCommentsPreserveLines,
} from './codeUtils';
import { makeFinding } from './rules';

export async function runExplorationAgent(bb: AuditBlackboard): Promise<AgentEnvelope> {
  const start = performance.now();
  const coverageNotes: string[] = [];
  const hypotheses: string[] = [];
  let findingsCount = 0;

  bb.emit('exploration', 't', `Inventaire du projet « ${bb.projectName} »…`);

  const all = bb.virtualFiles.filter((f) => !IGNORE_RE.test(f.path));
  bb.allFiles = all;
  bb.knownPaths = new Set(all.map((f) => f.path));
  const notFetched = all.filter((f) => f.notFetched);
  bb.notFetchedCount = notFetched.length;
  bb.oversizedCount = all.filter((f) => !f.notFetched && f.size > 300000).length;

  const eligible = all.filter(
    (f) => !f.notFetched && TEXT_EXT_RE.test(f.path) && !SKIP_RE.test(f.path) && f.size <= 300000,
  );
  const candidates = eligible.slice(0, 1500);

  if (eligible.length > 1500) {
    coverageNotes.push(
      `Nombre de fichiers lisibles plafonné à 1 500 (${eligible.length - 1500} ignoré(s)).`,
    );
    bb.addMissingInfo(
      `${eligible.length - 1500} fichier(s) non lus (plafond de 1 500 fichiers atteint).`,
    );
  }
  if (bb.notFetchedCount > 0) {
    coverageNotes.push(`${bb.notFetchedCount} fichier(s) distant(s) non téléchargé(s).`);
    bb.addMissingInfo(
      `${bb.notFetchedCount} fichier(s) distant(s) n’ont pas été téléchargés (limite de récupération réseau).`,
    );
  }
  if (bb.oversizedCount > 0) {
    coverageNotes.push(`${bb.oversizedCount} fichier(s) > 300 Ko ignoré(s).`);
    bb.addMissingInfo(`${bb.oversizedCount} fichier(s) volumineux (> 300 Ko) ignoré(s).`);
  }

  for (const f of candidates) {
    try {
      const content = await f.read();
      bb.fileContents[f.path] = content;
      bb.strippedContents[f.path] = stripCommentsPreserveLines(content, getExt(f.path));
    } catch {
      coverageNotes.push(`Fichier illisible ignoré : ${f.path}`);
    }
  }

  bb.readableFiles = candidates.filter((f) => typeof bb.fileContents[f.path] === 'string');
  bb.skippedCount = Math.max(0, bb.virtualFiles.length - bb.readableFiles.length);

  // Compute deterministic SHA-256 fingerprint for ALL readable files in bounded batches
  const HASH_BATCH = 50;
  for (let i = 0; i < bb.readableFiles.length; i += HASH_BATCH) {
    const batch = bb.readableFiles.slice(i, i + HASH_BATCH);
    await Promise.all(
      batch.map(async (f) => {
        bb.fileHashes[f.path] = await sha256(bb.fileContents[f.path]);
      }),
    );
  }

  // Language inventory
  const langages: Record<string, number> = {};
  for (const f of all) {
    const l = LANG_MAP[getExt(f.path)];
    if (l) langages[l] = (langages[l] || 0) + 1;
  }

  // Multi-manifest (monorepo) package & Python manifest parsing
  const pkgFiles = bb.readableFiles
    .filter((f) => /(^|\/)package\.json$/.test(f.path))
    .sort((a, b) => a.path.length - b.path.length);
  const pkgFile = pkgFiles[0];

  const manifests: Array<{ path: string; type: 'npm' | 'python' }> = [];
  const deps: Record<string, string> = {};
  let rootScripts: Record<string, string> = {};
  let rootMain: string | undefined;

  for (const pf of pkgFiles) {
    manifests.push({ path: pf.path, type: 'npm' });
    try {
      const parsed = JSON.parse(bb.fileContents[pf.path] || '{}') as {
        main?: string;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        scripts?: Record<string, string>;
      };
      if (pf === pkgFile) {
        rootScripts = parsed.scripts || {};
        rootMain = parsed.main;
      }
      for (const [k, v] of Object.entries(parsed.dependencies || {})) {
        if (!deps[k]) deps[k] = v;
      }
      for (const [k, v] of Object.entries(parsed.devDependencies || {})) {
        if (!deps[k]) deps[k] = v;
      }
    } catch {
      bb.addMissingInfo(`Manifeste ${pf.path} invalide (JSON illisible).`);
    }
  }

  const pile = STACK_MARKERS.filter(([pkg]) => Boolean(deps[pkg])).map(([, label]) => label);

  const reqFiles = bb.readableFiles.filter((f) =>
    /(^|\/)(requirements\.txt|pyproject\.toml)$/.test(f.path),
  );
  const pyDeps: Array<{ name: string; version: string }> = [];
  const seenPy = new Set<string>();
  for (const rf of reqFiles) {
    manifests.push({ path: rf.path, type: 'python' });
    const raw = bb.fileContents[rf.path] || '';
    const lines = raw.split('\n');
    for (const line of lines) {
      const clean = line.trim().split('#')[0].trim();
      const m = clean.match(/^["']?([A-Za-z0-9._-]+)\s*[=~><!]+\s*([0-9][A-Za-z0-9._-]*)/);
      if (m && !seenPy.has(m[1].toLowerCase())) {
        seenPy.add(m[1].toLowerCase());
        pyDeps.push({ name: m[1], version: m[2] });
      }
    }
    for (const fw of ['flask', 'django', 'fastapi']) {
      if (new RegExp(`^\\s*["']?${fw}\\b`, 'im').test(raw)) {
        pile.push(fw.charAt(0).toUpperCase() + fw.slice(1));
      }
    }
  }

  const entrees = [rootMain]
    .concat(
      bb.readableFiles
        .filter((f) => /(^|\/)(index|main|app|server|App)\.(js|ts|py|jsx|tsx)$/.test(f.path))
        .map((f) => f.path),
    )
    .filter((v, i, arr): v is string => Boolean(v) && arr.indexOf(v) === i)
    .slice(0, 6);

  const rd = bb.readableFiles.find((f) => /(^|\/)readme\.md$/i.test(f.path));
  const hasDeployConfig = all.some((f) =>
    /(Dockerfile|docker-compose|vercel\.json|netlify\.toml|fly\.toml|render\.yaml|\.github\/workflows)/i.test(
      f.path,
    ),
  );
  const hasDbSchema = all.some((f) =>
    /(schema\.prisma|schema\.sql|migrations?\/|\.sql$)/i.test(f.path),
  );
  bb.hasGitignore = all.some((f) => /(^|\/)\.gitignore$/.test(f.path));
  bb.hasLockfile = all.some((f) =>
    /(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$/i.test(f.path),
  );

  // Extract env vars, external endpoints, tables, routes (comment-stripped for precision)
  const allRoutes: string[] = [];
  const envSet = new Set<string>();
  const extSet = new Set<string>();
  const tablesSet = new Set<string>();

  for (const f of bb.readableFiles) {
    const e = getExt(f.path);
    if (!/^(js|jsx|ts|tsx|mjs|cjs|py)$/.test(e)) continue;
    const content = bb.strippedContents[f.path] || '';
    let m: RegExpExecArray | null;

    const r1 = /\b(?:app|router|\w+Router)\.(get|post|put|patch|delete)\(\s*["'`]([^"'`]+)["'`]/g;
    while ((m = r1.exec(content))) {
      allRoutes.push(`${m[1].toUpperCase()} ${m[2]} (${f.path})`);
    }
    const r2 = /@(?:app|router|bp)\.(get|post|put|delete|route)\(\s*["']([^"']+)["']/g;
    while ((m = r2.exec(content))) {
      allRoutes.push(`${m[1].toUpperCase()} ${m[2]} (${f.path})`);
    }
    const rEnv = /process\.env\.(\w+)|os\.environ(?:\.get)?[([]\s*["'](\w+)["']/g;
    while ((m = rEnv.exec(content))) {
      envSet.add(m[1] || m[2]);
    }
    const rExt = /(?:fetch|axios\.\w+|requests\.\w+)\(\s*["'`](https?:\/\/[^"'`/]+)/g;
    while ((m = rExt.exec(content))) {
      extSet.add(m[1]);
    }
    const rTb = /\.from\(\s*["'](\w+)["']\)|\b(?:FROM|INTO|UPDATE)\s+([a-z_][a-z0-9_]*)/gi;
    while ((m = rTb.exec(content))) {
      const tb = (m[1] || m[2] || '').toLowerCase();
      if (tb && !/^(select|where|values|set|the|null|import|export|const|let)$/.test(tb)) {
        tablesSet.add(tb);
      }
    }
  }

  bb.facts = {
    fichiers: all.length,
    langages,
    deps,
    pyDeps,
    pile: [...new Set(pile)],
    scripts: rootScripts,
    entrees,
    edges: [],
    resolvedEdges: [],
    importCycles: [],
    allRoutes,
    routes: allRoutes.slice(0, 40),
    variables_env: [...envSet].slice(0, 25),
    appels_externes: [...extSet].slice(0, 15),
    tables: [...tablesSet].slice(0, 20),
    modules_centraux: [],
    readme: rd ? (bb.fileContents[rd.path] || '').slice(0, 2500) : '',
    readmePath: rd?.path,
    modules: [],
    hasDeployConfig,
    hasDbSchema,
    hasPkgJson: pkgFiles.length > 0,
    manifests,
  };

  if (!rd) {
    bb.addMissingInfo('Aucun README détecté : le rôle métier du projet repose sur des hypothèses.');
    hypotheses.push('Rôle fonctionnel global non documenté (README absent).');
  }
  if (!hasDeployConfig) {
    bb.addMissingInfo('Configuration de déploiement absente (HTTPS / en-têtes prod non vérifiables).');
  }
  if (!hasDbSchema) {
    bb.addMissingInfo('Schéma de base de données absent.');
  }

  // Flag sensitive .env files (real presence -> DÉMONTRÉ)
  bb.envFiles = all.filter((f) =>
    /(^|\/)\.env(\.(local|production|development))?$/.test(f.path),
  );
  for (const f of bb.envFiles) {
    bb.addFinding(
      makeFinding({
        id: `E1:${f.path}:1`,
        ruleId: 'E1',
        title: 'Fichier d’environnement présent dans le projet',
        q: 'D',
        s: 'Élevée',
        c: 'Sécurité',
        cwe: 'CWE-538',
        ow: 'A05:2021',
        cv: 7.5,
        agentId: 'exploration',
        file: f.path,
        line: 1,
        proof: `Le fichier ${f.path} est présent dans les sources fournies.`,
        consequences: 'Les secrets qu’il contient risquent d’être versionnés ou exposés.',
        recommendation:
          'Retirer ce fichier du dépôt, l’ajouter à .gitignore et renouveler les clés qu’il contient.',
        verification: 'Vérifier la liste des fichiers suivis par Git (git ls-files).',
      }),
    );
    findingsCount += 1;
    bb.emit('exploration', 'e', `Fichier sensible repéré : ${f.path}`);
  }

  if (!bb.hasGitignore) {
    bb.addFinding(
      makeFinding({
        id: 'E2:.gitignore:0',
        ruleId: 'E2',
        title: 'Aucun fichier .gitignore détecté',
        q: 'D',
        s: 'Faible',
        c: 'Qualité',
        cwe: 'CWE-538',
        ow: '—',
        cv: null,
        agentId: 'exploration',
        file: '.gitignore',
        line: null,
        proof: 'Aucun fichier .gitignore présent à la racine ou dans les sous-dossiers.',
        consequences: 'Risque d’ajouter accidentellement node_modules ou des fichiers .env au dépôt.',
        recommendation: 'Créer un fichier .gitignore adapté à la pile technique.',
        verification: 'Lister les fichiers présents à la racine du dépôt.',
      }),
    );
    findingsCount += 1;
    bb.emit('exploration', 'w', 'Aucun fichier .gitignore trouvé.');
  }

  bb.emit(
    'exploration',
    'o',
    `${all.length} fichier(s) inventorié(s), ${bb.readableFiles.length} lisible(s), ${Object.keys(bb.fileHashes).length} empreinte(s) SHA-256 calculée(s), ${manifests.length} manifeste(s). Pile : ${bb.facts.pile.join(', ') || 'non identifiée'}.`,
  );

  const env: AgentEnvelope = {
    agentId: 'exploration',
    status: coverageNotes.length > 0 ? 'partial' : 'succeeded',
    durationMs: Math.round(performance.now() - start),
    factsSummary: `${bb.readableFiles.length}/${all.length} fichiers lus · ${allRoutes.length} route(s) · ${entrees.length} point(s) d’entrée`,
    findingsCount,
    hypotheses,
    coverageNotes,
    verificationRequestsEmitted: 0,
  };
  bb.recordEnvelope(env);
  return env;
}

/**
 * Answers cross-agent verification requests addressed to Exploration & Inventory.
 */
export function resolveExplorationVerification(
  bb: AuditBlackboard,
  req: VerificationRequest,
): VerificationResolution {
  const start = performance.now();
  if (req.kind === 'CHECK_FILE_TRACKING') {
    const isExample = isExampleOrFixturePath(req.targetFile);
    const isTest = isTestFilePath(req.targetFile);
    const hasHash = Boolean(bb.fileHashes[req.targetFile]);
    if (isExample || isTest) {
      return {
        requestId: req.id,
        fromAgent: req.fromAgent,
        toAgent: 'exploration',
        targetFile: req.targetFile,
        kind: req.kind,
        outcome: 'CONTRADICTED',
        summary: `${req.targetFile} est classé fichier de ${isTest ? 'test' : 'démonstration/exemple'}.`,
        evidenceNote: `Inventaire : isTest=${isTest}, isExample=${isExample}, .gitignore=${bb.hasGitignore}.`,
        durationMs: Math.round(performance.now() - start),
      };
    }
    return {
      requestId: req.id,
      fromAgent: req.fromAgent,
      toAgent: 'exploration',
      targetFile: req.targetFile,
      kind: req.kind,
      outcome: 'CONFIRMED',
      summary: `${req.targetFile} est un fichier applicatif actif${bb.hasGitignore ? '' : ' (sans .gitignore détecté)'}.`,
      evidenceNote: hasHash
        ? `SHA-256 : ${bb.fileHashes[req.targetFile].slice(0, 12)}… · .gitignore=${bb.hasGitignore}.`
        : `Fichier présent dans l’inventaire (.gitignore=${bb.hasGitignore}).`,
      durationMs: Math.round(performance.now() - start),
    };
  }

  return {
    requestId: req.id,
    fromAgent: req.fromAgent,
    toAgent: 'exploration',
    targetFile: req.targetFile,
    kind: req.kind,
    outcome: 'INCONCLUSIVE',
    summary: 'Vérification non prise en charge par Exploration.',
    evidenceNote: 'Type de requête non mappé.',
    durationMs: Math.round(performance.now() - start),
  };
}
