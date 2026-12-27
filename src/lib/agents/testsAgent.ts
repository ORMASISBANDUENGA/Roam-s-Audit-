import type {
  ProposedTestCase,
  VerificationRequest,
  VerificationResolution,
} from '../../types/audit';
import type { AgentEnvelope, AuditBlackboard, TestIndexEntry } from './blackboard';
import {
  getExt,
  isTestFilePath,
  normalize,
  resolveImportPath,
  shortFileLabel,
} from './codeUtils';
import { makeFinding } from './rules';

function buildTestIndex(bb: AuditBlackboard): TestIndexEntry[] {
  const entries: TestIndexEntry[] = [];
  for (const f of bb.readableFiles) {
    if (!isTestFilePath(f.path)) continue;
    const raw = bb.fileContents[f.path] || '';
    const importedTargets: string[] = [];
    const rImp = /(?:from|require\()\s*["'](\.{1,2}\/[^"']+)["']/g;
    let m: RegExpExecArray | null;
    while ((m = rImp.exec(raw))) {
      const target = resolveImportPath(f.path, m[1], bb.knownPaths);
      if (target) importedTargets.push(target);
    }
    entries.push({
      filePath: f.path,
      importedTargets,
      normalizedText: normalize(raw),
    });
  }
  return entries;
}

function findMatchingTests(bb: AuditBlackboard, targetFile: string): TestIndexEntry[] {
  const label = normalize(shortFileLabel(targetFile));
  return bb.testIndex.filter(
    (t) =>
      t.importedTargets.includes(targetFile) ||
      (label.length >= 4 && t.normalizedText.includes(label)),
  );
}

/**
 * Generates concrete, non-executed verification test cases for high-priority findings.
 */
export function buildProposedTests(
  bb: AuditBlackboard,
  sourceFindings = bb.rawFindings,
): ProposedTestCase[] {
  const proposals: ProposedTestCase[] = [];
  const seenKey = new Set<string>();

  for (const f of sourceFindings) {
    if (f.q === 'E') continue;
    if (proposals.length >= 10) break;
    const key = `${f.ruleId}:${f.f}`;
    if (seenKey.has(key)) continue;

    if (f.ruleId === 'S9') {
      seenKey.add(key);
      proposals.push({
        id: `TC-${String(proposals.length + 1).padStart(3, '0')}`,
        findingId: f.id,
        targetFile: f.f,
        title: `Vérifier le refus d’accès non authentifié sur ${f.f}`,
        type: 'Sécurité',
        objective: 'Confirmer ou infirmer qu’un utilisateur sans rôle admin est bloqué.',
        steps: [
          `Appeler la route définie dans ${f.f}:${f.l || 1} sans en-tête Authorization.`,
          'Répéter l’appel avec un jeton de compte standard (non administrateur).',
          'Vérifier que les données sensibles ne sont pas retournées.',
        ],
        expectedResult: 'Statut HTTP 401 sans jeton, puis 403 avec un compte standard.',
        executed: false,
      });
    } else if (f.ruleId === 'S4') {
      seenKey.add(key);
      proposals.push({
        id: `TC-${String(proposals.length + 1).padStart(3, '0')}`,
        findingId: f.id,
        targetFile: f.f,
        title: `Tester la résistance aux entrées SQL spéciales dans ${f.f}`,
        type: 'Sécurité',
        objective: 'Vérifier si la requête concaténée peut être altérée par une entrée.',
        steps: [
          `Envoyer une valeur de test contenant une apostrophe (ex. test'test) vers la fonction dans ${f.f}:${f.l || 1}.`,
          'Envoyer une charge booléenne inoffensive en environnement de test isolé.',
        ],
        expectedResult:
          'Aucune erreur SQL brute ni modification du nombre de lignes retournées (requête paramétrée).',
        executed: false,
      });
    } else if (f.ruleId === 'S12') {
      seenKey.add(key);
      proposals.push({
        id: `TC-${String(proposals.length + 1).padStart(3, '0')}`,
        findingId: f.id,
        targetFile: f.f,
        title: `Vérifier le filtrage des arguments de commande dans ${f.f}`,
        type: 'Sécurité',
        objective: 'Confirmer qu’aucun métacaractère shell n’est interprété.',
        steps: [
          `Passer une valeur hors liste blanche (ex. "csv;echo_test") à la fonction de ${f.f}:${f.l || 1}.`,
          'Observer si le paramètre est rejeté avant l’appel système.',
        ],
        expectedResult: 'Validation stricte rejetant la valeur avant toute exécution.',
        executed: false,
      });
    } else if (f.ruleId === 'S5') {
      seenKey.add(key);
      proposals.push({
        id: `TC-${String(proposals.length + 1).padStart(3, '0')}`,
        findingId: f.id,
        targetFile: f.f,
        title: `Contrôler l’en-tête CORS face à une origine tierce (${f.f})`,
        type: 'Intégration',
        objective: 'Vérifier que les origines non autorisées sont refusées.',
        steps: [
          'Envoyer une requête OPTIONS avec Origin: https://evil.example.',
          'Inspecter Access-Control-Allow-Origin et Access-Control-Allow-Credentials.',
        ],
        expectedResult: 'L’origine étrangère n’est pas acceptée, surtout avec credentials.',
        executed: false,
      });
    } else if (f.ruleId === 'S8') {
      seenKey.add(key);
      proposals.push({
        id: `TC-${String(proposals.length + 1).padStart(3, '0')}`,
        findingId: f.id,
        targetFile: f.f,
        title: `Vérifier le rejet d’un certificat TLS invalide (${f.f})`,
        type: 'Sécurité',
        objective: 'Confirmer la réactivation de la vérification TLS.',
        steps: [
          'Pointer le client vers un serveur de test doté d’un certificat auto-signé non approuvé.',
          'Vérifier que la connexion échoue explicitement.',
        ],
        expectedResult: 'Erreur de vérification de certificat (connexion refusée).',
        executed: false,
      });
    } else if (f.ruleId === 'S6') {
      seenKey.add(key);
      proposals.push({
        id: `TC-${String(proposals.length + 1).padStart(3, '0')}`,
        findingId: f.id,
        targetFile: f.f,
        title: `Tester l’échappement HTML dans ${f.f}`,
        type: 'Unitaire',
        objective: 'Vérifier qu’une balise HTML utilisateur n’est pas exécutée.',
        steps: [
          `Fournir la chaîne inoffensive "<b>test</b>" à l’affichage de ${f.f}:${f.l || 1}.`,
          'Vérifier qu’elle est affichée comme texte brut ou assainie.',
        ],
        expectedResult: 'Aucun nœud HTML ou gestionnaire d’événement injecté.',
        executed: false,
      });
    } else if (f.ruleId === 'T2') {
      seenKey.add(key);
      proposals.push({
        id: `TC-${String(proposals.length + 1).padStart(3, '0')}`,
        findingId: f.id,
        targetFile: f.f,
        title: 'Vérifier l’existence réelle de la fonctionnalité documentée',
        type: 'Fonctionnel',
        objective: 'Confirmer ou écarter l’écart détecté entre README et code.',
        steps: [
          'Identifier l’écran, la route ou la commande correspondant à la promesse du README.',
          'Exécuter le parcours nominal dans un environnement local.',
        ],
        expectedResult: 'Comportement conforme au README ou mise à jour de la documentation.',
        executed: false,
      });
    }
  }

  return proposals;
}

export async function runTestsAgent(bb: AuditBlackboard): Promise<AgentEnvelope> {
  const start = performance.now();
  const coverageNotes: string[] = [
    'Aucun test du projet soumis n’est exécuté (absence de sandbox isolée active).',
  ];
  let findingsCount = 0;

  bb.emit(
    'tests',
    't',
    'Inventaire des fichiers de tests, cartographie tests ↔ modules et contrôle README ↔ code…',
  );

  bb.testIndex = buildTestIndex(bb);
  const hasTests = bb.testIndex.length > 0;

  if (bb.readableFiles.length > 0 && !hasTests) {
    bb.addFinding(
      makeFinding({
        id: 'T1:tests:0',
        ruleId: 'T1',
        title: 'Aucun fichier de test automatisé détecté',
        q: 'D',
        s: 'Moyenne',
        c: 'Fonctionnel',
        cwe: 'CWE-1059',
        ow: '—',
        cv: null,
        agentId: 'tests',
        file: '—',
        line: null,
        proof: 'Aucun fichier .test/.spec ni dossier tests/ trouvé dans le projet.',
        consequences:
          'Les régressions fonctionnelles ou de sécurité ne sont pas détectées automatiquement.',
        recommendation:
          'Ajouter des tests unitaires et d’intégration sur les routes et règles critiques.',
        verification: 'Lister les fichiers de test présents dans le dépôt.',
      }),
    );
    findingsCount += 1;
    bb.addMissingInfo('Aucun test automatisé présent dans le projet.');
    bb.emit('tests', 'w', 'Aucun test automatisé détecté.');
  } else {
    bb.emit('tests', 'o', `${bb.testIndex.length} fichier(s) de test inventorié(s) (non exécutés).`);
  }

  // Uncovered sensitive modules (T3)
  const uncoveredSensitive = bb.facts.modules.filter(
    (m) => m.ops.length > 0 && !m.tst && /(auth|admin|user|pay|order|bill|account)/i.test(m.nom),
  );
  for (const mod of uncoveredSensitive.slice(0, 3)) {
    const file = mod.fichiers[0] || '—';
    bb.addFinding(
      makeFinding({
        id: `T3:${mod.nom}:${file}`,
        ruleId: 'T3',
        title: `Module sensible sans test associé : ${mod.nom}`,
        q: 'P',
        s: 'Faible',
        c: 'Fonctionnel',
        cwe: 'CWE-1059',
        ow: '—',
        cv: null,
        agentId: 'tests',
        file,
        line: 1,
        proof: `Aucun fichier de test ne semble importer ou référencer le module « ${mod.nom} » (${mod.ops.length} route(s)).`,
        consequences: 'Les contrôles critiques du module risquent de régresser sans alerte.',
        recommendation: `Ajouter des tests d’intégration couvrant les cas nominaux et d’accès refusé de « ${mod.nom} ».`,
        verification: 'Exécuter une suite de tests avec rapport de couverture.',
      }),
    );
    findingsCount += 1;
  }

  // README feature claims vs code body
  const codeBodyNorm = normalize(
    bb.readableFiles
      .filter((f) => getExt(f.path) !== 'md')
      .map((f) => bb.fileContents[f.path] || '')
      .join('\n'),
  );

  if (bb.facts.readmePath && bb.fileContents[bb.facts.readmePath]) {
    const stop = new Set([
      'avec',
      'dans',
      'pour',
      'cette',
      'votre',
      'leurs',
      'sont',
      'elle',
      'elles',
      'aussi',
      'plus',
      'tout',
      'tous',
      'gestion',
      'automatique',
      'par',
      'des',
      'les',
      'une',
      'avec',
    ]);
    const lines = bb.fileContents[bb.facts.readmePath].split('\n');
    let inFeatures = false;
    lines.forEach((line, idx) => {
      if (/^#+\s*/.test(line)) {
        inFeatures = /(fonctionnalit|features|fonctions|caracteristiques)/i.test(normalize(line));
      } else if (inFeatures) {
        const m = line.match(/^\s*[-*]\s+(.*)/);
        if (!m) return;
        const keywords = [
          ...new Set(
            normalize(m[1])
              .replace(/[^a-z0-9 ]/g, ' ')
              .split(/\s+/)
              .filter((w) => w.length >= 5 && !stop.has(w)),
          ),
        ].slice(0, 4);
        if (keywords.length < 2) return;
        const matched = keywords.filter((w) => codeBodyNorm.includes(w)).length;
        if (matched <= Math.floor(keywords.length / 3)) {
          bb.addFinding(
            makeFinding({
              id: `T2:${bb.facts.readmePath}:${idx + 1}`,
              ruleId: 'T2',
              title: 'Hypothèse documentaire à vérifier (README ↔ code)',
              q: 'I',
              s: 'Informatif',
              c: 'Fonctionnel',
              cwe: '—',
              ow: '—',
              cv: null,
              agentId: 'tests',
              file: bb.facts.readmePath!,
              line: idx + 1,
              proof: `« ${m[1].slice(0, 100)} » : ${keywords.length - matched} mot(s)-clé(s) sur ${keywords.length} non retrouvé(s) littéralement (synonymes ou vocabulaire technique différents possibles).`,
              consequences: 'Écart documentaire potentiel ou simple différence de terminologie entre README et code.',
              recommendation: 'Vérifier manuellement si cette fonctionnalité existe sous un autre nom ou mettre à jour le README.',
              verification: 'Exécuter le parcours utilisateur annoncé dans un environnement local.',
              code: [m[1].slice(0, 150)],
              hl: 0,
              proofScope: 'fact',
            }),
          );
          findingsCount += 1;
          bb.emit(
            'tests',
            't',
            `Hypothèse documentaire README ↔ code : « ${m[1].slice(0, 60)} ».`,
          );
        }
      }
    });
  }

  const env: AgentEnvelope = {
    agentId: 'tests',
    status: 'partial',
    durationMs: Math.round(performance.now() - start),
    factsSummary: `${bb.testIndex.length} fichier(s) test · ${findingsCount} constat(s) fonctionnel(s)`,
    findingsCount,
    hypotheses: ['Couverture comportementale non confirmée sans exécution réelle.'],
    coverageNotes,
    verificationRequestsEmitted: 0,
  };
  bb.recordEnvelope(env);
  return env;
}

/**
 * Answers cross-agent verification requests addressed to Functional Tests.
 */
export function resolveTestsVerification(
  bb: AuditBlackboard,
  req: VerificationRequest,
): VerificationResolution {
  const start = performance.now();
  if (req.kind === 'CHECK_TEST_COVERAGE') {
    if (bb.testIndex.length === 0) {
      return {
        requestId: req.id,
        fromAgent: req.fromAgent,
        toAgent: 'tests',
        targetFile: req.targetFile,
        kind: req.kind,
        outcome: 'MISSING_DATA',
        summary: `Aucun fichier de test détecté dans le projet pour couvrir ${req.targetFile}.`,
        evidenceNote: 'Inventaire des tests = 0 fichier. Un test de vérification est proposé.',
        durationMs: Math.round(performance.now() - start),
      };
    }
    const matches = findMatchingTests(bb, req.targetFile);
    if (matches.length > 0) {
      return {
        requestId: req.id,
        fromAgent: req.fromAgent,
        toAgent: 'tests',
        targetFile: req.targetFile,
        kind: req.kind,
        outcome: 'CONFIRMED',
        summary: `${matches.length} fichier(s) de test référence(nt) ${req.targetFile} (non exécuté(s)).`,
        evidenceNote: matches.map((m) => m.filePath).join(', '),
        durationMs: Math.round(performance.now() - start),
      };
    }
    return {
      requestId: req.id,
      fromAgent: req.fromAgent,
      toAgent: 'tests',
      targetFile: req.targetFile,
      kind: req.kind,
      outcome: 'INCONCLUSIVE',
      summary: `Aucune référence directe trouvée dans les ${bb.testIndex.length} fichier(s) de test inventorié(s) pour ${req.targetFile}.`,
      evidenceNote:
        'Un test d’intégration ou end-to-end pourrait couvrir indirectement ce fichier ; un test ciblé est proposé.',
      durationMs: Math.round(performance.now() - start),
    };
  }

  return {
    requestId: req.id,
    fromAgent: req.fromAgent,
    toAgent: 'tests',
    targetFile: req.targetFile,
    kind: req.kind,
    outcome: 'INCONCLUSIVE',
    summary: 'Vérification non prise en charge par Tests fonctionnels.',
    evidenceNote: 'Type de requête non mappé.',
    durationMs: Math.round(performance.now() - start),
  };
}
