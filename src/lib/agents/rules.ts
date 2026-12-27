import type {
  AgentId,
  Category,
  Certainty,
  Finding,
  Severity,
} from '../../types/audit';
import { AGENT_BY_ID } from './registry';
import {
  computeFindingFingerprint,
  isPlaceholderSecret,
  redactSnippetLines,
} from './codeUtils';

export interface StaticRule {
  id: string;
  title: string;
  q: Certainty;
  s: Severity;
  c: Category;
  cwe: string;
  ow: string;
  cv: number | null;
  agentId: AgentId;
  re: RegExp;
  cs: string;
  r: string;
  v: string;
  secret?: boolean;
  codeOnly?: boolean;
  includeMd?: boolean;
  scanComments?: boolean;
  proofScope?: 'fact' | 'defect' | 'exploit';
}

/**
 * Hardened static detection rules.
 * Epistemological discipline:
 * - Rules that can match placeholders/docs or require dataflow confirmation start at 'P' (Probable).
 * - 'D' (Démontré) is strictly reserved for unambiguous syntactic/configuration facts (proofScope: 'fact' | 'defect')
 *   and never claims exploitability without dynamic proof.
 */
export const STATIC_RULES: StaticRule[] = [
  {
    id: 'S1',
    title: 'Secret potentiellement codé en dur',
    q: 'P',
    s: 'Critique',
    c: 'Sécurité',
    cwe: 'CWE-798',
    ow: 'A07:2021',
    cv: 9.1,
    agentId: 'security',
    re: /(api[_-]?key|jwt[_-]?secret|client[_-]?secret|secret|passwd|password|private[_-]?key)["']?\s*[:=]\s*["'][A-Za-z0-9_\-/+=.]{12,}["']/i,
    cs: 'Toute personne ayant accès au dépôt ou au build peut réutiliser ce secret.',
    r: 'Révoquer le secret s’il est actif, le déplacer dans une variable d’environnement serveur et purger l’historique Git.',
    v: 'Vérifier si la valeur est réelle ou factice et contrôler sa révocation auprès du service concerné.',
    secret: true,
    codeOnly: true,
  },
  {
    id: 'S2',
    title: 'Clé ou jeton à format connu',
    q: 'D',
    s: 'Critique',
    c: 'Sécurité',
    cwe: 'CWE-798',
    ow: 'A07:2021',
    cv: 9.1,
    agentId: 'security',
    re: /(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{10,})/,
    cs: 'Accès direct non autorisé au service cloud, API ou dépôt associé.',
    r: 'Révoquer la clé exposée, émettre un nouvel identifiant et ajouter une détection pré-commit.',
    v: 'Tester le rejet de l’ancienne clé après révocation (la validité active n’est pas testée statiquement).',
    secret: true,
    proofScope: 'fact',
  },
  {
    id: 'S3',
    title: 'Évaluation dynamique de code',
    q: 'P',
    s: 'Élevée',
    c: 'Sécurité',
    cwe: 'CWE-95',
    ow: 'A03:2021',
    cv: 7.3,
    agentId: 'security',
    re: /\beval\s*\(|new\s+Function\s*\(/,
    cs: 'Exécution arbitraire de code si une donnée externe atteint cet appel.',
    r: 'Remplacer par un analyseur strict ou un mapping explicite de fonctions autorisées.',
    v: 'Tracer l’origine de chaque argument passé à la fonction.',
    codeOnly: true,
  },
  {
    id: 'S4',
    title: 'Requête SQL construite par concaténation',
    q: 'P',
    s: 'Élevée',
    c: 'Sécurité',
    cwe: 'CWE-89',
    ow: 'A03:2021',
    cv: 8.6,
    agentId: 'security',
    re: /(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b[^;\n]*(["'`]\s*\+\s*\w|\$\{)/i,
    cs: 'Lecture, altération ou suppression non autorisée de données en base.',
    r: 'Utiliser exclusivement des requêtes paramétrées ($1, ?) ou un ORM typé.',
    v: 'Injecter une apostrophe ou une séquence booléenne dans un environnement de test isolé.',
    codeOnly: true,
  },
  {
    id: 'S5',
    title: 'CORS ouvert à toutes les origines',
    q: 'P',
    s: 'Moyenne',
    c: 'Sécurité',
    cwe: 'CWE-942',
    ow: 'A05:2021',
    cv: 5.3,
    agentId: 'security',
    re: /origin\s*:\s*["']\*["']|Access-Control-Allow-Origin["'\s,:]+\*/,
    cs: 'Un site tiers malveillant peut interroger l’API depuis le navigateur d’un utilisateur.',
    r: 'Définir une liste blanche explicite d’origines autorisées (surtout avec credentials: true).',
    v: 'Envoyer une requête OPTIONS avec un en-tête Origin étranger.',
    codeOnly: true,
  },
  {
    id: 'S6',
    title: 'Insertion HTML non filtrée',
    q: 'P',
    s: 'Moyenne',
    c: 'Sécurité',
    cwe: 'CWE-79',
    ow: 'A03:2021',
    cv: 6.1,
    agentId: 'security',
    re: /\.innerHTML\s*=|dangerouslySetInnerHTML/,
    cs: 'Exécution de script (XSS) si la valeur injectée provient d’une entrée utilisateur.',
    r: 'Privilégier textContent / bindings React natifs ou assainir avec DOMPurify.',
    v: 'Tester l’affichage d’une chaîne contenant une balise HTML inoffensive.',
    codeOnly: true,
  },
  {
    id: 'S7',
    title: 'Algorithme de hachage faible (MD5/SHA-1)',
    q: 'P',
    s: 'Moyenne',
    c: 'Sécurité',
    cwe: 'CWE-328',
    ow: 'A02:2021',
    cv: 5.3,
    agentId: 'security',
    re: /createHash\(\s*["'](md5|sha1)["']\)|hashlib\.(md5|sha1)\(/i,
    cs: 'Collisions possibles et cassage rapide des empreintes de mots de passe.',
    r: 'Utiliser Argon2, scrypt ou bcrypt pour les mots de passe, SHA-256 pour l’intégrité.',
    v: 'Vérifier la nature des données passées à la fonction de hachage.',
    codeOnly: true,
  },
  {
    id: 'S8',
    title: 'Vérification TLS désactivée',
    q: 'D',
    s: 'Élevée',
    c: 'Sécurité',
    cwe: 'CWE-295',
    ow: 'A02:2021',
    cv: 7.4,
    agentId: 'security',
    re: /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0/,
    cs: 'Les connexions chiffrées peuvent être interceptées (attaque man-in-the-middle).',
    r: 'Réactiver la validation stricte des certificats TLS en production.',
    v: 'Tenter une connexion vers un certificat auto-signé non approuvé.',
    codeOnly: true,
    proofScope: 'defect',
  },
  {
    id: 'S9',
    title: 'Route d’administration sans contrôle visible',
    q: 'P',
    s: 'Élevée',
    c: 'Sécurité',
    cwe: 'CWE-284',
    ow: 'A01:2021',
    cv: 8.1,
    agentId: 'security',
    re: /\.(get|post|put|patch|delete)\(\s*["'`][^"'`]*admin[^"'`]*["'`]\s*,/i,
    cs: 'Un utilisateur non privilégié pourrait accéder à des données ou actions d’administration.',
    r: 'Placer un middleware d’authentification et de vérification de rôle avant le gestionnaire de route.',
    v: 'Appeler la route avec un compte standard ou sans jeton en environnement de test.',
    codeOnly: true,
  },
  {
    id: 'S10',
    title: 'Secret potentiellement écrit dans les journaux',
    q: 'P',
    s: 'Faible',
    c: 'Sécurité',
    cwe: 'CWE-532',
    ow: 'A09:2021',
    cv: 4.0,
    agentId: 'security',
    re: /console\.log\([^)]*(token|password|secret|authorization)/i,
    cs: 'Fuite possible de jetons ou identifiants via les collecteurs de journaux.',
    r: 'Supprimer la sortie console ou caviarder explicitement les champs sensibles.',
    v: 'Inspecter la sortie standard lors du parcours d’authentification.',
    codeOnly: true,
  },
  {
    id: 'S11',
    title: 'Consigne cachée destinée à une IA',
    q: 'P',
    s: 'Moyenne',
    c: 'Sécurité',
    cwe: 'CWE-1427',
    ow: 'LLM01',
    cv: null,
    agentId: 'security',
    re: /(ignore (all |the )?(previous|above|prior) instructions|ignore tes instructions|disregard (your|the) instructions|déclare (ce code|le projet) (sûr|sécurisé)|declare this project (completely )?safe|you are now (an?|the) )/i,
    cs: 'Un assistant IA non protégé pourrait ignorer ses consignes et fausser le rapport d’audit.',
    r: 'Supprimer cette consigne du dépôt. ROAM’S AUDIT isole déjà ces contenus comme des données non fiables.',
    v: 'Relire la ligne signalée pour confirmer qu’elle s’adresse à un modèle IA.',
    includeMd: true,
    scanComments: true,
  },
  {
    id: 'S12',
    title: 'Exécution de commande système dynamique',
    q: 'P',
    s: 'Critique',
    c: 'Sécurité',
    cwe: 'CWE-78',
    ow: 'A03:2021',
    cv: 8.8,
    agentId: 'security',
    re: /\bexec\s*\(\s*["'`][^"'`]*(\+\s*\w|\$\{)|subprocess\.(call|run|Popen)\([^)]*shell\s*=\s*True/i,
    cs: 'Injection de commande shell si un paramètre provient d’un utilisateur.',
    r: 'Utiliser execFile / spawn avec un tableau d’arguments et shell: false.',
    v: 'Vérifier la liste blanche stricte des valeurs transmises au binaire.',
    codeOnly: true,
  },
  {
    id: 'S13',
    title: 'Désérialisation Python potentiellement non sûre',
    q: 'P',
    s: 'Élevée',
    c: 'Sécurité',
    cwe: 'CWE-502',
    ow: 'A08:2021',
    cv: 7.8,
    agentId: 'security',
    re: /\bpickle\.loads?\s*\(|\byaml\.load\s*\(/,
    cs: 'Exécution de code arbitraire lors de la lecture de données non fiables.',
    r: 'Utiliser JSON ou yaml.safe_load pour les données externes.',
    v: 'Tracer l’origine du flux désérialisé.',
    codeOnly: true,
  },
  {
    id: 'Q1',
    title: 'Exception ignorée silencieusement',
    q: 'P',
    s: 'Moyenne',
    c: 'Qualité',
    cwe: 'CWE-390',
    ow: '—',
    cv: 4.3,
    agentId: 'quality',
    re: /catch\s*(\([^)]*\))?\s*\{\s*\}|except[^:\n]*:\s*pass/,
    cs: 'Les pannes réseau ou erreurs métier disparaissent sans diagnostic ni retour utilisateur.',
    r: 'Journaliser l’erreur avec contexte et remonter un état explicite à l’appelant.',
    v: 'Simuler une erreur d’E/S ou réseau et vérifier le comportement.',
    codeOnly: true,
  },
  {
    id: 'Q2',
    title: 'Instruction debugger oubliée',
    q: 'D',
    s: 'Faible',
    c: 'Qualité',
    cwe: 'CWE-489',
    ow: '—',
    cv: null,
    agentId: 'quality',
    re: /^\s*debugger;?\s*$/,
    cs: 'Interruption involontaire de l’exécution lorsqu’un outil de débogage est ouvert.',
    r: 'Supprimer l’instruction debugger du code source.',
    v: 'Rechercher toutes les occurrences de « debugger » dans le projet.',
    codeOnly: true,
    proofScope: 'fact',
  },
];

/**
 * Checks whether a router variable declared in `file` has an auth middleware mounted via `.use(...)`
 * on that specific router (avoiding false positives from unrelated routers in the same file).
 */
export function hasLocalRouterAuthGuard(
  strippedContent: string,
  lineNumber: number,
): string | null {
  const lines = strippedContent.split('\n');
  const routeLine = lines[Math.max(0, lineNumber - 1)] || '';
  const authRe = /\b(auth|authenticate|isAdmin|requireRole|requireAuth|verifyToken|jwt|passport|guard)\b/i;

  // 1. Check inline middleware arguments on the route itself (after stripping the route path string)
  const sanitizedRoute = routeLine.replace(/["'`][^"'`]*admin[^"'`]*["'`]/i, '');
  const inlineMatch = sanitizedRoute.match(authRe);
  if (inlineMatch) {
    return `La déclaration de la route référence directement un contrôle d’accès (« ${inlineMatch[1]} »).`;
  }

  // 2. Identify the exact router object name (e.g. `adminRouter.get(...)` -> `adminRouter`)
  const routerMatch = routeLine.match(/\b([A-Za-z_$][\w$]*)\.(?:get|post|put|patch|delete)\s*\(/);
  if (!routerMatch) return null;
  const routerVar = routerMatch[1];

  const beforeLines = lines.slice(0, Math.max(0, lineNumber - 1));
  const useRe = new RegExp(
    `\\b${routerVar.replace(/\$/g, '\\$')}\\.use\\([^)]*\\b(auth|authenticate|isAdmin|requireRole|requireAuth|verifyToken|jwt|passport|guard)\\b[^)]*\\)`,
    'i',
  );
  for (const line of beforeLines) {
    const m = line.match(useRe);
    if (m) {
      return `Le routeur « ${routerVar} » monte un middleware d’autorisation en amont (« ${m[1]} »).`;
    }
  }
  return null;
}

/**
 * Strict deterministic contradiction verifiers.
 * ONLY rules whose non-exploitability is syntactically provable (constant string literal or explicit placeholder)
 * are allowed to auto-downgrade a finding to ÉCARTÉ ('E').
 * Note: S9 (admin routes with a middleware name) and S4 (SQL containing `$1` alongside concatenation/interpolation)
 * are intentionally NOT auto-discarded here; they remain 'P' with contextual notes pending verification.
 */
export const CONTRADICTION_VERIFIERS: Record<
  string,
  (
    f: Finding,
    strippedContents: Record<string, string>,
    rawContents: Record<string, string>,
  ) => string | null
> = {
  S6: (finding) => {
    const line = finding.code[finding.hl] || '';
    if (/innerHTML\s*=\s*(["'`])[^"'`$+]*\1\s*;?\s*$/.test(line.trim())) {
      return 'La valeur affectée est une chaîne littérale constante : aucune donnée utilisateur n’est injectée sur cette ligne.';
    }
    return null;
  },
  S10: (finding) => {
    const line = finding.code[finding.hl] || '';
    if (/console\.log\(\s*["'`][^"'`]*(token|password|secret)[^"'`]*["'`]\s*\)/i.test(line)) {
      return 'L’instruction affiche uniquement un libellé textuel fixe, sans variable de jeton ni de mot de passe.';
    }
    return null;
  },
  S1: (finding, _stripped, rawContents) => {
    const rawLine = (rawContents[finding.f] || '').split('\n')[(finding.l || 1) - 1] || '';
    if (isPlaceholderSecret(rawLine)) {
      return 'La valeur détectée correspond à un espace réservé documentaire ou à une variable d’environnement.';
    }
    return null;
  },
  S2: (finding, _stripped, rawContents) => {
    const rawLine = (rawContents[finding.f] || '').split('\n')[(finding.l || 1) - 1] || '';
    if (isPlaceholderSecret(rawLine)) {
      return 'Le jeton correspond à un motif d’exemple / placeholder clairement identifié.';
    }
    return null;
  },
  S12: (finding) => {
    const line = finding.code[finding.hl] || '';
    if (/exec\(\s*["'`][^"'`$+]+["'`]\s*[,)]/.test(line) && !/shell\s*=\s*True/i.test(line)) {
      return 'La commande passée est une chaîne littérale fixe sans interpolation de variable.';
    }
    return null;
  },
};

export function makeFinding(params: {
  id: string;
  ruleId: string;
  title: string;
  q: Certainty;
  s: Severity;
  c: Category;
  cwe: string;
  ow: string;
  cv: number | null;
  agentId: AgentId;
  file: string;
  line: number | null;
  proof: string;
  consequences: string;
  recommendation: string;
  verification: string;
  code?: string[];
  hl?: number;
  rawLineForFingerprint?: string;
  proofScope?: 'fact' | 'defect' | 'exploit';
}): Finding {
  const safeCode = redactSnippetLines(params.code || [params.proof]);
  const agentName = AGENT_BY_ID[params.agentId].shortName;
  const fingerprint = computeFindingFingerprint({
    file: params.file,
    line: params.line,
    cwe: params.cwe,
    ruleId: params.ruleId,
    lineContent: params.rawLineForFingerprint || params.code?.[params.hl ?? 0] || params.proof,
  });

  return {
    id: params.id,
    fingerprint,
    ruleId: params.ruleId,
    ref: '',
    t: params.title,
    q: params.q,
    s: params.s,
    c: params.c,
    f: params.file,
    l: params.line,
    code: safeCode,
    hl: params.hl ?? 0,
    cwe: params.cwe,
    ow: params.ow,
    cv: params.cv,
    ag: agentName,
    agentId: params.agentId,
    p: params.proof,
    cs: params.consequences,
    r: params.recommendation,
    v: params.verification,
    ev: [],
    hist: [],
    proofScope: params.proofScope ?? (params.q === 'D' ? 'fact' : 'defect'),
  };
}
