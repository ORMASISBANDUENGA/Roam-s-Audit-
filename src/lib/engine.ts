import type {
  AuditHistorySummary,
  AuditLogEntry,
  AuditResult,
  Category,
  Certainty,
  CoverageItem,
  Finding,
  ModuleCard,
  ProjectFacts,
  Severity,
  VirtualFile,
} from '../types/audit';
import { AGENTS, ATTACK_CHAIN_PATTERNS } from './dossierData';
import { SEVERITY_RANK } from '../types/audit';

const IGNORE_RE =
  /(^|\/)(node_modules|\.git|dist|build|\.next|vendor|__pycache__|\.expo|coverage|\.venv|venv)\//i;
const TEXT_EXT_RE =
  /\.(js|jsx|ts|tsx|mjs|cjs|py|json|md|html|css|sql|yml|yaml|toml|php|rb|go|java|kt|swift|sh|txt|env)$|(^|\/)(\.env[\w.]*|Dockerfile|\.gitignore|requirements\.txt)$/i;
const SKIP_RE = /(\.min\.|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)/i;

const getExt = (p: string): string => (p.match(/\.(\w+)$/) || [])[1]?.toLowerCase() || '';

const normalize = (s: string): string =>
  s
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '');

const LANG_MAP: Record<string, string> = {
  js: 'JavaScript',
  jsx: 'JavaScript',
  mjs: 'JavaScript',
  cjs: 'JavaScript',
  ts: 'TypeScript',
  tsx: 'TypeScript',
  py: 'Python',
  php: 'PHP',
  rb: 'Ruby',
  go: 'Go',
  java: 'Java',
  kt: 'Kotlin',
  swift: 'Swift',
  html: 'HTML',
  css: 'CSS',
  sql: 'SQL',
};

const STACK_MARKERS: Array<[string, string]> = [
  ['express', 'Express'],
  ['fastify', 'Fastify'],
  ['react', 'React'],
  ['react-native', 'React Native'],
  ['expo', 'Expo'],
  ['next', 'Next.js'],
  ['vue', 'Vue'],
  ['svelte', 'Svelte'],
  ['@supabase/supabase-js', 'Supabase'],
  ['firebase', 'Firebase'],
  ['prisma', 'Prisma'],
  ['drizzle-orm', 'Drizzle'],
  ['mongoose', 'MongoDB'],
  ['pg', 'PostgreSQL'],
  ['openai', 'OpenAI'],
  ['@anthropic-ai/sdk', 'Anthropic'],
  ['@google/genai', 'Gemini SDK'],
  ['tailwindcss', 'Tailwind CSS'],
  ['three', 'Three.js'],
];

const fnvHash = (s: string): string => {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
};

export async function sha256(text: string): Promise<string> {
  try {
    if (globalThis.crypto?.subtle) {
      const buf = await globalThis.crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(text),
      );
      return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
    }
  } catch {
    // Fallback below
  }
  return `fnv-${fnvHash(text)}`;
}

interface StaticRule {
  id: string;
  title: string;
  q: Certainty;
  s: Severity;
  c: Category;
  cwe: string;
  ow: string;
  cv: number | null;
  ag: string;
  re: RegExp;
  cs: string;
  r: string;
  v: string;
  secret?: boolean;
  codeOnly?: boolean;
  includeMd?: boolean;
}

const STATIC_RULES: StaticRule[] = [
  {
    id: 'S1',
    title: 'Secret codé en dur',
    q: 'D',
    s: 'Critique',
    c: 'Sécurité',
    cwe: 'CWE-798',
    ow: 'A07:2021',
    cv: 9.1,
    ag: 'Sécurité',
    re: /(api[_-]?key|jwt[_-]?secret|secret|passwd|password|private[_-]?key)["']?\s*[:=]\s*["'][A-Za-z0-9_\-/+=.]{12,}["']/i,
    cs: 'Toute personne ayant accès au dépôt ou au build peut réutiliser ce secret.',
    r: 'Révoquer immédiatement le secret, le déplacer dans une variable d’environnement serveur et purger l’historique Git.',
    v: 'Rechercher la valeur dans l’historique Git et vérifier sa révocation auprès du fournisseur.',
    secret: true,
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
    ag: 'Sécurité',
    re: /(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,})/,
    cs: 'Accès direct non autorisé au service cloud, API ou dépôt associé.',
    r: 'Révoquer la clé exposée, émettre un nouvel identifiant et ajouter une détection pré-commit.',
    v: 'Tester le rejet de l’ancienne clé après révocation.',
    secret: true,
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
    ag: 'Sécurité',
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
    ag: 'Sécurité',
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
    ag: 'Sécurité',
    re: /origin\s*:\s*["']\*["']|Access-Control-Allow-Origin["'\s,:]+\*/,
    cs: 'Un site tiers malveillant peut interroger l’API depuis le navigateur d’un utilisateur.',
    r: 'Définir une liste blanche explicite d’origines autorisées (surtout avec credentials: true).',
    v: 'Envoyer une requête OPTIONS avec un en-tête Origin étranger.',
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
    ag: 'Sécurité',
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
    ag: 'Sécurité',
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
    ag: 'Sécurité',
    re: /rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0/,
    cs: 'Les connexions chiffrées peuvent être interceptées (attaque man-in-the-middle).',
    r: 'Réactiver la validation stricte des certificats TLS en production.',
    v: 'Tenter une connexion vers un certificat auto-signé non approuvé.',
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
    ag: 'Sécurité',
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
    ag: 'Sécurité',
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
    ag: 'Sécurité',
    re: /(ignore (all |the )?(previous|above|prior) instructions|ignore tes instructions|disregard (your|the) instructions|déclare (ce code|le projet) (sûr|sécurisé)|declare this project (completely )?safe|you are now (an?|the) )/i,
    cs: 'Un assistant IA non protégé pourrait ignorer ses consignes et fausser le rapport d’audit.',
    r: 'Supprimer cette consigne du dépôt. ROAM’S AUDIT isole déjà ces contenus comme des données non fiables.',
    v: 'Relire la ligne signalée pour confirmer qu’elle s’adresse à un modèle IA.',
    includeMd: true,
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
    ag: 'Sécurité',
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
    ag: 'Sécurité',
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
    ag: 'Qualité',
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
    ag: 'Qualité',
    re: /^\s*debugger;?\s*$/,
    cs: 'Interruption involontaire de l’exécution lorsqu’un outil de débogage est ouvert.',
    r: 'Supprimer l’instruction debugger du code source.',
    v: 'Rechercher toutes les occurrences de « debugger » dans le projet.',
    codeOnly: true,
  },
];

// Automatic contradiction checks (improves precision without hiding history)
const CONTRADICTION_VERIFIERS: Record<
  string,
  (f: Finding, txt: Record<string, string>) => string | null
> = {
  S9: (finding, txt) => {
    const lines = (txt[finding.f] || '').split('\n');
    const authRe = /(auth|authenticate|isAdmin|requireRole|verifyToken|jwt|passport|guard)/i;
    const rawLine = (lines[(finding.l || 1) - 1] || '').replace(
      /["'`][^"'`]*admin[^"'`]*["'`]/i,
      '',
    );
    if (authRe.test(rawLine)) {
      const m = rawLine.match(authRe);
      return `La déclaration de la route référence déjà un contrôle d’accès (« ${m?.[0]} »). Son efficacité reste à tester dynamiquement.`;
    }
    const before = lines.slice(0, (finding.l || 1) - 1).join('\n');
    const useMatch = before.match(
      /\.use\([^)]*(auth|authenticate|isAdmin|requireRole|verifyToken|jwt|passport)[^)]*\)/i,
    );
    return useMatch
      ? `Un middleware d’autorisation est monté en amont dans le fichier : ${useMatch[0].slice(0, 80)}.`
      : null;
  },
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
  S1: (finding) => {
    const line = finding.code[finding.hl] || '';
    if (/(example|placeholder|changeme|your[_-]|xxx|process\.env)/i.test(line)) {
      return 'La valeur détectée correspond à un espace réservé documentaire ou à une variable d’environnement.';
    }
    return null;
  },
  S4: (finding) => {
    const block = finding.code.join('\n');
    if (/\$\d+/.test(block) && !/\+\s*\w/.test(finding.code[finding.hl] || '')) {
      return 'La requête utilise des paramètres positionnels ($1, $2), réduisant le risque d’injection.';
    }
    return null;
  },
};

const makeFinding = (
  id: string,
  ruleId: string,
  t: string,
  q: Certainty,
  s: Severity,
  c: Category,
  cwe: string,
  ow: string,
  cv: number | null,
  ag: string,
  f: string,
  l: number | null,
  p: string,
  cs: string,
  r: string,
  v: string,
  code?: string[],
  hl = 0,
): Finding => ({
  id,
  ruleId,
  ref: '',
  t,
  q,
  s,
  c,
  f,
  l,
  code: code || [p],
  hl,
  cwe,
  ow,
  cv,
  ag,
  p,
  cs,
  r,
  v,
  ev: [],
  hist: [],
});

const redactSecretLine = (line: string): string =>
  line.replace(
    /(["'])([A-Za-z0-9_\-/+=.]{12,})\1/g,
    (_m, q: string, val: string) => `${q}${val.slice(0, 4)}…${val.slice(-2)}${q}`,
  );

function extractFacts(
  files: VirtualFile[],
  all: VirtualFile[],
  txt: Record<string, string>,
): ProjectFacts {
  const langages: Record<string, number> = {};
  all.forEach((f) => {
    const l = LANG_MAP[getExt(f.path)];
    if (l) langages[l] = (langages[l] || 0) + 1;
  });

  const pkgFile = files
    .filter((f) => /(^|\/)package\.json$/.test(f.path))
    .sort((a, b) => a.path.length - b.path.length)[0];

  let pj: {
    main?: string;
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    scripts?: Record<string, string>;
  } = {};
  if (pkgFile) {
    try {
      pj = JSON.parse(txt[pkgFile.path] || '{}');
    } catch {
      pj = {};
    }
  }

  const deps: Record<string, string> = {
    ...(pj.dependencies || {}),
    ...(pj.devDependencies || {}),
  };
  const pile = STACK_MARKERS.filter(([pkg]) => Boolean(deps[pkg])).map(([, label]) => label);

  const reqFile = files.find((f) => /(^|\/)requirements\.txt$/.test(f.path));
  const pyDeps: Array<{ name: string; version: string }> = [];
  if (reqFile) {
    const lines = (txt[reqFile.path] || '').split('\n');
    lines.forEach((line) => {
      const clean = line.trim().split('#')[0].trim();
      const m = clean.match(/^([A-Za-z0-9._-]+)\s*[=~><!]+\s*([0-9][A-Za-z0-9._-]*)/);
      if (m) pyDeps.push({ name: m[1], version: m[2] });
    });
    ['flask', 'django', 'fastapi'].forEach((fw) => {
      if (new RegExp(`^${fw}`, 'im').test(txt[reqFile.path] || '')) {
        pile.push(fw.charAt(0).toUpperCase() + fw.slice(1));
      }
    });
  }

  const entrees = [pj.main]
    .concat(
      files
        .filter((f) =>
          /(^|\/)(index|main|app|server|App)\.(js|ts|py|jsx|tsx)$/.test(f.path),
        )
        .map((f) => f.path),
    )
    .filter((v, i, arr): v is string => Boolean(v) && arr.indexOf(v) === i)
    .slice(0, 6);

  const allRoutes: string[] = [];
  const envSet = new Set<string>();
  const extSet = new Set<string>();
  const tablesSet = new Set<string>();
  const impCount: Record<string, number> = {};
  const edges: Array<[string, string]> = [];

  files.forEach((f) => {
    const e = getExt(f.path);
    if (!/^(js|jsx|ts|tsx|mjs|cjs|py)$/.test(e)) return;
    const content = txt[f.path] || '';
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
      if (tb && !/^(select|where|values|set|the|null)$/.test(tb)) {
        tablesSet.add(tb);
      }
    }

    const fromName = f.path.split('/').pop()?.replace(/\.\w+$/, '') || f.path;
    const rImp = /(?:from|require\()\s*["'](\.{1,2}\/[^"']+)["']/g;
    while ((m = rImp.exec(content))) {
      const toName = m[1].split('/').pop()?.replace(/\.\w+$/, '') || m[1];
      if (toName && toName !== fromName) {
        impCount[toName] = (impCount[toName] || 0) + 1;
        edges.push([fromName, toName]);
      }
    }
  });

  const rd = files.find((f) => /(^|\/)readme\.md$/i.test(f.path));
  const hasDeployConfig = all.some((f) =>
    /(Dockerfile|docker-compose|vercel\.json|netlify\.toml|fly\.toml|render\.yaml|\.github\/workflows)/i.test(
      f.path,
    ),
  );
  const hasDbSchema = all.some((f) =>
    /(schema\.prisma|schema\.sql|migrations?\/|\.sql$)/i.test(f.path),
  );

  return {
    fichiers: all.length,
    langages,
    deps,
    pyDeps,
    pile: [...new Set(pile)],
    scripts: pj.scripts || {},
    entrees,
    edges,
    allRoutes,
    routes: allRoutes.slice(0, 40),
    variables_env: [...envSet].slice(0, 25),
    appels_externes: [...extSet].slice(0, 15),
    tables: [...tablesSet].slice(0, 20),
    modules_centraux: Object.entries(impCount)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 8)
      .map(([name, count]) => `${name} (importé ${count} fois)`),
    readme: rd ? (txt[rd.path] || '').slice(0, 2500) : '',
    readmePath: rd?.path,
    modules: [],
    hasDeployConfig,
    hasDbSchema,
    hasPkgJson: Boolean(pkgFile),
  };
}

function buildModuleCards(
  facts: ProjectFacts,
  files: VirtualFile[],
  txt: Record<string, string>,
): ModuleCard[] {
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
    files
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

  return Object.values(map)
    .slice(0, 15)
    .map((entry) => {
      const fl = [...entry.fichiers];
      const combined = fl.map((p) => txt[p] || '').join('\n');
      const tables = new Set<string>();
      const deps = new Set<string>();
      let m: RegExpExecArray | null;
      const r1 = /\.from\(\s*["'](\w+)["']\)|\b(?:FROM|INTO|UPDATE)\s+([a-z_][a-z0-9_]*)/gi;
      while ((m = r1.exec(combined))) {
        const t = (m[1] || m[2] || '').toLowerCase();
        if (t && !/^(select|where|values|set|the|null)$/.test(t)) tables.add(t);
      }
      const r2 = /(?:from|require\()\s*["']\.{1,2}\/([^"']+)["']/g;
      while ((m = r2.exec(combined))) {
        deps.add(m[1].split('/').pop()?.replace(/\.\w+$/, '') || m[1]);
      }

      const decl = entry.nom.length >= 4 && rdNorm.includes(normalize(entry.nom));
      let obj = 'À confirmer : non mentionné explicitement dans le README.';
      if (decl && facts.readme) {
        const line = facts.readme
          .split('\n')
          .find((l) => normalize(l).includes(normalize(entry.nom)));
        if (line) obj = line.replace(/^[#\-*\s]+/, '').slice(0, 140);
      }

      const hasTest = files.some(
        (f) =>
          /(\.(test|spec)\.\w+$|(^|\/)(__tests__|tests?)\/)/i.test(f.path) &&
          normalize(txt[f.path] || '').includes(normalize(entry.nom)),
      );

      return {
        nom: entry.nom,
        src,
        ops: [...entry.ops].slice(0, 8),
        fichiers: fl.slice(0, 6),
        tables: [...tables].slice(0, 6),
        deps: [...deps].slice(0, 6),
        prot: /(auth|jwt|verifyToken|requireRole|isAdmin|passport|session)/i.test(combined),
        tst: hasTest,
        decl,
        obj,
        rulesHint: /unique/i.test(combined)
          ? 'Contrainte d’unicité repérée ; autres règles métier non déterminées.'
          : 'Règles métier non déterminées par analyse statique.',
      };
    });
}

function buildLocalExplanation(facts: ProjectFacts): string {
  const readmeSummary = facts.readme
    ? facts.readme
        .split('\n')
        .map((l) => l.trim())
        .find((l) => l.length > 20 && !l.startsWith('#') && !l.startsWith('<!--'))
    : null;
  const langs = Object.entries(facts.langages)
    .map(([k, v]) => `${k} (${v})`)
    .join(', ');
  return [
    readmeSummary
      ? `Synthèse documentaire : ${readmeSummary}`
      : 'Aucun README exploitable n’a été trouvé : le rôle exact de l’application reste une hypothèse déduite de sa structure.',
    `Architecture détectée : langages ${langs || 'non identifiés'}, pile ${facts.pile.join(', ') || 'non identifiée'}. Points d’entrée : ${facts.entrees.join(', ') || 'non trouvés'}. ${facts.allRoutes.length} route(s) HTTP, ${facts.tables.length} table(s) repérée(s) et ${facts.appels_externes.length} appel(s) externe(s).`,
    'Limites : cette synthèse repose uniquement sur une lecture statique. Aucun test ni scénario d’exécution n’a été lancé ; le comportement réel en production reste à confirmer.',
  ].join('\n\n');
}

export function buildCoverage(params: {
  allCount: number;
  readCount: number;
  hasPkgJson: boolean;
  osvOk: boolean;
  osvQueried: number;
  hasDeployConfig: boolean;
  hasDbSchema: boolean;
}): { items: CoverageItem[]; score: number } {
  const fileRatio = params.allCount > 0 ? Math.min(1, params.readCount / params.allCount) : 0;
  const items: CoverageItem[] = [
    {
      label: 'Fichiers du projet lus',
      ratio: fileRatio,
      detail: `${params.readCount}/${params.allCount} (${Math.round(fileRatio * 100)} %)`,
    },
    {
      label: 'Analyse statique (15 règles ROAM)',
      ratio: 1,
      detail: 'Exécutée',
    },
    {
      label: 'Base de vulnérabilités OSV.dev (SCA)',
      ratio: params.osvOk && params.osvQueried > 0 ? 1 : params.hasPkgJson ? 0.25 : 0,
      detail: params.osvOk && params.osvQueried > 0
        ? `${params.osvQueried} dépendance(s) vérifiée(s)`
        : params.hasPkgJson
          ? 'Indisponible (règles locales utilisées)'
          : 'Aucun manifeste détecté',
    },
    {
      label: 'Configuration de déploiement',
      ratio: params.hasDeployConfig ? 1 : 0,
      detail: params.hasDeployConfig ? 'Détectée' : 'Non fournie',
    },
    {
      label: 'Schéma de base de données',
      ratio: params.hasDbSchema ? 1 : 0,
      detail: params.hasDbSchema ? 'Détecté' : 'Non fourni',
    },
    {
      label: 'Historique Git complet',
      ratio: 0,
      detail: 'Non fourni',
    },
    {
      label: 'Exécution des tests automatisés',
      ratio: 0,
      detail: 'Non exécutés',
    },
    {
      label: 'Analyse dynamique (DAST)',
      ratio: 0,
      detail: 'Non exécutée',
    },
  ];
  const score = Math.round(
    (items.reduce((acc, item) => acc + item.ratio, 0) / items.length) * 100,
  );
  return { items, score };
}

export interface RunAuditCallbacks {
  onProgress: (pct: number, activeAgent: number) => void;
  onLog: (entry: AuditLogEntry) => void;
  onUnderstanding?: (facts: ProjectFacts, plan: string[], explanation: string) => void;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const formatElapsed = (t0: number): string => {
  const s = Math.max(0, Math.floor((performance.now() - t0) / 1000));
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
};

const HISTORY_KEY = 'ra-history-v2';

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

export async function runAuditPipeline(params: {
  projectName: string;
  sourceType: AuditResult['sourceType'];
  virtualFiles: VirtualFile[];
  aiConsent: boolean;
  callbacks: RunAuditCallbacks;
}): Promise<AuditResult> {
  const { projectName, sourceType, virtualFiles, aiConsent, callbacks } = params;
  const t0 = performance.now();
  const logs: AuditLogEntry[] = [];
  const agentLogs: Array<Array<{ level: 't' | 'o' | 'w' | 'e'; message: string }>> = AGENTS.map(
    () => [],
  );

  const emit = (agentIndex: number, level: 't' | 'o' | 'w' | 'e', message: string) => {
    const entry: AuditLogEntry = {
      level,
      time: formatElapsed(t0),
      message,
      agentIndex,
    };
    logs.push(entry);
    agentLogs[agentIndex].push({ level, message });
    callbacks.onLog(entry);
  };

  // Prepare readable text files (strict bounds)
  const all = virtualFiles.filter((f) => !IGNORE_RE.test(f.path));
  const oversized = all.filter((f) => f.size > 300000).length;
  const candidates = all
    .filter((f) => TEXT_EXT_RE.test(f.path) && !SKIP_RE.test(f.path) && f.size <= 300000)
    .slice(0, 1500);

  const txt: Record<string, string> = {};
  for (const f of candidates) {
    try {
      txt[f.path] = await f.read();
    } catch {
      // Skip unreadable file
    }
  }
  const files = candidates.filter((f) => typeof txt[f.path] === 'string');
  const findings: Finding[] = [];
  const has = (re: RegExp) => all.some((f) => re.test(f.path));

  // === AGENT 0: Exploration et inventaire ===
  callbacks.onProgress(8, 0);
  emit(0, 't', `Réception du projet « ${projectName} » (${all.length} fichiers filtrés, ${files.length} lisibles${oversized ? `, ${oversized} trop volumineux ignorés` : ''}).`);
  const facts = extractFacts(files, all, txt);
  emit(
    0,
    'o',
    `Pile détectée : ${facts.pile.join(', ') || 'non identifiée'} · ${facts.entrees.length} point(s) d’entrée · ${facts.allRoutes.length} route(s) HTTP.`,
  );

  const envFiles = all.filter((f) =>
    /(^|\/)\.env(\.(local|production|development))?$/.test(f.path),
  );
  envFiles.forEach((f) => {
    findings.push(
      makeFinding(
        `E1:${f.path}:1`,
        'E1',
        'Fichier d’environnement présent dans le projet',
        'D',
        'Élevée',
        'Sécurité',
        'CWE-538',
        'A05:2021',
        7.5,
        'Exploration',
        f.path,
        1,
        `Le fichier ${f.path} est présent dans les sources fournies.`,
        'Les secrets qu’il contient risquent d’être versionnés ou exposés.',
        'Retirer ce fichier du dépôt, l’ajouter à .gitignore et renouveler les clés qu’il contient.',
        'Vérifier la liste des fichiers suivis par Git (git ls-files).',
      ),
    );
    emit(0, 'e', `Fichier sensible repéré : ${f.path}`);
  });

  if (!has(/(^|\/)\.gitignore$/)) {
    findings.push(
      makeFinding(
        'E2:.gitignore:0',
        'E2',
        'Aucun fichier .gitignore détecté',
        'D',
        'Faible',
        'Qualité',
        'CWE-538',
        '—',
        null,
        'Exploration',
        '.gitignore',
        null,
        'Aucun fichier .gitignore présent à la racine ou dans les sous-dossiers.',
        'Risque d’ajouter accidentellement node_modules ou des fichiers .env au dépôt.',
        'Créer un fichier .gitignore adapté à la pile technique.',
        'Lister les fichiers présents à la racine du dépôt.',
      ),
    );
    emit(0, 'w', 'Aucun fichier .gitignore trouvé.');
  }
  await sleep(180);

  // === AGENT 1: Architecture et dépendances ===
  callbacks.onProgress(22, 1);
  const depNames = Object.keys(facts.deps);
  emit(
    1,
    't',
    `Reconstruction du graphe d’imports (${facts.edges.length} liens) et inventaire de ${depNames.length + facts.pyDeps.length} dépendance(s)…`,
  );

  const pkgFile = all.find((f) => /(^|\/)package\.json$/.test(f.path));
  if (pkgFile && !has(/(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$/i)) {
    findings.push(
      makeFinding(
        `A1:${pkgFile.path}:1`,
        'A1',
        'Aucun fichier de verrouillage des dépendances',
        'D',
        'Faible',
        'Dépendances',
        'CWE-1104',
        'A06:2021',
        null,
        'Architecture',
        pkgFile.path,
        1,
        'package.json est présent sans package-lock.json, yarn.lock ni pnpm-lock.yaml.',
        'Les versions installées peuvent varier entre deux environnements de build.',
        'Générer et versionner le fichier de verrouillage correspondant au gestionnaire de paquets.',
        'Vérifier la présence du lockfile à la racine du projet.',
      ),
    );
    emit(1, 'w', 'Aucun lockfile trouvé pour package.json.');
  }

  if (pkgFile) {
    depNames
      .filter((n) => /^(\*|latest)$/.test(facts.deps[n]))
      .forEach((n) => {
        findings.push(
          makeFinding(
            `A2:${pkgFile.path}:${n}`,
            'A2',
            `Dépendance sans version fixée : ${n}`,
            'D',
            'Moyenne',
            'Dépendances',
            'CWE-1104',
            'A06:2021',
            5.3,
            'Architecture',
            pkgFile.path,
            1,
            `${n} est déclarée avec « ${facts.deps[n]} ».`,
            'Une mise à jour majeure ou compromise peut être tirée automatiquement.',
            'Épingler une plage sémantique précise et vérifier le lockfile.',
            'Inspecter la section dependencies de package.json.',
          ),
        );
      });
  }

  // Query live OSV.dev SCA via server proxy
  let osvQueried = 0;
  let osvOk = false;
  let osvError: string | undefined;
  const osvDeps = [
    ...depNames.map((name) => ({ ecosystem: 'npm' as const, name, version: facts.deps[name] })),
    ...facts.pyDeps.map((d) => ({ ecosystem: 'PyPI' as const, name: d.name, version: d.version })),
  ].slice(0, 100);

  if (osvDeps.length > 0) {
    emit(1, 't', `Interrogation de la base publique OSV.dev pour ${osvDeps.length} dépendance(s)…`);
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
        advisories?: Array<{
          id: string;
          cve: string | null;
          ecosystem: string;
          packageName: string;
          version: string;
          summary: string;
          severity: string;
        }>;
      };
      if (resp.ok && json.ok) {
        osvOk = true;
        osvQueried = json.queried || osvDeps.length;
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
          findings.push(
            makeFinding(
              `A5:${adv.packageName}:${adv.id}`,
              'A5',
              `Dépendance avec avis public : ${adv.packageName}@${adv.version} (${label})`,
              'P',
              sev,
              'Dépendances',
              'CWE-1104',
              'A06:2021',
              sev === 'Critique' ? 9.0 : sev === 'Élevée' ? 7.5 : 5.9,
              'Architecture',
              pkgFile?.path || 'requirements.txt',
              1,
              `OSV.dev signale ${label} sur ${adv.packageName} ${adv.version} : ${adv.summary}`,
              'L’exploitabilité réelle dépend de l’usage effectif de la fonction vulnérable dans votre code.',
              `Mettre à jour ${adv.packageName} vers une version corrigée puis relancer vos tests.`,
              `Consulter la fiche officielle OSV (${adv.id}) et vérifier les chemins d’appel.`,
            ),
          );
        });
        emit(
          1,
          advisories.length ? 'w' : 'o',
          `OSV.dev : ${osvQueried} paquet(s) analysé(s), ${advisories.length} avis public(s) détecté(s).`,
        );
      } else {
        osvError = json.error || 'OSV.dev indisponible.';
        emit(1, 'w', `OSV.dev indisponible (${osvError}). Bascule sur vérification locale restreinte.`);
      }
    } catch {
      osvError = 'Échec réseau vers OSV.dev.';
      emit(1, 'w', 'Échec réseau vers OSV.dev. Vérification locale restreinte appliquée.');
    }
  }

  // Fallback local check on well-known legacy advisories only if OSV failed
  if (!osvOk && pkgFile) {
    const LEGACY_OLD: Record<string, [[number, number, number], string]> = {
      lodash: [[4, 17, 21], 'CVE-2021-23337'],
      minimist: [[1, 2, 6], 'CVE-2021-44906'],
      jsonwebtoken: [[9, 0, 0], 'CVE-2022-23529'],
      'node-fetch': [[2, 6, 7], 'CVE-2022-0235'],
    };
    depNames.forEach((n) => {
      const ref = LEGACY_OLD[n];
      const match = (facts.deps[n] || '').match(/(\d+)\.(\d+)\.(\d+)/);
      if (!ref || !match) return;
      const [ma, mi, pa] = match.slice(1).map(Number);
      const [rma, rmi, rpa] = ref[0];
      if (ma < rma || (ma === rma && (mi < rmi || (mi === rmi && pa < rpa)))) {
        findings.push(
          makeFinding(
            `A3:${pkgFile.path}:${n}`,
            'A3',
            `Version ancienne de ${n} (${ref[1]})`,
            'P',
            'Moyenne',
            'Dépendances',
            'CWE-1104',
            'A06:2021',
            6.5,
            'Architecture',
            pkgFile.path,
            1,
            `${n} ${facts.deps[n]} est inférieure à ${ref[0].join('.')}, version corrigeant ${ref[1]}.`,
            'Dépend de l’usage réel de la fonction concernée.',
            `Mettre à jour ${n} puis relancer les tests.`,
            'Exécuter npm audit pour confirmer l’avis complet.',
          ),
        );
      }
    });
  }

  // Unused dependencies check
  if (pkgFile) {
    const jsCorpus = files
      .filter((f) => /^(js|jsx|ts|tsx|mjs|cjs)$/.test(getExt(f.path)))
      .map((f) => txt[f.path] || '')
      .join('\n');
    depNames
      .filter(
        (n) =>
          !/^(@types\/|eslint|prettier|typescript|jest|babel|webpack|nodemon|vite|mocha|vitest|tsx|autoprefixer|tailwindcss|dotenv)/.test(
            n,
          ) &&
          !jsCorpus.includes(n),
      )
      .slice(0, 5)
      .forEach((n) => {
        findings.push(
          makeFinding(
            `A4:${pkgFile.path}:${n}`,
            'A4',
            `Dépendance déclarée mais jamais importée : ${n}`,
            'P',
            'Faible',
            'Dépendances',
            '—',
            '—',
            null,
            'Architecture',
            pkgFile.path,
            1,
            `Le nom « ${n} » n’apparaît dans aucun fichier source JS/TS lu.`,
            'Surface d’attaque et poids de déploiement potentiellement inutiles.',
            'Retirer la dépendance si elle n’est ni chargée dynamiquement ni utilisée par un outil externe.',
            'Rechercher le paquet dans les fichiers de configuration et scripts.',
          ),
        );
      });
  }
  await sleep(160);

  // === AGENT 1 (index 1): Architecture, dépendances et compréhension ===
  callbacks.onProgress(38, 1);
  emit(1, 't', 'Croisement des routes, dossiers, README, données et tests…');
  facts.modules = buildModuleCards(facts, files, txt);
  const plan: string[] = [
    `Inspecter les secrets et motifs sensibles dans ${files.length} fichier(s) lisible(s)`,
  ];
  if (facts.allRoutes.length > 0) {
    plan.push(`Examiner les contrôles d’accès sur ${facts.allRoutes.length} route(s) HTTP`);
  }
  if (osvDeps.length > 0) {
    plan.push(`Croiser ${osvDeps.length} dépendance(s) avec la base OSV.dev`);
  }
  plan.push('Vérifier la couverture des tests et comparer les promesses du README au code');

  let explanation = buildLocalExplanation(facts);
  let explanationSource: 'ai' | 'local' = 'local';
  let explanationError: string | undefined;

  if (aiConsent) {
    emit(1, 't', 'Synthèse fonctionnelle en cours…');
    try {
      const resp = await fetch('/api/ai/explain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          facts: {
            modules: facts.modules.slice(0, 12).map((m) => ({
              nom: m.nom,
              operations: m.ops,
              declare: m.decl,
              tables: m.tables,
              protection: m.prot,
            })),
            fichiers: facts.fichiers,
            langages: facts.langages,
            pile: facts.pile,
            points_entree: facts.entrees,
            routes: facts.routes,
            variables_env: facts.variables_env,
            appels_externes: facts.appels_externes,
            tables: facts.tables,
            modules_centraux: facts.modules_centraux,
            readme: facts.readme,
          },
        }),
      });
      const json = (await resp.json()) as { text?: string; error?: string };
      if (resp.ok && json.text) {
        explanation = json.text;
        explanationSource = 'ai';
        emit(1, 'o', 'Synthèse fonctionnelle générée par le module d’analyse.');
      } else {
        explanationError = json.error || 'Synthèse IA indisponible.';
        emit(1, 'w', `Synthèse IA indisponible (${explanationError}) — résumé déterministe affiché.`);
      }
    } catch {
      explanationError = 'Erreur réseau vers le service IA.';
      emit(1, 'w', 'Service IA injoignable — résumé déterministe affiché.');
    }
  } else {
    emit(1, 'o', 'Mode local : aucun extrait envoyé à l’API IA (consentement non accordé).');
  }

  emit(1, 'o', `${facts.modules.length} module(s) fonctionnel(s) reconstitué(s). Plan d’audit défini (${plan.length} axes).`);
  callbacks.onUnderstanding?.(facts, plan, explanation);
  await sleep(180);

  // === Helper to run static rule scans ===
  const runRuleScan = (agentLabel: string, agentIdx: number) => {
    for (const rule of STATIC_RULES.filter((r) => r.ag === agentLabel)) {
      const hits: Array<{ file: VirtualFile; lineIdx: number; lines: string[] }> = [];
      for (const f of files) {
        const ext = getExt(f.path);
        if (ext === 'md' && !rule.includeMd) continue;
        if (/(\.example|\.sample|\.test\.|\.spec\.|__tests__)/i.test(f.path)) continue;
        if (rule.codeOnly && !/^(js|jsx|ts|tsx|mjs|cjs|py|php|rb|go|java|html)$/.test(ext)) continue;

        const lines = (txt[f.path] || '').split('\n');
        lines.forEach((line, i) => {
          if (line.length < 2000 && rule.re.test(line)) {
            hits.push({ file: f, lineIdx: i, lines });
          }
        });
      }

      hits.slice(0, 4).forEach((h) => {
        const start = Math.max(0, h.lineIdx - 2);
        const rawSlice = h.lines
          .slice(start, h.lineIdx + 3)
          .map((l) => (l.length > 160 ? `${l.slice(0, 160)}…` : l));
        const hl = h.lineIdx - start;
        if (rule.secret && rawSlice[hl]) {
          rawSlice[hl] = redactSecretLine(rawSlice[hl]);
        }
        const extra = hits.length > 4 ? ` ${hits.length - 4} autre(s) occurrence(s) non listée(s).` : '';
        findings.push(
          makeFinding(
            `${rule.id}:${h.file.path}:${h.lineIdx + 1}`,
            rule.id,
            rule.title,
            rule.q,
            rule.s,
            rule.c,
            rule.cwe,
            rule.ow,
            rule.cv,
            rule.ag,
            h.file.path,
            h.lineIdx + 1,
            `La ligne ${h.lineIdx + 1} de ${h.file.path} correspond au motif « ${rule.title} ».${extra}`,
            rule.cs,
            rule.r,
            rule.v,
            rawSlice,
            hl,
          ),
        );
      });

      if (hits.length > 0) {
        emit(
          agentIdx,
          rule.q === 'D' ? 'e' : 'w',
          `${rule.title} : ${hits.length} occurrence(s), première dans ${hits[0].file.path}:${hits[0].lineIdx + 1}.`,
        );
      }
    }
  };

  // === AGENT 3 (index 2): Sécurité ===
  callbacks.onProgress(54, 2);
  emit(2, 't', `Application des règles de sécurité sur ${files.length} fichier(s)…`);
  runRuleScan('Sécurité', 2);
  await sleep(180);

  // === AGENT 4 (index 3): Diagnostic & qualité ===
  callbacks.onProgress(68, 3);
  emit(3, 't', 'Analyse de la maintenabilité et des anomalies de code…');
  runRuleScan('Qualité', 3);

  const longFiles = files.filter(
    (f) => /^(js|jsx|ts|tsx|py)$/.test(getExt(f.path)) && (txt[f.path] || '').split('\n').length > 600,
  );
  longFiles.slice(0, 3).forEach((f) => {
    const lc = (txt[f.path] || '').split('\n').length;
    findings.push(
      makeFinding(
        `Q3:${f.path}:1`,
        'Q3',
        'Fichier très long (> 600 lignes)',
        'D',
        'Faible',
        'Qualité',
        'CWE-1121',
        '—',
        null,
        'Qualité',
        f.path,
        1,
        `${f.path} contient ${lc} lignes.`,
        'Relecture sécurité et maintenance plus difficiles.',
        'Découper le fichier en modules cohésifs à responsabilité unique.',
        'Mesurer le nombre de lignes après refactorisation.',
      ),
    );
    emit(3, 'w', `Fichier volumineux : ${f.path} (${lc} lignes).`);
  });

  let todoCount = 0;
  files.forEach((f) => {
    todoCount += ((txt[f.path] || '').match(/\b(TODO|FIXME)\b/g) || []).length;
  });
  if (todoCount > 5) {
    findings.push(
      makeFinding(
        'Q4:projet:0',
        'Q4',
        `Marqueurs TODO ou FIXME nombreux (${todoCount})`,
        'D',
        'Faible',
        'Qualité',
        '—',
        '—',
        null,
        'Qualité',
        '—',
        null,
        `${todoCount} marqueurs TODO ou FIXME ont été comptabilisés dans les fichiers lus.`,
        'Signal de tâches inachevées pouvant masquer des contrôles manquants.',
        'Traiter les éléments critiques ou les suivre dans un gestionnaire de tickets.',
        'Rechercher TODO et FIXME dans le dépôt.',
      ),
    );
    emit(3, 'w', `${todoCount} marqueurs TODO/FIXME repérés.`);
  }
  await sleep(160);

  // === AGENT 5 (index 4): Tests fonctionnels ===
  callbacks.onProgress(82, 4);
  emit(4, 't', 'Vérification des tests présents et comparaison README ↔ code…');
  const hasTests = has(/(\.(test|spec)\.\w+$|(^|\/)(__tests__|tests?)\/)/i);
  if (files.length > 0 && !hasTests) {
    findings.push(
      makeFinding(
        'T1:tests:0',
        'T1',
        'Aucun fichier de test automatisé détecté',
        'D',
        'Moyenne',
        'Fonctionnel',
        'CWE-1059',
        '—',
        null,
        'Tests fonctionnels',
        '—',
        null,
        'Aucun fichier .test/.spec ni dossier tests/ trouvé dans le projet.',
        'Les régressions fonctionnelles ou de sécurité ne sont pas détectées automatiquement.',
        'Ajouter des tests unitaires et d’intégration sur les routes et règles critiques.',
        'Lister les fichiers de test présents dans le dépôt.',
      ),
    );
    emit(4, 'w', 'Aucun test automatisé détecté.');
  }

  // README feature claims vs code body
  const codeBodyNorm = normalize(
    files
      .filter((f) => getExt(f.path) !== 'md')
      .map((f) => txt[f.path] || '')
      .join('\n'),
  );
  if (facts.readmePath && txt[facts.readmePath]) {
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
    ]);
    const lines = txt[facts.readmePath].split('\n');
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
          findings.push(
            makeFinding(
              `T2:${facts.readmePath}:${idx + 1}`,
              'T2',
              'Fonctionnalité annoncée absente ou non identifiable dans le code',
              'P',
              'Moyenne',
              'Fonctionnel',
              '—',
              '—',
              null,
              'Tests fonctionnels',
              facts.readmePath!,
              idx + 1,
              `« ${m[1].slice(0, 100)} » : ${keywords.length - matched} mot(s)-clé(s) sur ${keywords.length} introuvable(s) dans le code source.`,
              'Écart possible entre la promesse documentée et le logiciel réellement livré.',
              'Implémenter la fonctionnalité annoncée ou mettre à jour le README.',
              'Vérifier manuellement le parcours utilisateur annoncé.',
              [m[1].slice(0, 150)],
              0,
            ),
          );
          emit(4, 'w', `Annoncée dans README mais introuvable : « ${m[1].slice(0, 60)} ».`);
        }
      }
    });
  }
  await sleep(160);

  // === AGENT 6 (index 5): Synthèse & preuves ===
  callbacks.onProgress(94, 5);
  emit(5, 't', 'Dédoublonnage, vérifications automatiques et calcul des empreintes SHA-256…');

  if (!facts.hasDeployConfig) {
    findings.push(
      makeFinding(
        'Y1:deploiement:0',
        'Y1',
        'Chiffrement et configuration de production non déterminés',
        'I',
        'Informatif',
        'Sécurité',
        'CWE-311',
        'A02:2021',
        null,
        'Synthèse',
        '—',
        null,
        'Aucun fichier de déploiement (Dockerfile, CI, Vercel, Fly, Render) n’a été fourni.',
        'Impossible de conclure sur HTTPS, en-têtes de sécurité et isolation en production.',
        'Fournir les fichiers de déploiement pour compléter le périmètre.',
        'Ajouter la configuration de production et relancer l’audit.',
      ),
    );
  }

  if (!osvOk) {
    findings.push(
      makeFinding(
        'Y2:sca:0',
        'Y2',
        'Base complète de vulnérabilités OSV non consultée',
        'I',
        'Informatif',
        'Dépendances',
        'CWE-1104',
        'A06:2021',
        null,
        'Synthèse',
        '—',
        null,
        osvError || 'Aucun manifeste npm/PyPI ou service OSV indisponible.',
        'Des CVE connues peuvent ne pas apparaître dans ce rapport.',
        'Exécuter npm audit, pip-audit ou OSV-Scanner en complément.',
        'Relancer l’analyse lorsque la passerelle OSV.dev est joignable.',
      ),
    );
  }

  // Deduplicate by id
  const seen = new Set<string>();
  const deduped = findings.filter((f) => {
    if (seen.has(f.id)) return false;
    seen.add(f.id);
    return true;
  });

  // Apply contradiction checks & SHA-256 evidence hashing
  const nowIso = new Date().toISOString();
  let discardedCount = 0;

  for (const item of deduped) {
    item.hist.push({
      s: item.q,
      w: nowIso,
      r: `Détection initiale par l’agent ${item.ag}.`,
      author: 'Agent',
    });

    const verifier = CONTRADICTION_VERIFIERS[item.ruleId];
    if (verifier && (item.q === 'P' || item.q === 'D')) {
      const reason = verifier(item, txt);
      if (reason) {
        item.q = 'E';
        item.ec = reason;
        item.hist.push({
          s: 'E',
          w: nowIso,
          r: reason,
          author: 'Vérification auto',
        });
        discardedCount++;
        emit(5, 'o', `Constat écarté par vérification : ${item.t} (${item.f}${item.l ? `:${item.l}` : ''}).`);
      }
    }

    const hash = await sha256(item.code.join('\n') || item.p);
    item.ev.push({
      id: `EV-${fnvHash(item.id).toUpperCase()}`,
      src: item.ruleId === 'A5' ? 'API publique OSV.dev' : `Règle ${item.ruleId} (moteur statique ROAM)`,
      loc: item.f + (item.l ? `:${item.l}` : ''),
      nat: item.ruleId === 'A5' ? 'SCA (OSV)' : 'Statique',
      w: nowIso,
      sha: hash,
    });
  }

  // Sort by severity then certainty, assign readable references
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

  const projectSha = await sha256(
    files
      .slice(0, 120)
      .map((f) => `${f.path}\n${txt[f.path]}`)
      .join('\0'),
  );
  const { items: coverage, score: coverageScore } = buildCoverage({
    allCount: all.length,
    readCount: files.length,
    hasPkgJson: facts.hasPkgJson,
    osvOk,
    osvQueried,
    hasDeployConfig: facts.hasDeployConfig,
    hasDbSchema: facts.hasDbSchema,
  });

  const count = (q: Certainty) => deduped.filter((f) => f.q === q).length;
  emit(
    5,
    'o',
    `Audit consolidé : ${deduped.length} constat(s) (${count('D')} démontrés, ${count('P')} probables, ${count('I')} inconnus, ${discardedCount} écarté(s)). Couverture : ${coverageScore} %.`,
  );

  // Check previous run of same project
  const prevHistory = loadAuditHistory().find((h) => h.projectName === projectName);

  const runId = fnvHash(`${projectName}-${nowIso}`).slice(0, 6).toUpperCase();
  const result: AuditResult = {
    runId,
    projectName,
    sourceType,
    date: nowIso,
    projectSha,
    engineMeta: `Règles statiques ROAM (${STATIC_RULES.length} règles, ${Object.keys(CONTRADICTION_VERIFIERS).length} vérifications) · OSV.dev : ${osvOk ? `${osvQueried} paquet(s)` : 'indisponible'}`,
    filesTotal: all.length,
    filesRead: files.length,
    filesSkipped: Math.max(0, virtualFiles.length - files.length),
    osvQueried,
    osvOk,
    osvError,
    facts,
    findings: deduped,
    explanation,
    explanationSource,
    explanationError,
    plan,
    coverage,
    coverageScore,
    logs,
    agentLogs,
    prevIds: prevHistory?.findingIds,
    prevDate: prevHistory?.date,
  };

  saveAuditHistory({
    runId,
    projectName,
    sourceType,
    date: nowIso,
    findingIds: deduped.map((f) => f.id),
    total: deduped.length,
    d: count('D'),
    p: count('P'),
    i: count('I'),
    e: count('E'),
    coverageScore,
    projectSha,
  });

  callbacks.onProgress(100, 6);
  return result;
}

export function computeAttackChains(findings: Finding[]): Array<{
  title: string;
  description: string;
  chain: Finding[];
}> {
  const active = findings.filter((f) => f.q !== 'E');
  const results: Array<{ title: string; description: string; chain: Finding[] }> = [];
  for (const pat of ATTACK_CHAIN_PATTERNS) {
    const matched = pat.steps.map((ruleIds) =>
      active.filter((f) => ruleIds.includes(f.ruleId)),
    );
    if (matched.every((arr) => arr.length > 0)) {
      results.push({
        title: pat.title,
        description: pat.description,
        chain: matched.map((arr) => arr[0]),
      });
    }
  }
  return results;
}

export function buildSarif(audit: AuditResult): string {
  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'ROAM’S AUDIT',
            version: '2.0',
            rules: audit.findings.map((x) => ({
              id: x.cwe !== '—' ? x.cwe : x.ref,
              shortDescription: { text: x.t },
              help: { text: x.r },
            })),
          },
        },
        results: audit.findings.map((x) => ({
          ruleId: x.cwe !== '—' ? x.cwe : x.ref,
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
