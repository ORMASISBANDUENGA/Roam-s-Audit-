import type { ImportCycle } from '../../types/audit';

export const IGNORE_RE =
  /(^|\/)(node_modules|\.git|dist|build|\.next|vendor|__pycache__|\.expo|coverage|\.venv|venv)\//i;
export const TEXT_EXT_RE =
  /\.(js|jsx|ts|tsx|mjs|cjs|py|json|md|html|css|sql|yml|yaml|toml|php|rb|go|java|kt|swift|sh|txt|env)$|(^|\/)(\.env[\w.]*|Dockerfile|\.gitignore|requirements\.txt)$/i;
export const SKIP_RE = /(\.min\.|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)/i;

export const getExt = (p: string): string => (p.match(/\.(\w+)$/) || [])[1]?.toLowerCase() || '';

export const normalize = (s: string): string =>
  s
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '');

export const LANG_MAP: Record<string, string> = {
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

export const STACK_MARKERS: Array<[string, string]> = [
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

export const fnvHash = (s: string): string => {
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

const KNOWN_TOKEN_RE =
  /(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,})/g;
const BEARER_RE = /(Bearer\s+)[A-Za-z0-9._\-+/=]{16,}/gi;
const BASIC_AUTH_URL_RE = /(https?:\/\/)([^:\s/@]+):([^@\s/]+)@/gi;
const SECRET_ASSIGN_RE =
  /((?:api[_-]?key|jwt[_-]?secret|client[_-]?secret|access[_-]?token|secret|passwd|password|private[_-]?key)["']?\s*[:=]\s*["'])([^"'\n]{8,})(["'])/gi;
const ENV_SECRET_RE =
  /^(\s*(?:[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|DATABASE_URL|DB_URL)[A-Z0-9_]*)\s*=\s*)(.+)$/i;

/**
 * Redacts secrets on ANY line (known token formats, Bearer headers, basic-auth URLs, quoted secret assignments, .env values).
 */
export function redactSecretLine(line: string): string {
  let out = line.replace(KNOWN_TOKEN_RE, (m) => {
    if (m.startsWith('-----BEGIN')) return '-----BEGIN [CLÉ PRIVÉE MASQUÉE]-----';
    return `${m.slice(0, 4)}…[MASQUÉ]`;
  });
  out = out.replace(BEARER_RE, (_m, prefix: string) => `${prefix}[JETON MASQUÉ]`);
  out = out.replace(BASIC_AUTH_URL_RE, (_m, scheme: string) => `${scheme}[IDENTIFIANTS MASQUÉS]@`);
  out = out.replace(SECRET_ASSIGN_RE, (_m, prefix: string, val: string, suffix: string) => {
    if (/(example|placeholder|changeme|your[_-]|xxx|process\.env)/i.test(val)) {
      return `${prefix}${val}${suffix}`;
    }
    return `${prefix}${val.slice(0, 2)}…[MASQUÉ]${suffix}`;
  });
  if (ENV_SECRET_RE.test(out)) {
    out = out.replace(ENV_SECRET_RE, (_m, prefix: string, val: string) => {
      if (/(example|placeholder|changeme|your[_-]|xxx)/i.test(val)) return `${prefix}${val}`;
      return `${prefix}[VALEUR MASQUÉE]`;
    });
  }
  return out;
}

export function redactSnippetLines(lines: string[]): string[] {
  return lines.map((l) => redactSecretLine(l));
}

export function isCommentOnlyLine(line: string, ext: string): boolean {
  const t = line.trim();
  if (!t) return true;
  if (ext === 'py' || ext === 'sh' || ext === 'yml' || ext === 'yaml' || ext === 'toml') {
    return t.startsWith('#');
  }
  return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*') || t.startsWith('*/');
}

/**
 * Strips single-line and block comments while keeping line count intact for safe code scanning.
 */
export function stripCommentsPreserveLines(content: string, ext: string): string {
  if (ext === 'py' || ext === 'sh' || ext === 'yml' || ext === 'yaml' || ext === 'toml') {
    return content
      .split('\n')
      .map((line) => {
        const trimmed = line.trimStart();
        if (trimmed.startsWith('#')) return '';
        return line;
      })
      .join('\n');
  }
  if (/^(js|jsx|ts|tsx|mjs|cjs|php|go|java|kt|swift|css)$/.test(ext)) {
    return content
      .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, ' '))
      .split('\n')
      .map((line) => (line.trimStart().startsWith('//') ? '' : line))
      .join('\n');
  }
  return content;
}

/**
 * Canonical relative POSIX path normalization without leading "./" or redundant segments.
 */
export function normalizePosixPath(p: string): string {
  const parts = p.replace(/\\/g, '/').split('/');
  const out: string[] = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (out.length > 0) out.pop();
    } else {
      out.push(part);
    }
  }
  return out.join('/');
}

/**
 * Resolves a relative import specifier from a source file to an actual file path in the project.
 */
export function resolveImportPath(
  fromPath: string,
  specifier: string,
  knownPaths: Set<string>,
): string | null {
  if (!specifier.startsWith('.')) return null;
  const dir = fromPath.includes('/') ? fromPath.slice(0, fromPath.lastIndexOf('/')) : '';
  const base = normalizePosixPath(dir ? `${dir}/${specifier}` : specifier);

  const candidates = [base];
  const baseNoExt = base.replace(/\.(js|jsx|ts|tsx|mjs|cjs)$/, '');
  const exts = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py'];
  for (const ext of exts) {
    candidates.push(`${base}${ext}`);
    if (baseNoExt !== base) candidates.push(`${baseNoExt}${ext}`);
  }
  for (const ext of exts) {
    candidates.push(`${base}/index${ext}`);
    if (baseNoExt !== base) candidates.push(`${baseNoExt}/index${ext}`);
  }

  for (const c of candidates) {
    if (knownPaths.has(c)) return c;
  }
  return null;
}

/**
 * Detects import cycles on resolved edges using bounded DFS.
 */
export function detectImportCycles(edges: Array<[string, string]>, maxCycles = 5): ImportCycle[] {
  const adj = new Map<string, string[]>();
  for (const [from, to] of edges) {
    if (!adj.has(from)) adj.set(from, []);
    adj.get(from)!.push(to);
  }

  const visited = new Set<string>();
  const stack = new Set<string>();
  const path: string[] = [];
  const cycles: ImportCycle[] = [];
  const seenSig = new Set<string>();

  const dfs = (node: string) => {
    if (cycles.length >= maxCycles) return;
    visited.add(node);
    stack.add(node);
    path.push(node);

    for (const next of adj.get(node) || []) {
      if (cycles.length >= maxCycles) break;
      if (!visited.has(next)) {
        dfs(next);
      } else if (stack.has(next)) {
        const idx = path.indexOf(next);
        if (idx >= 0) {
          const cycleNodes = [...path.slice(idx), next];
          const sig = [...cycleNodes.slice(0, -1)].sort().join('|');
          if (!seenSig.has(sig)) {
            seenSig.add(sig);
            cycles.push({ nodes: cycleNodes });
          }
        }
      }
    }

    path.pop();
    stack.delete(node);
  };

  for (const node of adj.keys()) {
    if (!visited.has(node)) dfs(node);
    if (cycles.length >= maxCycles) break;
  }

  return cycles;
}

export function shortFileLabel(fullPath: string): string {
  return fullPath.split('/').pop()?.replace(/\.\w+$/, '') || fullPath;
}

export function isSensitiveFilePath(filePath: string): boolean {
  return /(auth|login|session|token|jwt|security|crypto|secret|config|admin|middleware|permission|role|payment|db|database|env)/i.test(
    filePath,
  );
}

export function isTestFilePath(filePath: string): boolean {
  return /(\.(test|spec)\.\w+$|(^|\/)(__tests__|tests?)\/)/i.test(filePath);
}

export function isExampleOrFixturePath(filePath: string): boolean {
  return /(\.example|\.sample|\.fixture|fixtures?\/|mocks?\/)/i.test(filePath);
}

export function computeFindingFingerprint(params: {
  file: string;
  line: number | null;
  cwe: string;
  ruleId: string;
  lineContent: string;
}): string {
  const family = params.cwe && params.cwe !== '—' ? params.cwe : params.ruleId;
  const lineBucket = params.line ? Math.floor(params.line / 3) : 0;
  const normalizedLine = params.lineContent.trim().replace(/\s+/g, ' ').slice(0, 120);
  return `FP-${fnvHash(`${params.file.toLowerCase()}|${family}|${lineBucket}|${normalizedLine}`).toUpperCase()}`;
}

export function isPlaceholderSecret(line: string): boolean {
  return /(example|placeholder|changeme|your[_-]|demo[_-]?key|fake[_-]?key|xxx+|process\.env|os\.environ)/i.test(
    line,
  );
}

export function hasRealTokenSignature(line: string): boolean {
  return /(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)/.test(
    line,
  );
}
