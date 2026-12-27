import dotenv from 'dotenv';
dotenv.config();

import express, { type NextFunction, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AiProviderUnavailableError } from './server/aiProvider.ts';
import { orchestrator } from './server/orchestrator.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

// Lightweight security headers (iframe-compatible for preview environments)
app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (IS_PROD) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

// Correlation ID & structured secret-free logging for /api/* routes
app.use((req: Request, res: Response, next: NextFunction) => {
  const incomingId =
    typeof req.headers['x-request-id'] === 'string' ? req.headers['x-request-id'].slice(0, 64) : '';
  const requestId = /^[A-Za-z0-9._-]+$/.test(incomingId) ? incomingId : crypto.randomUUID();
  res.locals.requestId = requestId;
  res.setHeader('X-Request-Id', requestId);

  if (req.path.startsWith('/api/')) {
    const start = Date.now();
    res.on('finish', () => {
      console.log(
        JSON.stringify({
          ts: new Date().toISOString(),
          requestId,
          method: req.method,
          path: req.path,
          status: res.statusCode,
          durationMs: Date.now() - start,
        }),
      );
    });
  }
  next();
});

// In-memory sliding-window rate limiter per IP (no extra dependencies required)
function createRateLimiter(opts: { windowMs: number; max: number; label: string }) {
  const buckets = new Map<string, number[]>();
  const cleanupTimer = setInterval(() => {
    const cutoff = Date.now() - opts.windowMs;
    for (const [key, timestamps] of buckets.entries()) {
      const kept = timestamps.filter((t) => t > cutoff);
      if (kept.length === 0) buckets.delete(key);
      else buckets.set(key, kept);
    }
  }, Math.max(30000, opts.windowMs));
  cleanupTimer.unref?.();

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    const cutoff = now - opts.windowMs;
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const recent = (buckets.get(ip) || []).filter((t) => t > cutoff);
    if (recent.length >= opts.max) {
      res.setHeader('Retry-After', String(Math.ceil(opts.windowMs / 1000)));
      res.status(429).json({
        error: `Trop de requêtes (${opts.label}). Patientez quelques instants avant de réessayer.`,
      });
      return;
    }
    recent.push(now);
    buckets.set(ip, recent);
    next();
  };
}

const aiRateLimiter = createRateLimiter({ windowMs: 60_000, max: 20, label: 'API IA' });
const githubRateLimiter = createRateLimiter({ windowMs: 60_000, max: 12, label: 'GitHub' });
const osvRateLimiter = createRateLimiter({ windowMs: 60_000, max: 20, label: 'OSV.dev' });

// Constants matching client scanner limits
const IGNORE_RE =
  /(^|\/)(node_modules|\.git|dist|build|\.next|vendor|__pycache__|\.expo|coverage|\.venv|venv)\//i;
const TEXT_EXT_RE =
  /\.(js|jsx|ts|tsx|mjs|cjs|py|json|md|html|css|sql|yml|yaml|toml|php|rb|go|java|kt|swift|sh|txt|env)$|(^|\/)(\.env[\w.]*|Dockerfile|\.gitignore|requirements\.txt)$/i;
const SKIP_RE = /(\.min\.|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)/i;
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9._-]+$/;
const SAFE_BRANCH_RE = /^[a-zA-Z0-9._/-]+$/;
const SAFE_VULN_ID_RE = /^[A-Za-z0-9._-]+$/;

const isSafeRelPath = (p: string): boolean => {
  if (!p || p.length > 400) return false;
  if (p.startsWith('/') || p.includes('\\') || p.includes('\0')) return false;
  return !/(^|\/)\.\.(\/|$)/.test(p);
};

async function fetchWithTimeout(
  url: string,
  options: RequestInit = {},
  timeoutMs = 12000,
): Promise<globalThis.Response> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

// Health check (safe metadata only — never leaks keys or env values)
app.get('/api/health', (_req: Request, res: Response) => {
  res.json({
    ok: true,
    aiConfigured: orchestrator.isAiReady(),
    aiStats: orchestrator.getProviderStats(),
  });
});

// GitHub repository fetch proxy (hardened against SSRF)
app.post('/api/github/fetch', githubRateLimiter, async (req: Request, res: Response) => {
  const rawUrl = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
  const token =
    typeof req.headers['x-github-token'] === 'string'
      ? req.headers['x-github-token'].trim()
      : '';

  if (!rawUrl || rawUrl.length > 300) {
    res.status(400).json({ error: 'URL GitHub manquante ou invalide.' });
    return;
  }

  const match = rawUrl.match(
    /^https:\/\/github\.com\/([^/\s?#]+)\/([^/\s?#]+?)(?:\.git)?(?:\/tree\/([^\s?#]+))?\/?$/i,
  );
  if (!match) {
    res.status(400).json({
      error: 'Format attendu : https://github.com/utilisateur/depot',
    });
    return;
  }

  const owner = match[1];
  const repo = match[2];
  const requestedRef = match[3] || '';

  if (!SAFE_SEGMENT_RE.test(owner) || !SAFE_SEGMENT_RE.test(repo)) {
    res.status(400).json({ error: 'Nom de propriétaire ou de dépôt invalide.' });
    return;
  }
  if (requestedRef && (!SAFE_BRANCH_RE.test(requestedRef) || requestedRef.includes('..'))) {
    res.status(400).json({ error: 'Nom de branche invalide.' });
    return;
  }

  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'ROAMS-AUDIT',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  try {
    const repoInfoRes = await fetchWithTimeout(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
      { headers },
    );

    if (repoInfoRes.status === 404) {
      res.status(404).json({
        error: 'Dépôt introuvable. S’il est privé, fournissez un jeton GitHub en lecture seule.',
      });
      return;
    }
    if (repoInfoRes.status === 401) {
      res.status(401).json({ error: 'Jeton GitHub refusé ou expiré.' });
      return;
    }
    if (repoInfoRes.status === 403 || repoInfoRes.status === 429) {
      res.status(429).json({
        error: 'Limite de requêtes GitHub atteinte. Réessayez plus tard ou importez un ZIP.',
      });
      return;
    }
    if (!repoInfoRes.ok) {
      res.status(502).json({ error: `GitHub a répondu ${repoInfoRes.status}.` });
      return;
    }

    const repoInfo = (await repoInfoRes.json()) as {
      default_branch?: string;
      description?: string | null;
    };
    const ref = requestedRef || repoInfo.default_branch || 'main';
    if (!SAFE_BRANCH_RE.test(ref) || ref.includes('..')) {
      res.status(400).json({ error: 'Branche par défaut invalide.' });
      return;
    }

    const treeRes = await fetchWithTimeout(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(ref)}?recursive=1`,
      { headers },
    );
    if (!treeRes.ok) {
      res.status(502).json({ error: `Impossible de lire l’arbre Git (${treeRes.status}).` });
      return;
    }

    const treeData = (await treeRes.json()) as {
      sha?: string;
      truncated?: boolean;
      tree?: Array<{ path: string; type: string; size?: number }>;
    };
    const blobs = (treeData.tree || []).filter(
      (item) => item.type === 'blob' && isSafeRelPath(item.path),
    );

    const priority = (p: string): number => {
      if (/(^|\/)(package\.json|readme\.md|requirements\.txt|pyproject\.toml)$/i.test(p)) return 0;
      if (/^(src|app|server|backend|lib|routes|api|pages)\//i.test(p)) return 1;
      if (/(Dockerfile|docker-compose|\.github\/workflows|\.env)/i.test(p)) return 1;
      return 2;
    };

    const MAX_GITHUB_FETCH = 400;
    const eligibleBlobs = blobs.filter(
      (b) =>
        !IGNORE_RE.test(b.path) &&
        TEXT_EXT_RE.test(b.path) &&
        !SKIP_RE.test(b.path) &&
        (b.size ?? 0) <= 300000,
    );
    const pick = eligibleBlobs
      .sort((a, b) => priority(a.path) - priority(b.path))
      .slice(0, MAX_GITHUB_FETCH);

    const contents: Record<string, string> = {};
    let idx = 0;

    const worker = async () => {
      while (idx < pick.length) {
        const entry = pick[idx++];
        const encodedPath = entry.path.split('/').map(encodeURIComponent).join('/');
        try {
          const fileUrl = token
            ? `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedPath}?ref=${encodeURIComponent(ref)}`
            : `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${ref.split('/').map(encodeURIComponent).join('/')}/${encodedPath}`;
          const fileRes = await fetchWithTimeout(
            fileUrl,
            {
              headers: token
                ? {
                    Authorization: `Bearer ${token}`,
                    Accept: 'application/vnd.github.raw',
                    'User-Agent': 'ROAMS-AUDIT',
                  }
                : { 'User-Agent': 'ROAMS-AUDIT' },
            },
            10000,
          );
          if (fileRes.ok) {
            const text = await fileRes.text();
            if (text.length <= 300000) {
              contents[entry.path] = text;
            }
          }
        } catch {
          // Unreadable files remain absent and are reflected in coverage
        }
      }
    };

    await Promise.all(Array.from({ length: 8 }, worker));

    const fetchedFiles = Object.keys(contents).length;
    const notFetchedCount = Math.max(0, eligibleBlobs.length - fetchedFiles);

    res.json({
      name: `${owner}/${repo}`,
      ref,
      commitSha: treeData.sha || undefined,
      description: repoInfo.description || null,
      truncated: Boolean(treeData.truncated),
      totalFiles: blobs.length,
      eligibleFiles: eligibleBlobs.length,
      fetchedFiles,
      notFetchedCount,
      allPaths: blobs.map((b) => ({ path: b.path, size: b.size ?? 0 })),
      contents,
    });
  } catch (err) {
    const message =
      err instanceof Error && err.name === 'AbortError'
        ? 'Délai dépassé lors de la lecture du dépôt GitHub.'
        : 'Impossible de joindre GitHub pour le moment. Utilisez un fichier ZIP.';
    res.status(502).json({ error: message });
  }
});

// Live OSV.dev SCA vulnerability lookup
interface OsvQueryInput {
  ecosystem: 'npm' | 'PyPI';
  name: string;
  version: string;
  versionIsRange: boolean;
}

const cleanSemver = (raw: string): string | null => {
  const m = String(raw || '').match(/(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9.-]+)?)/);
  return m ? m[1] : null;
};

const isVersionRange = (raw: string): boolean => /^[\^~><=]|x|\*/i.test(String(raw || '').trim());

app.post('/api/osv/query', osvRateLimiter, async (req: Request, res: Response) => {
  const rawDeps = Array.isArray(req.body?.dependencies) ? req.body.dependencies : [];
  const deps: OsvQueryInput[] = rawDeps
    .slice(0, 120)
    .map((d: unknown) => {
      if (!d || typeof d !== 'object') return null;
      const item = d as Record<string, unknown>;
      const ecosystem = item.ecosystem === 'PyPI' ? 'PyPI' : item.ecosystem === 'npm' ? 'npm' : null;
      const name = typeof item.name === 'string' ? item.name.trim() : '';
      const rawVer = typeof item.version === 'string' ? item.version : '';
      const version = cleanSemver(rawVer);
      if (!ecosystem || !name || name.length > 160 || !version) return null;
      return { ecosystem, name, version, versionIsRange: isVersionRange(rawVer) };
    })
    .filter((x: OsvQueryInput | null): x is OsvQueryInput => x !== null);

  if (deps.length === 0) {
    res.json({ ok: true, queried: 0, rangeVersions: 0, advisories: [] });
    return;
  }

  try {
    const batchRes = await fetchWithTimeout(
      'https://api.osv.dev/v1/querybatch',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: deps.map((d) => ({
            package: { ecosystem: d.ecosystem, name: d.name },
            version: d.version,
          })),
        }),
      },
      12000,
    );

    if (!batchRes.ok) {
      res.status(502).json({
        ok: false,
        error: `Base OSV indisponible (${batchRes.status}).`,
        queried: 0,
        advisories: [],
      });
      return;
    }

    const batchJson = (await batchRes.json()) as {
      results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
    };
    const results = batchJson.results || [];

    const hits: Array<{ dep: OsvQueryInput; id: string }> = [];
    results.forEach((r, idx) => {
      const vulns = r.vulns || [];
      if (vulns.length > 0 && deps[idx]) {
        vulns.slice(0, 2).forEach((v) => {
          if (v.id && SAFE_VULN_ID_RE.test(v.id)) {
            hits.push({ dep: deps[idx], id: v.id });
          }
        });
      }
    });

    const uniqueIds = [...new Set(hits.map((h) => h.id))].slice(0, 20);
    const vulnDetails: Record<
      string,
      {
        summary?: string;
        aliases?: string[];
        database_specific?: { severity?: string };
      }
    > = {};

    await Promise.all(
      uniqueIds.map(async (id) => {
        try {
          const detailRes = await fetchWithTimeout(
            `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
            {},
            8000,
          );
          if (detailRes.ok) {
            vulnDetails[id] = (await detailRes.json()) as typeof vulnDetails[string];
          }
        } catch {
          // Keep advisory ID if detail lookup times out
        }
      }),
    );

    const rangeVersions = deps.filter((d) => d.versionIsRange).length;
    const advisories = hits.slice(0, 25).map(({ dep, id }) => {
      const detail = vulnDetails[id];
      const cve = detail?.aliases?.find((a) => /^CVE-\d{4}-\d+$/i.test(a)) || null;
      const sevLabel = detail?.database_specific?.severity || 'MODERATE';
      return {
        id,
        cve,
        ecosystem: dep.ecosystem,
        packageName: dep.name,
        version: dep.version,
        versionIsRange: dep.versionIsRange,
        summary:
          detail?.summary ||
          `Avis de sécurité public ${id} affectant ${dep.name} ${dep.version}.`,
        severity: sevLabel,
      };
    });

    res.json({ ok: true, queried: deps.length, rangeVersions, advisories });
  } catch {
    res.status(502).json({
      ok: false,
      error: 'Impossible de joindre la base publique OSV.dev.',
      queried: 0,
      advisories: [],
    });
  }
});

// Phase 1 Understanding routed via Orchestrator -> Agent 2 -> single AI provider
app.post('/api/ai/explain', aiRateLimiter, async (req: Request, res: Response) => {
  const facts = req.body?.facts;
  if (!facts || typeof facts !== 'object') {
    res.status(400).json({ error: 'Faits du projet manquants.' });
    return;
  }

  try {
    const result = await orchestrator.runUnderstanding(facts as Record<string, unknown>);
    res.json({ text: result.text });
  } catch (err) {
    if (err instanceof AiProviderUnavailableError) {
      res.status(503).json({ error: err.message });
      return;
    }
    const msg = err instanceof Error ? err.message : 'Erreur lors de la synthèse IA.';
    res.status(502).json({ error: msg });
  }
});

// Grounded Agent Conversation routed via Orchestrator -> Agent 6 -> single AI provider
app.post('/api/ai/chat', aiRateLimiter, async (req: Request, res: Response) => {
  const question =
    typeof req.body?.question === 'string' ? req.body.question.trim().slice(0, 1200) : '';
  const context = req.body?.context;
  const history = Array.isArray(req.body?.history) ? req.body.history.slice(-6) : [];

  if (!question || !context || typeof context !== 'object') {
    res.status(400).json({ error: 'Question ou contexte d’audit manquant.' });
    return;
  }

  try {
    const result = await orchestrator.runConversation({
      question,
      context: context as Record<string, unknown>,
      history,
    });
    res.json({ text: result.text });
  } catch (err) {
    if (err instanceof AiProviderUnavailableError) {
      res.status(503).json({ error: err.message });
      return;
    }
    const msg = err instanceof Error ? err.message : 'Erreur lors de la conversation IA.';
    res.status(502).json({ error: msg });
  }
});

// Remediation proposal routed via Orchestrator -> Agent 3 -> single AI provider
app.post('/api/ai/remediate', aiRateLimiter, async (req: Request, res: Response) => {
  const finding = req.body?.finding;
  if (!finding || typeof finding !== 'object') {
    res.status(400).json({ error: 'Constat manquant.' });
    return;
  }

  try {
    const proposal = await orchestrator.runRemediationProposal({
      ref: finding.ref,
      titre: finding.t,
      gravite: finding.s,
      certitude: finding.q,
      fichier: finding.f,
      ligne: finding.l,
      cwe: finding.cwe,
      extrait: finding.code,
      preuve: finding.p,
      recommandation: finding.r,
    });

    res.json({
      ...proposal,
      status: 'proposée',
      note: 'Proposition générée sans exécution ni test automatisé (validation humaine requise).',
    });
  } catch (err) {
    if (err instanceof AiProviderUnavailableError) {
      res.status(503).json({ error: err.message });
      return;
    }
    const msg =
      err instanceof Error ? err.message : 'Impossible de générer la proposition de correction.';
    res.status(502).json({ error: msg });
  }
});

// Mount Vite in dev or serve dist in prod
async function start() {
  if (IS_PROD) {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build non trouvé.');
      }
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  // Global Express error handler — never leak stack traces or secrets
  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    const requestId = res.locals?.requestId || 'unknown';
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        requestId,
        message: err?.message?.slice(0, 200) || 'Unhandled server error',
      }),
    );
    if (!res.headersSent) {
      res.status(500).json({ error: 'Erreur interne du serveur.', requestId });
    }
  });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ROAM'S AUDIT server listening on http://0.0.0.0:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
