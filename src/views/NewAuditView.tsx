import { useRef, useState } from 'react';
import JSZip from 'jszip';
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  FolderOpen,
  GitBranch,
  Play,
  Upload,
} from 'lucide-react';
import { AGENTS } from '../lib/dossierData';
import type {
  AuditLogEntry,
  AuditResult,
  ProjectFacts,
  VirtualFile,
} from '../types/audit';

interface NewAuditViewProps {
  running: boolean;
  progress: number;
  activeAgent: number;
  logs: AuditLogEntry[];
  understanding: {
    facts: ProjectFacts;
    plan: string[];
    explanation: string;
  } | null;
  lastAudit: AuditResult | null;
  aiConsent: boolean;
  onToggleAiConsent: (val: boolean) => void;
  onStartAudit: (params: {
    projectName: string;
    sourceType: AuditResult['sourceType'];
    files: VirtualFile[];
  }) => Promise<void>;
  onRunSample: () => void;
  onOpenResults: () => void;
  onToast: (msg: string) => void;
}

const stripRootDir = (rawFiles: VirtualFile[]): { name: string; files: VirtualFile[] } => {
  const firstRoot = rawFiles[0]?.path.split('/')[0] || '';
  const allSameRoot =
    rawFiles.length > 0 &&
    firstRoot.length > 0 &&
    rawFiles.every((f) => f.path.startsWith(`${firstRoot}/`));
  if (allSameRoot) {
    return {
      name: firstRoot,
      files: rawFiles
        .map((f) => ({ ...f, path: f.path.slice(firstRoot.length + 1) }))
        .filter((f) => f.path.length > 0),
    };
  }
  return { name: 'projet-local', files: rawFiles };
};

export function NewAuditView({
  running,
  progress,
  activeAgent,
  logs,
  understanding,
  lastAudit,
  aiConsent,
  onToggleAiConsent,
  onStartAudit,
  onRunSample,
  onOpenResults,
  onToast,
}: NewAuditViewProps) {
  const [githubUrl, setGithubUrl] = useState('');
  const [githubToken, setGithubToken] = useState('');
  const [githubStatus, setGithubStatus] = useState<string | null>(null);
  const [fetchingRepo, setFetchingRepo] = useState(false);

  const [loadedFiles, setLoadedFiles] = useState<VirtualFile[]>([]);
  const [loadedName, setLoadedName] = useState<string>('');
  const [loadedSource, setLoadedSource] = useState<'zip' | 'folder' | null>(null);

  const [selectedAgent, setSelectedAgent] = useState<number>(0);
  const [openRep, setOpenRep] = useState<Record<string, boolean>>({ fn: true });

  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const dirInputRef = useRef<HTMLInputElement | null>(null);

  const handleZipChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 100 * 1024 * 1024) {
      onToast('Archive refusée : taille compressée supérieure à 100 Mo.');
      return;
    }
    try {
      const zip = await JSZip.loadAsync(file);
      const entries: VirtualFile[] = [];
      let totalSize = 0;
      let rejectedPaths = 0;

      zip.forEach((relPath, obj) => {
        if (obj.dir) return;
        if (relPath.startsWith('/') || relPath.includes('\\') || /(^|\/)\.\.(\/|$)/.test(relPath)) {
          rejectedPaths++;
          return;
        }
        const uncompressed =
          ((obj as unknown as { _data?: { uncompressedSize?: number } })._data?.uncompressedSize) || 0;
        totalSize += uncompressed;
        entries.push({
          path: relPath,
          size: uncompressed,
          read: () => obj.async('string'),
        });
      });

      if (entries.length > 20000 || totalSize > 400 * 1024 * 1024) {
        onToast('Archive refusée : nombre de fichiers ou taille décompressée excessive.');
        return;
      }

      const cleaned = stripRootDir(entries);
      setLoadedFiles(cleaned.files);
      setLoadedName(file.name.replace(/\.zip$/i, '') || cleaned.name);
      setLoadedSource('zip');
      onToast(
        `${cleaned.files.length} fichier(s) chargé(s) depuis le ZIP${rejectedPaths ? ` (${rejectedPaths} chemin(s) dangereux refusé(s))` : ''}.`,
      );
    } catch {
      onToast('Archive ZIP illisible ou corrompue.');
    }
  };

  const handleFolderChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const list = e.target.files;
    if (!list || list.length === 0) return;
    const raw: VirtualFile[] = [...list].map((f) => ({
      path: (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name,
      size: f.size,
      read: () => f.text(),
    }));
    const cleaned = stripRootDir(raw);
    setLoadedFiles(cleaned.files);
    setLoadedName(cleaned.name);
    setLoadedSource('folder');
    onToast(`${cleaned.files.length} fichier(s) chargé(s) depuis le dossier.`);
  };

  const handleGithubFetch = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = githubUrl.trim();
    if (!trimmed) {
      onToast('Indiquez l’URL d’un dépôt GitHub.');
      return;
    }
    setFetchingRepo(true);
    setGithubStatus('Connexion au proxy GitHub sécurisé…');
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (githubToken.trim()) {
        headers['x-github-token'] = githubToken.trim();
      }
      const resp = await fetch('/api/github/fetch', {
        method: 'POST',
        headers,
        body: JSON.stringify({ url: trimmed }),
      });
      const data = (await resp.json()) as {
        error?: string;
        name?: string;
        ref?: string;
        fetchedFiles?: number;
        totalFiles?: number;
        truncated?: boolean;
        allPaths?: Array<{ path: string; size: number }>;
        contents?: Record<string, string>;
      };
      setGithubToken(''); // Clear token from state immediately

      if (!resp.ok || !data.name || !data.allPaths || !data.contents) {
        setGithubStatus(data.error || 'Impossible de récupérer le dépôt GitHub.');
        return;
      }

      const contentsMap = data.contents;
      const vfiles: VirtualFile[] = data.allPaths.map((entry) => ({
        path: entry.path,
        size: contentsMap[entry.path] !== undefined ? entry.size : 300001,
        read: async () => contentsMap[entry.path] ?? '',
      }));

      setGithubStatus(
        `${data.name} (branche ${data.ref}) : ${data.fetchedFiles} fichier(s) texte lus sur ${data.totalFiles}${data.truncated ? ' (arbre tronqué)' : ''}.`,
      );
      await onStartAudit({
        projectName: data.name,
        sourceType: 'github',
        files: vfiles,
      });
    } catch {
      setGithubStatus('Erreur réseau lors de la lecture du dépôt. Essayez d’importer un ZIP.');
    } finally {
      setFetchingRepo(false);
    }
  };

  const handleLaunchLoaded = async () => {
    if (loadedFiles.length === 0 || !loadedSource) {
      onToast('Chargez d’abord une archive ZIP ou un dossier.');
      return;
    }
    await onStartAudit({
      projectName: loadedName || 'projet-local',
      sourceType: loadedSource,
      files: loadedFiles,
    });
  };

  const currentAgentMeta = AGENTS[selectedAgent] || AGENTS[0];
  const currentAgentLogs = logs.filter((l) => l.agentIndex === selectedAgent);

  return (
    <section className="view-enter mx-auto max-w-[1280px] px-5 py-10 sm:px-6">
      <div className="border-b border-[var(--line)] pb-6">
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text)] sm:text-3xl">
          Nouvelle analyse
        </h1>
        <p className="mt-1.5 text-sm text-[var(--muted)]">
          Fournissez une source principale. Tout contenu soumis (code, README, commentaires)
          est traité strictement comme une donnée non fiable, jamais comme une instruction.
        </p>
      </div>

      {/* Sources card */}
      <div className="mt-6 rounded-xl border border-[var(--line)] bg-[var(--surface)] p-6">
        <form onSubmit={handleGithubFetch} className="space-y-3">
          <label
            htmlFor="gh-url"
            className="flex items-center gap-2 text-sm font-semibold text-[var(--text)]"
          >
            <GitBranch className="h-4 w-4 text-[var(--accent)]" />
            <span>Dépôt GitHub public (ou privé avec jeton temporaire)</span>
          </label>
          <div className="flex flex-wrap gap-2.5">
            <input
              id="gh-url"
              type="text"
              value={githubUrl}
              onChange={(e) => setGithubUrl(e.target.value)}
              placeholder="https://github.com/utilisateur/depot"
              className="min-w-[240px] flex-1 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2.5 font-mono text-sm text-[var(--text)] placeholder:text-[var(--muted)]/70"
            />
            <input
              id="gh-token"
              type="password"
              value={githubToken}
              onChange={(e) => setGithubToken(e.target.value)}
              placeholder="Jeton GitHub (optionnel)"
              autoComplete="off"
              aria-label="Jeton GitHub optionnel"
              className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2.5 font-mono text-sm text-[var(--text)] placeholder:text-[var(--muted)]/70 sm:w-56"
            />
            <button
              type="submit"
              disabled={running || fetchingRepo}
              className="inline-flex cursor-pointer items-center gap-2 whitespace-nowrap rounded-lg bg-[var(--accent)] px-5 py-2.5 text-sm font-bold text-[#140a00] hover:opacity-90 disabled:opacity-50"
            >
              <span>{fetchingRepo ? 'Lecture…' : 'Analyser le dépôt'}</span>
            </button>
          </div>
          {githubStatus && (
            <p className="text-xs text-[var(--muted)]" aria-live="polite">
              {githubStatus}
            </p>
          )}
        </form>

        <div className="my-6 border-t border-[var(--line)]" />

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="flex flex-wrap items-center gap-2.5 lg:col-span-8">
            <input
              ref={zipInputRef}
              type="file"
              accept=".zip"
              onChange={handleZipChange}
              className="hidden"
              aria-label="Importer une archive ZIP"
            />
            <button
              type="button"
              onClick={() => zipInputRef.current?.click()}
              disabled={running}
              className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-4 py-2.5 text-sm font-semibold text-[var(--text)] hover:border-[var(--accent)]"
            >
              <Upload className="h-4 w-4 text-[var(--accent)]" />
              <span>Importer un ZIP</span>
            </button>

            <input
              ref={dirInputRef}
              type="file"
              onChange={handleFolderChange}
              className="hidden"
              aria-label="Importer un dossier local"
              {...({ webkitdirectory: '', directory: '', multiple: true } as Record<string, unknown>)}
            />
            <button
              type="button"
              onClick={() => dirInputRef.current?.click()}
              disabled={running}
              className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-4 py-2.5 text-sm font-semibold text-[var(--text)] hover:border-[var(--accent)]"
            >
              <FolderOpen className="h-4 w-4 text-[var(--accent)]" />
              <span>Choisir un dossier</span>
            </button>

            <button
              type="button"
              onClick={onRunSample}
              disabled={running}
              className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-4 py-2.5 text-sm font-semibold text-[var(--text)] hover:border-[var(--accent)]"
            >
              <Play className="h-4 w-4 text-[var(--amber)]" />
              <span>Projet d’exemple pédagogique</span>
            </button>

            {loadedFiles.length > 0 && (
              <button
                type="button"
                disabled={running}
                onClick={handleLaunchLoaded}
                className="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-[var(--accent)] px-5 py-2.5 text-sm font-bold text-[#140a00] hover:opacity-90 disabled:opacity-50"
              >
                <span>Lancer ({loadedFiles.length} fichiers)</span>
                <ArrowRight className="h-4 w-4" />
              </button>
            )}
          </div>

          <label className="flex cursor-pointer items-start gap-2.5 text-xs text-[var(--muted)] lg:col-span-4">
            <input
              type="checkbox"
              checked={aiConsent}
              onChange={(e) => onToggleAiConsent(e.target.checked)}
              className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--accent)]"
            />
            <span>
              <strong className="font-semibold text-[var(--text)]">
                Synthèse IA activée
              </strong>{' '}
              — autorise l’envoi de faits structurés (sans secrets en clair) à l’agent IA serveur.
            </span>
          </label>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="mt-6">
        <div className="flex items-center justify-between text-xs text-[var(--muted)]">
          <span>
            Orchestrateur :{' '}
            {running
              ? `agent actif — ${AGENTS[Math.min(activeAgent, 5)].name} (${Math.min(activeAgent + 1, 6)}/6)`
              : progress === 100
                ? 'audit terminé'
                : 'en attente d’un projet'}
          </span>
          <span className="font-mono tabular-nums">{progress} %</span>
        </div>
        <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-[var(--surface-2)]">
          <div
            className="h-full rounded-full bg-gradient-to-r from-[var(--accent)] to-[var(--gold)] transition-transform duration-300"
            style={{
              width: '100%',
              transformOrigin: 'left',
              transform: `scaleX(${progress / 100})`,
            }}
          />
        </div>
      </div>

      {/* Phase 1 Understanding Panel */}
      {understanding && (
        <div className="mt-6 rounded-xl border border-[var(--line)] bg-[var(--surface)] p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h2 className="text-lg font-bold text-[var(--text)]">
                Phase 1 : Compréhension préalable du logiciel
              </h2>
              <p className="mt-1 font-mono text-xs text-[var(--muted)]">
                {Object.entries(understanding.facts.langages)
                  .map(([k, v]) => `${k} ${v}`)
                  .join(' · ') || 'Langages non identifiés'}{' '}
                · Pile : {understanding.facts.pile.join(', ') || 'non identifiée'} ·{' '}
                {understanding.facts.allRoutes.length} route(s)
              </p>
            </div>
            {lastAudit && !running && (
              <button
                type="button"
                onClick={onOpenResults}
                className="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-[var(--accent)] px-4 py-2 text-sm font-bold text-[#140a00] hover:opacity-90"
              >
                <span>Voir les résultats</span>
                <ArrowRight className="h-4 w-4" />
              </button>
            )}
          </div>

          <p className="mt-4 whitespace-pre-wrap text-sm leading-relaxed text-[var(--text)]">
            {understanding.explanation}
          </p>

          {/* 5 Representations */}
          <div className="mt-5 divide-y divide-[var(--line)] border-t border-[var(--line)] text-sm">
            {[
              {
                key: 'tech',
                title: 'Représentation technologique',
                body: `Points d’entrée : ${understanding.facts.entrees.join(', ') || 'aucun'} · Scripts : ${Object.keys(understanding.facts.scripts).join(', ') || 'aucun'}`,
              },
              {
                key: 'arch',
                title: 'Représentation architecturale',
                body: understanding.facts.modules_centraux.length
                  ? `Modules les plus importés : ${understanding.facts.modules_centraux.join(', ')}`
                  : 'Aucun lien d’import relatif détecté.',
              },
              {
                key: 'fn',
                title: `Représentation fonctionnelle (${understanding.facts.modules.length} module(s))`,
                body: null,
              },
              {
                key: 'data',
                title: 'Représentation des données',
                body: `Tables : ${understanding.facts.tables.join(', ') || 'aucune'} · Variables env : ${understanding.facts.variables_env.join(', ') || 'aucune'} · Services externes : ${understanding.facts.appels_externes.join(', ') || 'aucun'}`,
              },
              {
                key: 'beh',
                title: 'Représentation comportementale',
                body: 'Non disponible : nécessite l’exécution de l’application dans un environnement isolé. Aucune affirmation comportementale n’est inventée.',
              },
            ].map((rep) => {
              const isOpen = Boolean(openRep[rep.key]);
              return (
                <div key={rep.key} className="py-3">
                  <button
                    type="button"
                    onClick={() => setOpenRep((prev) => ({ ...prev, [rep.key]: !prev[rep.key] }))}
                    className="flex w-full cursor-pointer items-center justify-between text-left font-semibold text-[var(--text)]"
                  >
                    <span>{rep.title}</span>
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 text-[var(--muted)]" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-[var(--muted)]" />
                    )}
                  </button>
                  {isOpen && rep.key === 'fn' && (
                    <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
                      {understanding.facts.modules.length === 0 ? (
                        <p className="text-xs text-[var(--muted)]">Aucun module reconstitué.</p>
                      ) : (
                        understanding.facts.modules.map((mod) => (
                          <div
                            key={mod.nom}
                            className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 text-xs"
                          >
                            <div className="flex flex-wrap items-center gap-x-2">
                              <span className="font-mono font-semibold text-[var(--text)]">
                                {mod.nom}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className={mod.decl ? 'text-[var(--ok)]' : 'text-[var(--unknown)]'}>
                                {mod.decl ? 'Déclaré README' : 'Non déclaré'}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className="text-[var(--muted)]">Déduit du code</span>
                            </div>
                            <p className="mt-1.5 text-[var(--muted)]">{mod.obj}</p>
                            <p className="mt-1 font-mono text-[11px] text-[var(--text)]">
                              {mod.ops.length > 0 ? mod.ops.join(', ') : `Fichiers : ${mod.fichiers.join(', ')}`}
                            </p>
                          </div>
                        ))
                      )}
                    </div>
                  )}
                  {isOpen && rep.body && (
                    <p className="mt-2 text-xs leading-relaxed text-[var(--muted)]">{rep.body}</p>
                  )}
                </div>
              );
            })}
          </div>

          {/* Audit Plan */}
          <div className="mt-4 border-t border-[var(--line)] pt-4">
            <h3 className="text-xs font-semibold text-[var(--muted)]">
              Plan d’investigation adapté par l’orchestrateur
            </h3>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-[var(--text)]">
              {understanding.plan.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* Orchestrator live console + clickable agent cards */}
      <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div
          role="log"
          aria-live="polite"
          className="h-[390px] overflow-y-auto rounded-xl border border-[var(--line)] bg-[var(--term-bg)] p-4 font-mono text-xs leading-relaxed text-[var(--term-fg)] lg:col-span-7"
        >
          {logs.length === 0 ? (
            <p className="text-[#a9987d]">En attente d’un projet à analyser…</p>
          ) : (
            logs.map((entry, idx) => (
              <div
                key={idx}
                className={
                  entry.level === 'e'
                    ? 'text-[#ff7a5c]'
                    : entry.level === 'w'
                      ? 'text-[#ffd84a]'
                      : entry.level === 'o'
                        ? 'text-[#4ade80]'
                        : 'text-[#d9cbb2]'
                }
              >
                <span className="mr-2 text-[#8f7e63] tabular-nums">[{entry.time}]</span>
                <span>{entry.message}</span>
              </div>
            ))
          )}
        </div>

        <div className="flex flex-col rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4 lg:col-span-5">
          <div className="flex flex-col divide-y divide-[var(--line)]">
            {AGENTS.map((ag) => {
              const state =
                activeAgent > ag.index
                  ? 'done'
                  : running && activeAgent === ag.index
                    ? 'run'
                    : 'idle';
              const isSelected = selectedAgent === ag.index;
              return (
                <button
                  key={ag.code}
                  type="button"
                  onClick={() => setSelectedAgent(ag.index)}
                  className={`flex cursor-pointer items-center justify-between gap-3 py-2 text-left text-xs transition-colors ${
                    isSelected ? 'text-[var(--accent)]' : 'text-[var(--muted)] hover:text-[var(--text)]'
                  }`}
                >
                  <span className="flex items-center gap-2.5 truncate">
                    <span className="w-6 font-mono font-semibold">{ag.code}</span>
                    <span className="truncate font-semibold">{ag.shortName}</span>
                  </span>
                  <span
                    className={`shrink-0 font-mono text-[11px] ${
                      state === 'done'
                        ? 'text-[var(--ok)]'
                        : state === 'run'
                          ? 'text-[var(--accent)]'
                          : 'text-[var(--muted)]'
                    }`}
                  >
                    {state === 'done' ? 'Terminé' : state === 'run' ? 'Actif' : 'En attente'}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="mt-4 flex-1 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 text-xs">
            <div className="font-semibold text-[var(--text)]">{currentAgentMeta.name}</div>
            <p className="mt-1 leading-relaxed text-[var(--muted)]">
              {currentAgentMeta.mission}
            </p>
            <p className="mt-2 font-mono text-[11px] text-[var(--muted)]">
              Découvertes : {currentAgentLogs.length} événement(s)
            </p>
            {currentAgentLogs.length > 0 && (
              <ul className="mt-1.5 max-h-24 list-disc space-y-1 overflow-y-auto pl-4 text-[11px] text-[var(--text)]">
                {currentAgentLogs.slice(-4).map((l, i) => (
                  <li key={i}>{l.message}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
