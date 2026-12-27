import { useEffect, useRef, useState } from 'react';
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
import { AGENT_BY_ID, AGENT_REGISTRY } from '../lib/agents/registry';
import type {
  AgentMission,
  AuditLogEntry,
  AuditMode,
  AuditPlanItem,
  AuditResult,
  ConflictRecord,
  ProjectFacts,
  VerificationResolution,
  VirtualFile,
} from '../types/audit';

interface NewAuditViewProps {
  running: boolean;
  progress: number;
  activeAgent: number;
  activeAgentIndices: number[];
  logs: AuditLogEntry[];
  missions: AgentMission[];
  verifications: VerificationResolution[];
  conflicts: ConflictRecord[];
  pendingApproval: {
    planItems: AuditPlanItem[];
    missingInfo: string[];
  } | null;
  understanding: {
    facts: ProjectFacts;
    plan: string[];
    explanation: string;
  } | null;
  lastAudit: AuditResult | null;
  aiConsent: boolean;
  auditMode: AuditMode;
  onToggleAiConsent: (val: boolean) => void;
  onChangeAuditMode: (mode: AuditMode) => void;
  onApprovePlan: (selectedIds: string[]) => void;
  onCancelPlan: () => void;
  onStartAudit: (params: {
    projectName: string;
    sourceType: AuditResult['sourceType'];
    files: VirtualFile[];
    commitSha?: string;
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
  activeAgentIndices,
  logs,
  missions,
  verifications,
  conflicts,
  pendingApproval,
  understanding,
  lastAudit,
  aiConsent,
  auditMode,
  onToggleAiConsent,
  onChangeAuditMode,
  onApprovePlan,
  onCancelPlan,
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
  const [consoleTab, setConsoleTab] = useState<'logs' | 'verifications' | 'conflicts'>('logs');
  const [selectedPlanIds, setSelectedPlanIds] = useState<string[]>([]);

  useEffect(() => {
    if (pendingApproval) {
      setSelectedPlanIds(
        pendingApproval.planItems.filter((p) => p.enabled).map((p) => p.id),
      );
    }
  }, [pendingApproval]);

  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const dirInputRef = useRef<HTMLInputElement | null>(null);

  const MAX_ZIP_BYTES = 50 * 1024 * 1024;
  const MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024;
  const MAX_IMPORT_FILES = 5000;

  const handleZipChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_ZIP_BYTES) {
      onToast('Archive refusée : taille compressée supérieure à 50 Mo.');
      return;
    }
    try {
      const zip = await JSZip.loadAsync(file);
      const entries: VirtualFile[] = [];
      let rejectedPaths = 0;
      let decodedBytes = 0;

      const items: Array<{ relPath: string; obj: JSZip.JSZipObject }> = [];
      zip.forEach((relPath, obj) => {
        if (obj.dir) return;
        if (relPath.startsWith('/') || relPath.includes('\\') || /(^|\/)\.\.(\/|$)/.test(relPath)) {
          rejectedPaths++;
          return;
        }
        items.push({ relPath, obj });
      });

      if (items.length > MAX_IMPORT_FILES) {
        onToast(`Archive refusée : plus de ${MAX_IMPORT_FILES} fichiers.`);
        return;
      }

      for (const { relPath, obj } of items) {
        entries.push({
          path: relPath,
          size: 0,
          read: async () => {
            const text = await obj.async('string');
            decodedBytes += text.length;
            if (decodedBytes > MAX_UNCOMPRESSED_BYTES) {
              throw new Error('Limite de taille décompressée dépassée (200 Mo).');
            }
            return text;
          },
        });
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
    const filesArr = [...list];
    if (filesArr.length > MAX_IMPORT_FILES) {
      onToast(`Dossier refusé : plus de ${MAX_IMPORT_FILES} fichiers.`);
      return;
    }
    const totalSize = filesArr.reduce((acc, f) => acc + f.size, 0);
    if (totalSize > MAX_UNCOMPRESSED_BYTES) {
      onToast('Dossier refusé : taille totale supérieure à 200 Mo.');
      return;
    }
    const raw: VirtualFile[] = filesArr.map((f) => ({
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
        commitSha?: string;
        fetchedFiles?: number;
        notFetchedCount?: number;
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
      const vfiles: VirtualFile[] = data.allPaths.map((entry) => {
        const fetched = Object.prototype.hasOwnProperty.call(contentsMap, entry.path);
        return {
          path: entry.path,
          size: entry.size,
          notFetched: !fetched,
          skipReason: !fetched ? 'non téléchargé (limite réseau ou type non texte)' : undefined,
          read: async () => contentsMap[entry.path] ?? '',
        };
      });

      const notFetchedNote =
        data.notFetchedCount && data.notFetchedCount > 0
          ? ` · ${data.notFetchedCount} fichier(s) éligible(s) non téléchargé(s)`
          : '';
      const shaNote = data.commitSha ? ` · arbre ${data.commitSha.slice(0, 8)}` : '';
      setGithubStatus(
        `${data.name} (branche ${data.ref}${shaNote}) : ${data.fetchedFiles} fichier(s) texte lus sur ${data.totalFiles}${notFetchedNote}${data.truncated ? ' (arbre tronqué)' : ''}.`,
      );
      await onStartAudit({
        projectName: data.name,
        sourceType: 'github',
        files: vfiles,
        commitSha: data.commitSha,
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

  const currentAgentMeta = AGENT_REGISTRY[selectedAgent] || AGENT_REGISTRY[0];
  const currentAgentLogs = logs.filter((l) => l.agentIndex === selectedAgent);
  const currentAgentMission = [...missions]
    .reverse()
    .find((m) => m.agentId === currentAgentMeta.id);

  const togglePlanItem = (id: string, required: boolean) => {
    if (required) return;
    setSelectedPlanIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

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

          <div className="space-y-3 lg:col-span-4">
            <label className="flex cursor-pointer items-start gap-2.5 text-xs text-[var(--muted)]">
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
                — autorise l’envoi de faits structurés (secrets masqués) à l’agent IA serveur.
              </span>
            </label>
            <div className="flex items-center justify-between gap-2 text-xs">
              <label htmlFor="audit-mode" className="text-[var(--muted)]">
                Mode d’orchestration
              </label>
              <select
                id="audit-mode"
                value={auditMode}
                disabled={running}
                onChange={(e) => onChangeAuditMode(e.target.value as AuditMode)}
                className="rounded-md border border-[var(--line)] bg-[var(--surface-2)] px-2.5 py-1.5 text-xs font-semibold text-[var(--text)] disabled:opacity-50"
              >
                <option value="autonomous">Autonome</option>
                <option value="hybrid">Hybride (valider le plan)</option>
              </select>
            </div>
          </div>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="mt-6">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--muted)]">
          <span>
            Orchestrateur :{' '}
            {pendingApproval
              ? 'en attente de validation du plan (mode hybride)'
              : running
                ? activeAgentIndices.length > 1
                  ? `exécution parallèle (${activeAgentIndices.map((i) => AGENT_REGISTRY[i]?.shortName).filter(Boolean).join(', ')})`
                  : `agent actif — ${AGENT_REGISTRY[Math.min(activeAgent, 5)].name} (${Math.min(activeAgent + 1, 6)}/6)`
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

          {/* Audit Plan / Hybrid Control Gate */}
          <div className="mt-4 border-t border-[var(--line)] pt-4">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-xs font-semibold text-[var(--muted)]">
                {pendingApproval
                  ? 'Validation requise : plan d’investigation adapté par l’orchestrateur'
                  : 'Plan d’investigation adapté par l’orchestrateur'}
              </h3>
              {pendingApproval && (
                <span className="font-mono text-[11px] font-semibold text-[var(--accent)]">
                  Mode hybride contrôlé
                </span>
              )}
            </div>

            {pendingApproval ? (
              <div className="mt-3 space-y-3">
                {pendingApproval.missingInfo.length > 0 && (
                  <div className="rounded-lg border border-[var(--warn)]/40 bg-[var(--surface-2)] p-3 text-xs">
                    <div className="font-semibold text-[var(--warn)]">
                      Informations manquantes signalées avant investigation
                    </div>
                    <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[var(--muted)]">
                      {pendingApproval.missingInfo.map((info, idx) => (
                        <li key={idx}>{info}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="space-y-2">
                  {pendingApproval.planItems.map((item) => {
                    const checked = item.required || selectedPlanIds.includes(item.id);
                    const agent = AGENT_BY_ID[item.agentId];
                    return (
                      <label
                        key={item.id}
                        className={`flex items-start gap-3 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 text-xs ${
                          item.required ? 'opacity-90' : 'cursor-pointer hover:border-[var(--accent)]'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={item.required}
                          onChange={() => togglePlanItem(item.id, item.required)}
                          className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--accent)]"
                        />
                        <span className="min-w-0 flex-1">
                          <span className="flex flex-wrap items-center gap-x-2 font-semibold text-[var(--text)]">
                            <span className="font-mono text-[var(--accent)]">{agent.code}</span>
                            <span>{item.title}</span>
                            {item.required && (
                              <span className="font-mono text-[11px] font-normal text-[var(--muted)]">
                                (obligatoire)
                              </span>
                            )}
                          </span>
                          <span className="mt-0.5 block text-[var(--muted)]">{item.reason}</span>
                        </span>
                      </label>
                    );
                  })}
                </div>

                <div className="flex flex-wrap items-center gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={() => onApprovePlan(selectedPlanIds)}
                    className="inline-flex cursor-pointer items-center gap-2 rounded-lg bg-[var(--accent)] px-4 py-2 text-xs font-bold text-[#140a00] hover:opacity-90"
                  >
                    <span>Valider et lancer les investigations</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={onCancelPlan}
                    className="cursor-pointer rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-4 py-2 text-xs font-semibold text-[var(--text)] hover:border-[var(--danger)] hover:text-[var(--danger)]"
                  >
                    Annuler
                  </button>
                </div>
              </div>
            ) : (
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-[var(--text)]">
                {understanding.plan.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}

      {/* Orchestrator live console + clickable agent cards */}
      <div className="mt-6 grid grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="flex h-[430px] flex-col overflow-hidden rounded-xl border border-[var(--line)] bg-[var(--term-bg)] lg:col-span-7">
          <div className="flex items-center gap-1 border-b border-[var(--line)]/60 px-3 py-2 text-xs">
            {[
              { id: 'logs' as const, label: `Journal (${logs.length})` },
              {
                id: 'verifications' as const,
                label: `Interactions (${verifications.length})`,
              },
              {
                id: 'conflicts' as const,
                label: `Arbitrages (${conflicts.length})`,
              },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setConsoleTab(tab.id)}
                className={`cursor-pointer rounded-md px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors ${
                  consoleTab === tab.id
                    ? 'bg-[var(--accent)]/20 text-[var(--accent)]'
                    : 'text-[#a9987d] hover:text-[#f5ede0]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {consoleTab === 'logs' && (
            <div
              role="log"
              aria-live="polite"
              className="flex-1 overflow-y-auto p-4 font-mono text-xs leading-relaxed text-[var(--term-fg)]"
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
          )}

          {consoleTab === 'verifications' && (
            <div className="flex-1 overflow-y-auto p-4 text-xs text-[var(--term-fg)]">
              {verifications.length === 0 ? (
                <p className="font-mono text-[#a9987d]">
                  Aucune demande de vérification croisée émise pour le moment.
                </p>
              ) : (
                <div className="space-y-3">
                  {verifications.map((vr) => {
                    const outcomeClass =
                      vr.outcome === 'CONTRADICTED'
                        ? 'text-[#4ade80]'
                        : vr.outcome === 'CONFIRMED'
                          ? 'text-[#ffd84a]'
                          : 'text-[#d9cbb2]';
                    return (
                      <div
                        key={vr.requestId}
                        className="border-b border-[#3a3022] pb-2.5 last:border-b-0"
                      >
                        <div className="flex flex-wrap items-center gap-x-2 font-mono text-[11px]">
                          <span className="text-[var(--accent)]">{vr.requestId}</span>
                          <span>
                            {AGENT_BY_ID[vr.fromAgent].code} → {AGENT_BY_ID[vr.toAgent].code}
                          </span>
                          <span className={outcomeClass}>{vr.outcome}</span>
                          <span className="text-[#8f7e63]">{vr.targetFile}</span>
                        </div>
                        <p className="mt-1 text-[#f2e8d5]">{vr.summary}</p>
                        <p className="mt-0.5 font-mono text-[11px] text-[#a9987d]">
                          {vr.evidenceNote}
                        </p>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {consoleTab === 'conflicts' && (
            <div className="flex-1 overflow-y-auto p-4 text-xs text-[var(--term-fg)]">
              {conflicts.length === 0 ? (
                <p className="font-mono text-[#a9987d]">
                  Aucun conflit ni doublon arbitré pour le moment.
                </p>
              ) : (
                <div className="space-y-3">
                  {conflicts.map((cf) => (
                    <div
                      key={cf.id}
                      className="border-b border-[#3a3022] pb-2.5 last:border-b-0"
                    >
                      <div className="flex flex-wrap items-center gap-x-2 font-mono text-[11px]">
                        <span className="text-[var(--accent)]">{cf.id}</span>
                        <span className="text-[#ffd84a]">{cf.type}</span>
                        <span className="text-[#8f7e63]">{cf.target}</span>
                      </div>
                      <p className="mt-1 text-[#f2e8d5]">{cf.description}</p>
                      <p className="mt-0.5 text-[#4ade80]">{cf.resolution}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="flex flex-col rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4 lg:col-span-5">
          <div className="flex flex-col divide-y divide-[var(--line)]">
            {AGENT_REGISTRY.map((ag) => {
              const mission = [...missions].reverse().find((m) => m.agentId === ag.id);
              const isParallelActive = running && activeAgentIndices.includes(ag.index);
              const state =
                mission?.status === 'skipped'
                  ? 'skipped'
                  : mission?.status === 'failed'
                    ? 'failed'
                    : mission?.status === 'completed'
                      ? 'done'
                      : isParallelActive || (running && activeAgent === ag.index)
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
                          : state === 'skipped'
                            ? 'text-[var(--unknown)]'
                            : state === 'failed'
                              ? 'text-[var(--danger)]'
                              : 'text-[var(--muted)]'
                    }`}
                  >
                    {state === 'done'
                      ? mission?.durationMs !== undefined
                        ? `Terminé (${mission.durationMs} ms)`
                        : 'Terminé'
                      : state === 'run'
                        ? 'Actif'
                        : state === 'skipped'
                          ? 'Ignoré'
                          : state === 'failed'
                            ? 'Échec'
                            : 'En attente'}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="mt-4 flex-1 overflow-y-auto rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 text-xs">
            <div className="font-semibold text-[var(--text)]">{currentAgentMeta.name}</div>
            <p className="mt-1 leading-relaxed text-[var(--muted)]">
              {currentAgentMeta.mission}
            </p>
            <p className="mt-2 font-mono text-[11px] text-[var(--muted)]">
              Outils réels : {currentAgentMeta.tools.map((t) => t.label).join(' · ')}
            </p>
            {currentAgentMission?.summary && (
              <p className="mt-1.5 font-mono text-[11px] text-[var(--ok)]">
                Mission : {currentAgentMission.summary}
              </p>
            )}
            <p className="mt-1.5 text-[11px] text-[var(--muted)]">
              Limite : {currentAgentMeta.limit}
            </p>
            {currentAgentLogs.length > 0 && (
              <ul className="mt-2 max-h-20 list-disc space-y-1 overflow-y-auto pl-4 text-[11px] text-[var(--text)]">
                {currentAgentLogs.slice(-3).map((l, i) => (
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
