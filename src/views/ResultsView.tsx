import { useMemo, useState } from 'react';
import { Download, Printer, Send } from 'lucide-react';
import {
  CERTAINTY_LABEL,
  SEVERITY_RANK,
  type AppView,
  type AuditResult,
  type Certainty,
  type ChatMessage,
  type Finding,
} from '../types/audit';
import { buildSarif, downloadTextFile } from '../lib/engine';

interface ResultsViewProps {
  audit: AuditResult | null;
  aiConsent: boolean;
  chatMessages: ChatMessage[];
  onSendChat: (question: string) => Promise<void>;
  chatLoading: boolean;
  onSelectFinding: (finding: Finding) => void;
  onNavigate: (view: AppView) => void;
  onToast: (msg: string) => void;
}

type FilterKey = 'all' | 'Critique' | 'Élevée' | 'Moyenne' | 'I' | 'E';

const certColor = (q: Certainty) =>
  q === 'D'
    ? 'text-[var(--ok)]'
    : q === 'P'
      ? 'text-[var(--warn)]'
      : q === 'I'
        ? 'text-[var(--unknown)]'
        : 'text-[var(--muted)]';

const sevColor = (s: Finding['s']) =>
  s === 'Critique'
    ? 'text-[var(--danger)]'
    : s === 'Élevée'
      ? 'text-[var(--accent)]'
      : s === 'Moyenne'
        ? 'text-[var(--amber)]'
        : 'text-[var(--muted)]';

export function ResultsView({
  audit,
  aiConsent,
  chatMessages,
  onSendChat,
  chatLoading,
  onSelectFinding,
  onNavigate,
  onToast,
}: ResultsViewProps) {
  const [filter, setFilter] = useState<FilterKey>('all');
  const [query, setQuery] = useState('');
  const [sortBy, setSortBy] = useState<'sev' | 'file' | 'conf'>('sev');
  const [groupBy, setGroupBy] = useState<'none' | 'c' | 'ag'>('none');
  const [question, setQuestion] = useState('');

  const filtered = useMemo(() => {
    if (!audit) return [];
    const q = query.trim().toLowerCase();
    const list = audit.findings.filter((f) => {
      if (filter === 'Critique' && f.s !== 'Critique') return false;
      if (filter === 'Élevée' && f.s !== 'Élevée') return false;
      if (filter === 'Moyenne' && f.s !== 'Moyenne') return false;
      if (filter === 'I' && f.q !== 'I') return false;
      if (filter === 'E' && f.q !== 'E') return false;
      if (!q) return true;
      return `${f.ref} ${f.t} ${f.f} ${f.cwe} ${f.c} ${f.ag}`.toLowerCase().includes(q);
    });
    return [...list].sort((a, b) => {
      if (sortBy === 'file') return a.f.localeCompare(b.f);
      if (sortBy === 'conf') return a.q.localeCompare(b.q);
      return SEVERITY_RANK[a.s] - SEVERITY_RANK[b.s];
    });
  }, [audit, filter, query, sortBy]);

  if (!audit) {
    return (
      <section className="view-enter mx-auto max-w-[1280px] px-5 py-16 sm:px-6">
        <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-10 text-center">
          <h1 className="text-2xl font-bold text-[var(--text)]">Aucun résultat d’audit</h1>
          <p className="mx-auto mt-2 max-w-md text-sm text-[var(--muted)]">
            Lancez une nouvelle analyse pour inspecter les constats, les preuves hachées
            en SHA-256, la couverture réelle et le rapport consolidé.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('new')}
            className="mt-6 cursor-pointer rounded-lg bg-[var(--accent)] px-5 py-2.5 text-sm font-bold text-[#140a00] hover:opacity-90"
          >
            Nouvelle analyse
          </button>
        </div>
      </section>
    );
  }

  const count = (fn: (f: Finding) => boolean) => audit.findings.filter(fn).length;
  const total = audit.findings.length;
  const proven = count((f) => f.q === 'D');
  const probable = count((f) => f.q === 'P');
  const unknown = count((f) => f.q === 'I');
  const discarded = count((f) => f.q === 'E');

  const prevIds = audit.prevIds;
  const resolvedSincePrev = prevIds
    ? prevIds.filter((id) => !audit.findings.some((f) => f.id === id)).length
    : 0;

  const grouped: Array<{ label: string; items: Finding[] }> =
    groupBy === 'none'
      ? [{ label: '', items: filtered }]
      : Object.entries(
          filtered.reduce<Record<string, Finding[]>>((acc, item) => {
            const k = groupBy === 'c' ? item.c : item.ag;
            (acc[k] = acc[k] || []).push(item);
            return acc;
          }, {}),
        ).map(([label, items]) => ({ label, items }));

  const topRecommendations = audit.findings
    .filter((f) => f.q === 'D' || f.q === 'P')
    .sort((a, b) => SEVERITY_RANK[a.s] - SEVERITY_RANK[b.s])
    .slice(0, 5);

  const handleChatSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = question.trim();
    if (!q || chatLoading) return;
    setQuestion('');
    await onSendChat(q);
  };

  const filters: Array<{ key: FilterKey; label: string; n: number }> = [
    { key: 'all', label: 'Tous', n: total },
    { key: 'Critique', label: 'Critiques', n: count((f) => f.s === 'Critique') },
    { key: 'Élevée', label: 'Élevés', n: count((f) => f.s === 'Élevée') },
    { key: 'Moyenne', label: 'Moyens', n: count((f) => f.s === 'Moyenne') },
    { key: 'I', label: 'Inconnus', n: unknown },
    { key: 'E', label: 'Écartés', n: discarded },
  ];

  return (
    <section className="view-enter mx-auto max-w-[1280px] px-5 py-10 sm:px-6">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-[var(--line)] pb-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text)] sm:text-3xl">
            Résultats : {audit.projectName}
          </h1>
          <p className="mt-1.5 font-mono text-xs text-[var(--muted)] break-all">
            Run #{audit.runId} · SHA-256 {audit.projectSha.slice(0, 16)}…
            {audit.commitSha ? ` · Arbre Git ${audit.commitSha.slice(0, 8)}` : ''} ·{' '}
            {audit.filesRead}/{audit.filesTotal} fichiers lus
            {audit.sourceExcludedSummary ? ` (exclus : ${audit.sourceExcludedSummary})` : ''}
            {prevIds ? ` · ${resolvedSincePrev} résolu(s) depuis l’audit précédent` : ' · premier audit'}
          </p>
          <p className="mt-1 text-xs text-[var(--muted)]">{audit.engineMeta}</p>
        </div>

        <div className="no-print flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => {
              downloadTextFile(
                `roams-audit-${audit.runId}.json`,
                JSON.stringify(audit, null, 2),
              );
              onToast('Rapport JSON téléchargé.');
            }}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text)] hover:border-[var(--accent)]"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            onClick={() => {
              downloadTextFile(
                `roams-audit-${audit.runId}.sarif`,
                buildSarif(audit),
                'application/sarif+json',
              );
              onToast('Rapport SARIF 2.1.0 téléchargé.');
            }}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text)] hover:border-[var(--accent)]"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export SARIF</span>
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3.5 py-2 text-xs font-semibold text-[var(--text)] hover:border-[var(--accent)]"
          >
            <Printer className="h-3.5 w-3.5" />
            <span>Imprimer</span>
          </button>
        </div>
      </div>

      {/* Coverage card */}
      <div className="mt-6 rounded-xl border border-[var(--line)] bg-[var(--surface)] p-5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-sm font-bold text-[var(--text)]">
            Couverture de l’audit :{' '}
            <span className="font-mono text-[var(--accent)] tabular-nums">
              {audit.coverageScore} %
            </span>
          </h2>
          <span className="text-xs text-[var(--muted)]">
            Une couverture élevée ne prouve pas que l’application est sûre.
          </span>
        </div>
        <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-[var(--surface-2)]">
          <div
            className="h-full rounded-full bg-gradient-to-r from-[var(--accent)] to-[var(--gold)]"
            style={{ width: `${audit.coverageScore}%` }}
          />
        </div>
        <div className="mt-4 grid grid-cols-1 gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
          {audit.coverage.map((item) => {
            const st = item.status;
            const label =
              st === 'audited'
                ? 'Audité'
                : st === 'detected_only'
                  ? 'Détecté seul'
                  : st === 'not_executed'
                    ? 'Non exécuté'
                    : st === 'unavailable'
                      ? 'Indisponible'
                      : item.ratio >= 1
                        ? 'Fait'
                        : item.ratio > 0
                          ? 'Partiel'
                          : 'Non';
            const cls =
              st === 'audited'
                ? item.ratio >= 0.9
                  ? 'text-[var(--ok)]'
                  : 'text-[var(--warn)]'
                : st === 'detected_only'
                  ? 'text-[var(--warn)]'
                  : 'text-[var(--unknown)]';
            return (
              <div key={item.label} className="flex items-start justify-between gap-2" title={item.detail}>
                <span className="text-[var(--text)]">{item.label}</span>
                <span className={`shrink-0 font-mono ${cls}`}>{label}</span>
              </div>
            );
          })}
        </div>
      </div>

      {/* KPIs */}
      <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-5">
        {[
          { label: 'Constats', value: total, cls: 'text-[var(--text)]' },
          { label: 'Démontrés', value: proven, cls: 'text-[var(--ok)]' },
          { label: 'Probables', value: probable, cls: 'text-[var(--warn)]' },
          { label: 'Inconnus', value: unknown, cls: 'text-[var(--unknown)]' },
          { label: 'Écartés', value: discarded, cls: 'text-[var(--muted)]' },
        ].map((k) => (
          <div
            key={k.label}
            className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4"
          >
            <div className={`text-2xl font-extrabold tabular-nums ${k.cls}`}>{k.value}</div>
            <div className="mt-0.5 text-xs text-[var(--muted)]">{k.label}</div>
          </div>
        ))}
      </div>

      {/* Filters & controls */}
      <div className="no-print mt-6 space-y-3">
        <div className="flex flex-wrap gap-1.5">
          {filters.map((f) => {
            const active = filter === f.key;
            return (
              <button
                key={f.key}
                type="button"
                aria-pressed={active}
                onClick={() => setFilter(f.key)}
                className={`cursor-pointer whitespace-nowrap rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors tabular-nums ${
                  active
                    ? 'border-[var(--accent)] bg-[var(--surface-2)] text-[var(--accent)]'
                    : 'border-[var(--line)] bg-[var(--surface)] text-[var(--muted)] hover:text-[var(--text)]'
                }`}
              >
                {f.label} ({f.n})
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap gap-2.5">
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Rechercher un constat, un fichier, une CWE, un agent…"
            aria-label="Rechercher dans les constats"
            className="min-w-[220px] flex-1 rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3.5 py-2 text-sm text-[var(--text)] placeholder:text-[var(--muted)]/70"
          />
          <select
            aria-label="Trier les constats"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'sev' | 'file' | 'conf')}
            className="rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3 py-2 text-xs font-semibold text-[var(--text)]"
          >
            <option value="sev">Trier : gravité</option>
            <option value="file">Trier : fichier</option>
            <option value="conf">Trier : certitude</option>
          </select>
          <select
            aria-label="Grouper les constats"
            value={groupBy}
            onChange={(e) => setGroupBy(e.target.value as 'none' | 'c' | 'ag')}
            className="rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3 py-2 text-xs font-semibold text-[var(--text)]"
          >
            <option value="none">Grouper : aucun</option>
            <option value="c">Grouper : catégorie</option>
            <option value="ag">Grouper : agent</option>
          </select>
        </div>
      </div>

      {/* Findings list */}
      <div className="mt-5 space-y-5">
        {filtered.length === 0 ? (
          <p className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-6 text-sm text-[var(--muted)]">
            Aucun constat ne correspond à ces filtres.
          </p>
        ) : (
          grouped.map((grp) => (
            <div key={grp.label || 'all'} className="space-y-2">
              {grp.label && (
                <h3 className="text-xs font-semibold text-[var(--muted)]">
                  {grp.label} ({grp.items.length})
                </h3>
              )}
              <div className="divide-y divide-[var(--line)] overflow-hidden rounded-xl border border-[var(--line)] bg-[var(--surface)]">
                {grp.items.map((item) => {
                  const isNew = prevIds && !prevIds.includes(item.id);
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onSelectFinding(item)}
                      className="flex w-full cursor-pointer flex-col gap-2 px-4 py-3.5 text-left transition-colors hover:bg-[var(--surface-2)]/70 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-x-2 text-xs text-[var(--muted)]">
                          <span className="font-mono">{item.ref}</span>
                          <span aria-hidden="true">·</span>
                          <span className={`font-semibold ${sevColor(item.s)}`}>{item.s}</span>
                          {item.cwe !== '—' && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono">{item.cwe}</span>
                            </>
                          )}
                          <span aria-hidden="true">·</span>
                          <span>{item.ag}</span>
                          {isNew && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="font-semibold text-[var(--gold)]">Nouveau</span>
                            </>
                          )}
                        </div>
                        <div className="mt-1 truncate text-sm font-semibold text-[var(--text)]">
                          {item.t}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-xs text-[var(--muted)]">
                          {item.f}
                          {item.l ? `:${item.l}` : ''}
                        </div>
                      </div>
                      <span
                        className={`shrink-0 font-mono text-xs font-semibold ${certColor(item.q)}`}
                      >
                        {CERTAINTY_LABEL[item.q]}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))
        )}
      </div>

      {/* Executive Synthesis Report */}
      <div className="mt-10 space-y-4">
        <h2 className="text-xl font-bold text-[var(--text)]">Rapport de synthèse</h2>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-5">
            <h3 className="text-sm font-semibold text-[var(--text)]">
              Présentation et fonctionnement
            </h3>
            <p className="mt-2 whitespace-pre-wrap text-sm leading-relaxed text-[var(--muted)]">
              {audit.explanation}
            </p>
            <p className="mt-3 font-mono text-[11px] text-[var(--muted)]">
              Origine :{' '}
              {audit.explanationSource === 'ai'
                ? 'Synthèse rédigée par l’agent IA serveur à partir des faits extraits'
                : 'Résumé déterministe local (sans appel IA externe)'}
            </p>
          </div>

          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-5">
            <h3 className="text-sm font-semibold text-[var(--text)]">
              Recommandations prioritaires
            </h3>
            {topRecommendations.length === 0 ? (
              <p className="mt-2 text-sm text-[var(--muted)]">
                Aucun constat démontré ou probable à prioriser.
              </p>
            ) : (
              <ul className="mt-2 space-y-2.5 text-sm">
                {topRecommendations.map((rec) => (
                  <li key={rec.id} className="border-b border-[var(--line)] pb-2 last:border-b-0">
                    <span className="font-mono text-xs text-[var(--accent)]">{rec.ref}</span>{' '}
                    <span className="font-semibold text-[var(--text)]">{rec.t}</span>
                    <p className="mt-0.5 text-xs text-[var(--muted)]">{rec.r}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>

      {/* Grounded Agent Conversation */}
      <div className="no-print mt-10 rounded-xl border border-[var(--line)] bg-[var(--surface)] p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-bold text-[var(--text)]">
              Conversation avec les agents
            </h2>
            <p className="mt-0.5 text-xs text-[var(--muted)]">
              Réponses fondées strictement sur les constats, preuves et limites de cet audit.
            </p>
          </div>
          {!aiConsent && (
            <span className="text-xs font-semibold text-[var(--warn)]">
              Consentement IA désactivé (activez-le dans Menu ou Nouvelle analyse)
            </span>
          )}
        </div>

        <div
          aria-live="polite"
          className="mt-4 max-h-[340px] space-y-3 overflow-y-auto rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-4 text-sm"
        >
          {chatMessages.length === 0 ? (
            <p className="text-xs text-[var(--muted)]">
              Exemples : « Quelles sont les priorités immédiates ? » · « Explique simplement la faille la plus grave. » · « Qu’est-ce qui n’a pas pu être vérifié ? »
            </p>
          ) : (
            chatMessages.map((msg, idx) => (
              <div
                key={idx}
                className={
                  msg.role === 'user'
                    ? 'ml-auto max-w-[85%] rounded-lg border border-[var(--accent)]/40 bg-[var(--surface)] px-3.5 py-2.5 text-[var(--text)]'
                    : `max-w-[90%] whitespace-pre-wrap leading-relaxed ${
                        msg.error ? 'text-[var(--danger)]' : 'text-[var(--text)]'
                      }`
                }
              >
                <div className="mb-1 font-mono text-[10px] text-[var(--muted)]">
                  {msg.role === 'user' ? 'Vous' : 'Équipe d’agents ROAM'} · {msg.time}
                </div>
                <div>{msg.text}</div>
              </div>
            ))
          )}
          {chatLoading && (
            <p className="font-mono text-xs text-[var(--muted)]">
              Analyse des constats en cours…
            </p>
          )}
        </div>

        <form onSubmit={handleChatSubmit} className="mt-3 flex gap-2.5">
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Posez une question sur les constats de cet audit…"
            aria-label="Question aux agents"
            className="flex-1 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2.5 text-sm text-[var(--text)] placeholder:text-[var(--muted)]/70"
          />
          <button
            type="submit"
            disabled={chatLoading || !question.trim()}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-[var(--accent)] px-4 py-2.5 text-sm font-bold text-[#140a00] hover:opacity-90 disabled:opacity-50"
          >
            <Send className="h-4 w-4" />
            <span>Envoyer</span>
          </button>
        </form>
      </div>
    </section>
  );
}
