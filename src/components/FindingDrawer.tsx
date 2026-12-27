import { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  History,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import {
  CERTAINTY_LABEL,
  TRIAGE_STATUSES,
  type Certainty,
  type Finding,
  type RemediationProposal,
  type TriageStatus,
} from '../types/audit';
import { buildMarkdownFinding } from '../lib/engine';

interface FindingDrawerProps {
  finding: Finding | null;
  projectName: string;
  aiConsent: boolean;
  onClose: () => void;
  onToast: (msg: string) => void;
  onRecordDecision: (findingId: string, nextCertainty: Certainty, reason: string) => void;
  onSaveRemediation: (findingId: string, proposal: RemediationProposal) => void;
}

const certaintyClass = (q: Certainty): string =>
  q === 'D'
    ? 'text-[var(--ok)]'
    : q === 'P'
      ? 'text-[var(--warn)]'
      : q === 'I'
        ? 'text-[var(--unknown)]'
        : 'text-[var(--muted)]';

const severityClass = (s: Finding['s']): string =>
  s === 'Critique'
    ? 'text-[var(--danger)]'
    : s === 'Élevée'
      ? 'text-[var(--accent)]'
      : s === 'Moyenne'
        ? 'text-[var(--amber)]'
        : 'text-[var(--muted)]';

export function FindingDrawer({
  finding,
  projectName,
  aiConsent,
  onClose,
  onToast,
  onRecordDecision,
  onSaveRemediation,
}: FindingDrawerProps) {
  const [triage, setTriage] = useState<TriageStatus>('À corriger');
  const [decisionCert, setDecisionCert] = useState<Certainty>('P');
  const [decisionReason, setDecisionReason] = useState('');
  const [showDecisionForm, setShowDecisionForm] = useState(false);
  const [remediating, setRemediating] = useState(false);
  const [remediationErr, setRemediationErr] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!finding) return;
    try {
      const saved = localStorage.getItem(`ra-triage:${projectName}:${finding.id}`);
      if (saved && TRIAGE_STATUSES.includes(saved as TriageStatus)) {
        setTriage(saved as TriageStatus);
      } else {
        setTriage('À corriger');
      }
    } catch {
      setTriage('À corriger');
    }
    setDecisionCert(finding.q);
    setDecisionReason('');
    setShowDecisionForm(false);
    setRemediationErr(null);
  }, [finding, projectName]);

  useEffect(() => {
    if (!finding) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [finding, onClose]);

  if (!finding) return null;

  const copyText = async (key: string, text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      onToast(label);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      onToast('Copie impossible dans cet environnement.');
    }
  };

  const handleTriageChange = (next: TriageStatus) => {
    setTriage(next);
    try {
      localStorage.setItem(`ra-triage:${projectName}:${finding.id}`, next);
    } catch {
      // Ignore storage errors
    }
    onToast(`Statut mis à jour : ${next}`);
  };

  const handleSaveDecision = (e: React.FormEvent) => {
    e.preventDefault();
    const reason = decisionReason.trim();
    if (!reason) {
      onToast('Ajoutez une justification avant d’enregistrer la révision.');
      return;
    }
    onRecordDecision(finding.id, decisionCert, reason);
    setDecisionReason('');
    setShowDecisionForm(false);
    onToast(`Décision enregistrée : ${CERTAINTY_LABEL[decisionCert]}`);
  };

  const handleGenerateRemediation = async () => {
    if (!aiConsent) {
      setRemediationErr(
        'Activez le consentement IA dans le menu ou dans Nouvelle analyse pour générer une proposition de patch.',
      );
      return;
    }
    setRemediating(true);
    setRemediationErr(null);
    try {
      const resp = await fetch('/api/ai/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ finding }),
      });
      const json = (await resp.json()) as {
        error?: string;
        explanation?: string;
        diff?: string;
        verificationSteps?: string[];
        regressionRisk?: string;
        note?: string;
      };
      if (!resp.ok || !json.diff) {
        setRemediationErr(json.error || 'Impossible de générer la proposition.');
        return;
      }
      onSaveRemediation(finding.id, {
        explanation: json.explanation || '',
        diff: json.diff,
        verificationSteps: json.verificationSteps || [],
        regressionRisk: json.regressionRisk || 'Non évalué',
        status: 'proposée',
        note: json.note || 'Proposition non exécutée — validation humaine requise.',
        createdAt: new Date().toISOString(),
      });
      onToast('Proposition de correction prête pour revue humaine.');
    } catch {
      setRemediationErr('Erreur réseau lors de l’appel au laboratoire de correction.');
    } finally {
      setRemediating(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="finding-drawer-title"
    >
      <div
        className="absolute inset-0 bg-black/65"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside className="relative flex h-full w-full max-w-[540px] flex-col overflow-y-auto border-l border-[var(--line)] bg-[var(--surface)] p-6">
        <div className="flex items-start justify-between gap-4 border-b border-[var(--line)] pb-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-xs text-[var(--muted)]">
              <span>{finding.ref}</span>
              <span aria-hidden="true">·</span>
              <span className={`font-semibold ${severityClass(finding.s)}`}>{finding.s}</span>
              <span aria-hidden="true">·</span>
              <span className={`font-semibold ${certaintyClass(finding.q)}`}>
                {CERTAINTY_LABEL[finding.q]}
              </span>
              {finding.cv !== null && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">CVSS {finding.cv.toFixed(1)}</span>
                </>
              )}
            </div>
            <h2
              id="finding-drawer-title"
              className="mt-2 text-lg font-bold leading-snug text-[var(--text)]"
            >
              {finding.t}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer la fiche du constat"
            className="flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-lg border border-[var(--line)] text-[var(--muted)] hover:border-[var(--accent)] hover:text-[var(--text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Code snippet */}
        <div className="mt-5 overflow-x-auto rounded-lg border border-[var(--line)] bg-[var(--term-bg)] py-2.5 font-mono text-xs leading-relaxed text-[var(--term-fg)]">
          {finding.code.map((line, i) => {
            const lineNo = finding.l ? Math.max(1, finding.l - finding.hl + i) : null;
            const highlighted = i === finding.hl;
            return (
              <div
                key={i}
                className={`flex gap-3 px-3 whitespace-pre ${
                  highlighted ? 'bg-[#ff6a13]/20 text-[var(--term-fg)]' : 'opacity-85'
                }`}
              >
                <span className="w-8 shrink-0 select-none text-right text-[var(--muted)] tabular-nums">
                  {lineNo ?? ''}
                </span>
                <span>{line}</span>
              </div>
            );
          })}
        </div>

        {/* Structured attributes */}
        <dl className="mt-5 space-y-4 text-sm">
          <div>
            <dt className="text-xs font-semibold text-[var(--muted)]">Fichier et emplacement</dt>
            <dd className="mt-1 font-mono text-xs text-[var(--text)] break-all">
              {finding.f}
              {finding.l ? `:${finding.l}` : ''}
            </dd>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <dt className="text-xs font-semibold text-[var(--muted)]">Classification</dt>
              <dd className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-[var(--text)]">
                {finding.cwe !== '—' && /^CWE-\d+$/.test(finding.cwe) ? (
                  <a
                    href={`https://cwe.mitre.org/data/definitions/${finding.cwe.slice(4)}.html`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 font-mono text-[var(--accent)] underline-offset-2 hover:underline"
                  >
                    {finding.cwe}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                ) : (
                  <span className="font-mono">{finding.cwe}</span>
                )}
                <span aria-hidden="true">·</span>
                <span className="font-mono">{finding.ow}</span>
              </dd>
            </div>
            <div>
              <dt className="text-xs font-semibold text-[var(--muted)]">Agent responsable</dt>
              <dd className="mt-1 text-xs text-[var(--text)]">{finding.ag}</dd>
            </div>
          </div>

          <div>
            <dt className="text-xs font-semibold text-[var(--muted)]">
              Preuve et raisonnement
              {finding.proofScope && (
                <span className="ml-2 font-mono font-normal text-[11px] text-[var(--muted)]">
                  (portée :{' '}
                  {finding.proofScope === 'fact'
                    ? 'fait / motif observé'
                    : finding.proofScope === 'exploit'
                      ? 'exploitabilité prouvée'
                      : 'défaut potentiel / config'}
                  )
                </span>
              )}
            </dt>
            <dd className="mt-1 leading-relaxed text-[var(--text)]">{finding.p}</dd>
          </div>

          {finding.upstreamContextNote && (
            <div className="rounded-lg border border-[var(--warn)]/40 bg-[var(--surface-2)] p-3">
              <dt className="text-xs font-semibold text-[var(--warn)]">
                Contexte de protection repéré (à vérifier dynamiquement)
              </dt>
              <dd className="mt-1 text-xs leading-relaxed text-[var(--muted)]">
                {finding.upstreamContextNote}
              </dd>
            </div>
          )}

          {finding.ec && (
            <div className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3">
              <dt className="text-xs font-semibold text-[var(--text)]">
                Justification de l’écart (constat écarté)
              </dt>
              <dd className="mt-1 text-xs leading-relaxed text-[var(--muted)]">{finding.ec}</dd>
            </div>
          )}

          <div>
            <dt className="text-xs font-semibold text-[var(--muted)]">Conséquences possibles</dt>
            <dd className="mt-1 leading-relaxed text-[var(--muted)]">{finding.cs}</dd>
          </div>

          <div>
            <dt className="text-xs font-semibold text-[var(--muted)]">Recommandation</dt>
            <dd className="mt-1 leading-relaxed text-[var(--text)]">{finding.r}</dd>
          </div>

          <div>
            <dt className="text-xs font-semibold text-[var(--muted)]">Procédure de vérification</dt>
            <dd className="mt-1 leading-relaxed text-[var(--muted)]">{finding.v}</dd>
          </div>

          {finding.proposedTests && finding.proposedTests.length > 0 && (
            <div className="border-t border-[var(--line)] pt-4">
              <dt className="text-xs font-semibold text-[var(--muted)]">
                Tests de vérification proposés ({finding.proposedTests.length} · non exécutés)
              </dt>
              <dd className="mt-2 space-y-2.5">
                {finding.proposedTests.map((tc) => (
                  <div
                    key={tc.id}
                    className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-x-2 font-mono text-[var(--text)]">
                      <span className="font-semibold text-[var(--accent)]">{tc.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{tc.type}</span>
                      <span aria-hidden="true">·</span>
                      <span className="text-[var(--unknown)]">Non exécuté</span>
                    </div>
                    <p className="mt-1 font-semibold text-[var(--text)]">{tc.title}</p>
                    <p className="mt-1 text-[var(--muted)]">{tc.objective}</p>
                    <ol className="mt-1.5 list-decimal space-y-0.5 pl-4 text-[var(--muted)]">
                      {tc.steps.map((st, idx) => (
                        <li key={idx}>{st}</li>
                      ))}
                    </ol>
                    <p className="mt-1.5 text-[11px] text-[var(--ok)]">
                      Attendu : {tc.expectedResult}
                    </p>
                  </div>
                ))}
              </dd>
            </div>
          )}

          {/* Evidence hashes */}
          <div className="border-t border-[var(--line)] pt-4">
            <dt className="text-xs font-semibold text-[var(--muted)]">
              Preuves collectées ({finding.ev.length})
            </dt>
            <dd className="mt-2 space-y-2">
              {finding.ev.map((ev) => (
                <div
                  key={ev.id}
                  className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-x-2 font-mono text-[var(--text)]">
                    <span className="font-semibold">{ev.id}</span>
                    <span aria-hidden="true">·</span>
                    <span>{ev.nat}</span>
                    <span aria-hidden="true">·</span>
                    <span className="text-[var(--muted)]">{ev.src}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-[var(--muted)] break-all">
                    {ev.loc}
                    {ev.lineStart && ev.lineEnd ? ` (l. ${ev.lineStart}–${ev.lineEnd})` : ''} ·{' '}
                    {ev.w.slice(0, 19).replace('T', ' ')}
                  </div>
                  {ev.collectionMethod && (
                    <div className="mt-1 text-[11px] text-[var(--muted)]">
                      Méthode : {ev.collectionMethod}
                    </div>
                  )}
                  {ev.fileSha ? (
                    <>
                      <div className="mt-1 font-mono text-[11px] text-[var(--amber)] break-all">
                        SHA-256 fichier : {ev.fileSha}
                      </div>
                      {ev.snippetSha && (
                        <div className="mt-0.5 font-mono text-[11px] text-[var(--muted)] break-all">
                          SHA-256 extrait : {ev.snippetSha}
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="mt-1 font-mono text-[11px] text-[var(--amber)] break-all">
                      SHA-256 extrait : {ev.snippetSha || ev.sha}
                    </div>
                  )}
                </div>
              ))}
            </dd>
          </div>

          {/* Decision history (append-only) */}
          <div className="border-t border-[var(--line)] pt-4">
            <div className="flex items-center justify-between gap-2">
              <dt className="flex items-center gap-1.5 text-xs font-semibold text-[var(--muted)]">
                <History className="h-3.5 w-3.5" />
                <span>Historique des décisions ({finding.hist.length})</span>
              </dt>
              <button
                type="button"
                onClick={() => setShowDecisionForm((prev) => !prev)}
                className="cursor-pointer text-xs font-semibold text-[var(--accent)] hover:underline"
              >
                {showDecisionForm ? 'Annuler' : 'Réviser la certitude'}
              </button>
            </div>

            {showDecisionForm && (
              <form
                onSubmit={handleSaveDecision}
                className="mt-3 space-y-2.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3"
              >
                <div className="grid grid-cols-2 gap-2">
                  <label className="text-xs text-[var(--muted)]">
                    Nouvelle certitude
                    <select
                      value={decisionCert}
                      onChange={(e) => setDecisionCert(e.target.value as Certainty)}
                      className="mt-1 block w-full rounded-md border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--text)]"
                    >
                      <option value="D">Démontré</option>
                      <option value="P">Probable</option>
                      <option value="I">Inconnu</option>
                      <option value="E">Écarté</option>
                    </select>
                  </label>
                </div>
                <label className="block text-xs text-[var(--muted)]">
                  Justification (conservée dans l’historique)
                  <textarea
                    rows={2}
                    value={decisionReason}
                    onChange={(e) => setDecisionReason(e.target.value)}
                    placeholder="Ex. : testé sur un compte standard, le middleware bloque bien l’accès."
                    className="mt-1 block w-full rounded-md border border-[var(--line)] bg-[var(--surface)] px-2.5 py-1.5 text-xs text-[var(--text)]"
                  />
                </label>
                <button
                  type="submit"
                  className="cursor-pointer rounded-md bg-[var(--accent)] px-3 py-1.5 text-xs font-semibold text-[#140a00]"
                >
                  Ajouter au journal
                </button>
              </form>
            )}

            <dd className="mt-2 space-y-2">
              {finding.hist.map((entry, idx) => (
                <div
                  key={idx}
                  className="border-b border-[var(--line)] pb-2 text-xs last:border-b-0"
                >
                  <div className="flex flex-wrap items-center gap-x-2 text-[var(--muted)]">
                    <span className="font-mono tabular-nums">
                      {entry.w.slice(0, 16).replace('T', ' ')}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{entry.author}</span>
                    <span aria-hidden="true">·</span>
                    <span className={`font-semibold ${certaintyClass(entry.s)}`}>
                      {CERTAINTY_LABEL[entry.s]}
                    </span>
                  </div>
                  <p className="mt-1 text-[var(--text)]">{entry.r}</p>
                </div>
              ))}
            </dd>
          </div>

          {/* Remediation Proposal Lab */}
          <div className="border-t border-[var(--line)] pt-4">
            <dt className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--muted)]">
                <Wrench className="h-3.5 w-3.5" />
                <span>Laboratoire de correction (proposition)</span>
              </span>
              <button
                type="button"
                disabled={remediating}
                onClick={handleGenerateRemediation}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[var(--accent)]/50 bg-[var(--surface-2)] px-3 py-1.5 text-xs font-semibold text-[var(--accent)] transition-colors hover:bg-[var(--accent)] hover:text-[#140a00] disabled:opacity-50"
              >
                <Sparkles className="h-3.5 w-3.5" />
                <span>{remediating ? 'Préparation…' : finding.remediation ? 'Régénérer le patch' : 'Proposer un patch'}</span>
              </button>
            </dt>
            {remediationErr && (
              <p className="mt-2 text-xs text-[var(--danger)]">{remediationErr}</p>
            )}
            {finding.remediation && (
              <dd className="mt-3 space-y-2.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3.5 text-xs">
                <div className="flex flex-wrap items-center gap-x-2 text-[var(--muted)]">
                  <span className="font-semibold text-[var(--warn)]">État : Proposée (non exécutée)</span>
                  <span aria-hidden="true">·</span>
                  <span>Risque de régression : {finding.remediation.regressionRisk}</span>
                </div>
                <p className="leading-relaxed text-[var(--text)]">
                  {finding.remediation.explanation}
                </p>
                <pre className="overflow-x-auto rounded-md border border-[var(--line)] bg-[var(--term-bg)] p-3 font-mono text-[11px] leading-relaxed text-[var(--term-fg)]">
                  {finding.remediation.diff}
                </pre>
                {finding.remediation.verificationSteps.length > 0 && (
                  <ul className="list-disc space-y-1 pl-4 text-[var(--muted)]">
                    {finding.remediation.verificationSteps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                )}
                <p className="text-[11px] text-[var(--muted)]">{finding.remediation.note}</p>
              </dd>
            )}
          </div>

          {/* Triage Status */}
          <div className="border-t border-[var(--line)] pt-4">
            <dt className="text-xs font-semibold text-[var(--muted)]" id="triage-label">
              Statut de traitement (local)
            </dt>
            <dd className="mt-2">
              <select
                aria-labelledby="triage-label"
                value={triage}
                onChange={(e) => handleTriageChange(e.target.value as TriageStatus)}
                className="w-full rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 text-sm text-[var(--text)]"
              >
                {TRIAGE_STATUSES.map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
            </dd>
          </div>
        </dl>

        {/* Actions */}
        <div className="mt-6 flex flex-wrap gap-2 border-t border-[var(--line)] pt-4">
          <button
            type="button"
            onClick={() => copyText('md', buildMarkdownFinding(finding), 'Constat copié en Markdown.')}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2 text-xs font-semibold text-[var(--text)] hover:border-[var(--accent)]"
          >
            {copiedKey === 'md' ? <Check className="h-3.5 w-3.5 text-[var(--ok)]" /> : <Copy className="h-3.5 w-3.5" />}
            <span>Copier Markdown</span>
          </button>
          <button
            type="button"
            onClick={() => copyText('json', JSON.stringify(finding, null, 2), 'Constat copié en JSON.')}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2 text-xs font-semibold text-[var(--text)] hover:border-[var(--accent)]"
          >
            {copiedKey === 'json' ? <Check className="h-3.5 w-3.5 text-[var(--ok)]" /> : <Copy className="h-3.5 w-3.5" />}
            <span>Copier JSON</span>
          </button>
        </div>
      </aside>
    </div>
  );
}
