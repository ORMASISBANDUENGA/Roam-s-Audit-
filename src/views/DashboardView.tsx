import { ArrowRight, Trash2 } from 'lucide-react';
import type { AppView, AuditHistorySummary } from '../types/audit';

interface DashboardViewProps {
  history: AuditHistorySummary[];
  onDelete: (runId: string) => void;
  onNavigate: (view: AppView) => void;
  onRunSample: () => void;
}

const SOURCE_LABELS: Record<AuditHistorySummary['sourceType'], string> = {
  github: 'GitHub',
  zip: 'Archive ZIP',
  folder: 'Dossier local',
  sample: 'Projet d’exemple',
};

export function DashboardView({
  history,
  onDelete,
  onNavigate,
  onRunSample,
}: DashboardViewProps) {
  const totalFindings = history.reduce((sum, h) => sum + h.total, 0);
  const totalProven = history.reduce((sum, h) => sum + h.d, 0);
  const latestCov = history.length > 0 ? `${history[0].coverageScore} %` : '—';

  return (
    <section className="view-enter mx-auto max-w-[1280px] px-5 py-10 sm:px-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-[var(--line)] pb-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[var(--text)] sm:text-3xl">
            Tableau de bord
          </h1>
          <p className="mt-1.5 text-sm text-[var(--muted)]">
            Historique local des audits enregistrés dans ce navigateur.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('new')}
          className="inline-flex cursor-pointer items-center gap-2 whitespace-nowrap rounded-lg bg-[var(--accent)] px-4 py-2.5 text-sm font-bold text-[#140a00] hover:opacity-90"
        >
          <span>Nouvelle analyse</span>
          <ArrowRight className="h-4 w-4" />
        </button>
      </div>

      {/* KPIs */}
      <div className="mt-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4">
          <div className="text-3xl font-extrabold text-[var(--text)] tabular-nums">
            {history.length}
          </div>
          <div className="mt-1 text-xs text-[var(--muted)]">Analyses enregistrées</div>
        </div>
        <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4">
          <div className="text-3xl font-extrabold text-[var(--text)] tabular-nums">
            {totalFindings}
          </div>
          <div className="mt-1 text-xs text-[var(--muted)]">Constats cumulés</div>
        </div>
        <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4">
          <div className="text-3xl font-extrabold text-[var(--ok)] tabular-nums">
            {totalProven}
          </div>
          <div className="mt-1 text-xs text-[var(--muted)]">Constats démontrés</div>
        </div>
        <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-4">
          <div className="text-3xl font-extrabold text-[var(--amber)] tabular-nums">
            {latestCov}
          </div>
          <div className="mt-1 text-xs text-[var(--muted)]">Couverture du dernier audit</div>
        </div>
      </div>

      {/* History list */}
      <div className="mt-8">
        {history.length === 0 ? (
          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-8 text-center">
            <h2 className="text-lg font-semibold text-[var(--text)]">
              Aucun audit enregistré pour le moment
            </h2>
            <p className="mx-auto mt-2 max-w-md text-sm text-[var(--muted)]">
              Soumettez un dépôt GitHub, une archive ZIP ou testez immédiatement la
              chaîne des 6 agents sur le projet d’exemple pédagogique.
            </p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('new')}
                className="cursor-pointer rounded-lg bg-[var(--accent)] px-5 py-2.5 text-sm font-bold text-[#140a00] hover:opacity-90"
              >
                Lancer une analyse
              </button>
              <button
                type="button"
                onClick={onRunSample}
                className="cursor-pointer rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-5 py-2.5 text-sm font-semibold text-[var(--text)] hover:border-[var(--accent)]"
              >
                Charger le projet d’exemple
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-[var(--line)] bg-[var(--surface)]">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-[var(--line)] text-xs text-[var(--muted)]">
                  <th className="px-4 py-3 font-semibold">Projet</th>
                  <th className="px-4 py-3 font-semibold">Source</th>
                  <th className="px-4 py-3 font-semibold">Date</th>
                  <th className="px-4 py-3 text-right font-semibold">Constats</th>
                  <th className="px-4 py-3 text-right font-semibold">Dém. / Prob. / Inc. / Éc.</th>
                  <th className="px-4 py-3 text-right font-semibold">Couverture</th>
                  <th className="px-4 py-3 text-right font-semibold">Action</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr
                    key={item.runId}
                    className="border-b border-[var(--line)] last:border-b-0 hover:bg-[var(--surface-2)]/60"
                  >
                    <td className="px-4 py-3">
                      <div className="font-semibold text-[var(--text)]">{item.projectName}</div>
                      <div className="font-mono text-[11px] text-[var(--muted)]">
                        #{item.runId} · SHA {item.projectSha.slice(0, 10)}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs text-[var(--muted)]">
                      {SOURCE_LABELS[item.sourceType]}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-[var(--muted)] tabular-nums">
                      {item.date.slice(0, 16).replace('T', ' ')}
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-semibold text-[var(--text)] tabular-nums">
                      {item.total}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs tabular-nums">
                      <span className="text-[var(--ok)]">{item.d}</span>
                      {' / '}
                      <span className="text-[var(--warn)]">{item.p}</span>
                      {' / '}
                      <span className="text-[var(--unknown)]">{item.i}</span>
                      {' / '}
                      <span className="text-[var(--muted)]">{item.e}</span>
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs text-[var(--amber)] tabular-nums">
                      {item.coverageScore} %
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => onDelete(item.runId)}
                        aria-label={`Supprimer l’audit ${item.projectName}`}
                        className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-md border border-transparent text-[var(--muted)] hover:border-[var(--danger)]/40 hover:text-[var(--danger)]"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
