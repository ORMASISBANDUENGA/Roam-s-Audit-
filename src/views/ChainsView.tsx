import { ArrowRight } from 'lucide-react';
import { computeAttackChains } from '../lib/engine';
import type { AppView, AuditResult, Finding } from '../types/audit';

interface ChainsViewProps {
  audit: AuditResult | null;
  onSelectFinding: (finding: Finding) => void;
  onNavigate: (view: AppView) => void;
}

export function ChainsView({ audit, onSelectFinding, onNavigate }: ChainsViewProps) {
  if (!audit) {
    return (
      <section className="view-enter mx-auto max-w-[1280px] px-5 py-16 sm:px-6">
        <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-10 text-center">
          <h1 className="text-2xl font-bold text-[var(--text)]">Chaînes d’attaque</h1>
          <p className="mx-auto mt-2 max-w-md text-sm text-[var(--muted)]">
            Les scénarios corrélés apparaissent après l’audit d’un projet. Tant qu’aucun
            test dynamique ne les confirme, ils restent présentés comme des hypothèses
            probables.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('new')}
            className="mt-6 cursor-pointer rounded-lg bg-[var(--accent)] px-5 py-2.5 text-sm font-bold text-[#140a00] hover:opacity-90"
          >
            Lancer une analyse
          </button>
        </div>
      </section>
    );
  }

  const chains = computeAttackChains(audit.findings, audit.facts);

  return (
    <section className="view-enter mx-auto max-w-[1280px] px-5 py-10 sm:px-6">
      <div className="border-b border-[var(--line)] pb-6">
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text)] sm:text-3xl">
          Chaînes d’attaque (hypothèses corrélées)
        </h1>
        <p className="mt-1.5 text-sm text-[var(--muted)]">
          Des constats isolés peuvent se combiner en scénarios plausibles. Tant qu’une
          chaîne n’a pas été testée dynamiquement, elle reste une hypothèse « probable »,
          jamais un fait démontré.
        </p>
      </div>

      <div className="mt-6 space-y-4">
        {chains.length === 0 ? (
          <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-6 text-sm text-[var(--muted)]">
            Aucune des combinaisons de scénarios connues n’a été déclenchée sur ce projet.
            Cela ne garantit pas l’absence totale de chemin d’attaque.
          </div>
        ) : (
          chains.map((item, idx) => (
            <article
              key={idx}
              className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-6"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="text-base font-bold text-[var(--text)]">{item.title}</h2>
                <span className="font-mono text-xs font-semibold text-[var(--warn)]">
                  Hypothèse probable (non testée)
                </span>
              </div>
              <p className="mt-1.5 text-sm text-[var(--muted)]">{item.description}</p>
              <p className="mt-1 font-mono text-xs text-[var(--accent)]">
                Lien structurel : {item.linkReason}
              </p>

              <div className="mt-4 flex flex-wrap items-center gap-3">
                {item.chain.map((step, sIdx) => (
                  <div key={step.id} className="flex items-center gap-3">
                    {sIdx > 0 && (
                      <ArrowRight
                        className="h-5 w-5 shrink-0 text-[var(--accent)]"
                        aria-hidden="true"
                      />
                    )}
                    <button
                      type="button"
                      onClick={() => onSelectFinding(step)}
                      className="max-w-[300px] cursor-pointer rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3.5 text-left transition-colors hover:border-[var(--accent)]"
                    >
                      <div className="font-mono text-[11px] font-semibold text-[var(--accent)]">
                        {step.ref} · {step.s}
                      </div>
                      <div className="mt-1 text-sm font-semibold text-[var(--text)]">
                        {step.t}
                      </div>
                      <div className="mt-1 truncate font-mono text-[11px] text-[var(--muted)]">
                        {step.f}
                        {step.l ? `:${step.l}` : ''}
                      </div>
                    </button>
                  </div>
                ))}
              </div>
            </article>
          ))
        )}
      </div>
    </section>
  );
}
