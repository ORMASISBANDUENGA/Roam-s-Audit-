import { ArrowRight, Play } from 'lucide-react';
import { HeroScene3D } from '../components/HeroScene3D';
import { AGENTS, GUIDING_PRINCIPLES } from '../lib/dossierData';
import type { AppView } from '../types/audit';

interface HomeViewProps {
  theme: 'dark' | 'light';
  onNavigate: (view: AppView) => void;
  onRunSample: () => void;
}

export function HomeView({ theme, onNavigate, onRunSample }: HomeViewProps) {
  return (
    <div className="view-enter">
      {/* Full-viewport hero with 3D orchestrator scene */}
      <section className="relative flex min-h-[calc(100vh-4rem)] items-center overflow-hidden border-b border-[var(--line)]">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0"
          style={{
            background:
              theme === 'dark'
                ? 'radial-gradient(ellipse at 72% 85%, rgba(255,106,19,0.16), transparent 58%)'
                : 'radial-gradient(ellipse at 72% 85%, rgba(217,79,0,0.10), transparent 58%)',
          }}
        />
        <HeroScene3D theme={theme} />

        <div className="relative z-10 mx-auto w-full max-w-[1280px] px-5 py-16 sm:px-6">
          <div className="max-w-2xl">
            <h1 className="text-[clamp(2.5rem,6vw,4.75rem)] font-extrabold leading-[1.03] tracking-tight text-[var(--text)] [text-wrap:balance]">
              Comprendre avant de{' '}
              <span className="text-[var(--accent)]">conseiller.</span>
            </h1>
            <p className="mt-6 max-w-[52ch] text-base leading-relaxed text-[var(--muted)] sm:text-lg">
              Soumettez un dépôt GitHub, une archive ZIP ou un dossier. Six agents
              spécialisés explorent l’application, exécutent des règles statiques et
              OSV.dev, puis qualifient chaque constat avec ses preuves vérifiables.
            </p>
            <div className="mt-9 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('new')}
                className="inline-flex cursor-pointer items-center gap-2 whitespace-nowrap rounded-lg bg-[var(--accent)] px-6 py-3 text-sm font-bold text-[#140a00] transition-opacity hover:opacity-90"
              >
                <span>Lancer une analyse</span>
                <ArrowRight className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={onRunSample}
                className="inline-flex cursor-pointer items-center gap-2 whitespace-nowrap rounded-lg border border-[var(--line)] bg-[var(--surface)] px-5 py-3 text-sm font-semibold text-[var(--text)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
              >
                <Play className="h-4 w-4" />
                <span>Tester sur un projet d’exemple</span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* 6-agent roster */}
      <section className="mx-auto max-w-[1280px] px-5 py-20 sm:px-6">
        <div className="max-w-2xl">
          <h2 className="text-2xl font-bold tracking-tight text-[var(--text)] sm:text-3xl">
            Six agents d’analyse complémentaires
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-[var(--muted)] sm:text-base">
            Chaque étape examine un angle précis du projet avant de consolider les
            constats, leurs preuves et leur niveau de certitude dans un rapport unique.
          </p>
        </div>

        <div className="mt-10 grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
          {AGENTS.map((agent) => (
            <article
              key={agent.code}
              className="flex flex-col rounded-xl border border-[var(--line)] bg-[var(--surface)] p-5"
            >
              <div className="flex items-center justify-between text-xs font-mono text-[var(--muted)]">
                <span className="font-semibold text-[var(--accent)]">
                  Agent {agent.index + 1} · {agent.code}
                </span>
                <span>Étape {agent.index + 1}/6</span>
              </div>
              <h3 className="mt-3 text-base font-semibold text-[var(--text)]">
                {agent.name}
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-[var(--muted)]">
                {agent.mission}
              </p>
              <p className="mt-auto pt-4 text-xs text-[var(--muted)]">
                Limite : {agent.limit}
              </p>
            </article>
          ))}
        </div>
      </section>

      {/* Principles & epistemological stance */}
      <section className="border-t border-[var(--line)] bg-[var(--surface)]/50">
        <div className="mx-auto max-w-[1280px] px-5 py-20 sm:px-6">
          <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <h2 className="text-2xl font-bold tracking-tight text-[var(--text)]">
                Principes directeurs
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-[var(--muted)]">
                Prouver avant d’affirmer. Distinguer systématiquement la gravité d’un
                risque de son niveau de certitude.
              </p>
              <button
                type="button"
                onClick={() => onNavigate('new')}
                className="mt-6 cursor-pointer text-sm font-semibold text-[var(--accent)] hover:underline"
              >
                Lancer une analyse →
              </button>
            </div>
            <ol className="grid grid-cols-1 gap-x-8 gap-y-4 sm:grid-cols-2 lg:col-span-8">
              {GUIDING_PRINCIPLES.map((principle, idx) => (
                <li
                  key={idx}
                  className="flex gap-3 border-b border-[var(--line)] pb-3 text-sm text-[var(--text)]"
                >
                  <span className="font-mono text-xs font-semibold text-[var(--accent)] tabular-nums">
                    {String(idx + 1).padStart(2, '0')}
                  </span>
                  <span className="leading-snug">{principle}</span>
                </li>
              ))}
            </ol>
          </div>
        </div>
      </section>
    </div>
  );
}
