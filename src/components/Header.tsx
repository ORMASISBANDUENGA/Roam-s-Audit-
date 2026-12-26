import { Menu, Moon, Sun } from 'lucide-react';
import type { AppView } from '../types/audit';

interface HeaderProps {
  currentView: AppView;
  onNavigate: (view: AppView) => void;
  onOpenMenu: () => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

const PRIMARY_NAV: Array<{ view: AppView; label: string }> = [
  { view: 'dash', label: 'Tableau de bord' },
  { view: 'new', label: 'Nouvelle analyse' },
  { view: 'res', label: 'Résultats' },
  { view: 'map', label: 'Cartographie' },
  { view: 'chain', label: 'Chaînes' },
];

export function Header({
  currentView,
  onNavigate,
  onOpenMenu,
  theme,
  onToggleTheme,
}: HeaderProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-[var(--line)] bg-[var(--bg)]/95">
      <div className="mx-auto flex h-16 max-w-[1280px] items-center justify-between gap-8 px-5 sm:px-6">
        {/* Zone 1: Single-element brand wordmark */}
        <button
          type="button"
          onClick={() => onNavigate('home')}
          className="cursor-pointer whitespace-nowrap shrink-0 text-left text-lg font-extrabold tracking-tight text-[var(--text)]"
        >
          ROAM’S <span className="text-[var(--accent)]">AUDIT</span>
        </button>

        {/* Zone 2: 5 concise single-line text links */}
        <nav
          aria-label="Navigation principale"
          className="hidden items-center gap-6 md:flex"
        >
          {PRIMARY_NAV.map((item) => {
            const active = currentView === item.view;
            return (
              <button
                key={item.view}
                type="button"
                onClick={() => onNavigate(item.view)}
                aria-current={active ? 'page' : undefined}
                className={`cursor-pointer whitespace-nowrap shrink-0 border-b-2 py-1 text-sm font-semibold transition-colors ${
                  active
                    ? 'border-[var(--accent)] text-[var(--accent)]'
                    : 'border-transparent text-[var(--muted)] hover:text-[var(--text)]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Theme toggle & full menu trigger */}
        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={
              theme === 'dark' ? 'Passer au mode clair' : 'Passer au mode sombre'
            }
            title={theme === 'dark' ? 'Mode clair' : 'Mode sombre'}
            className="flex h-10 w-10 cursor-pointer items-center justify-center rounded-lg border border-[var(--line)] bg-[var(--surface)] text-[var(--muted)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
          >
            {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          <button
            type="button"
            onClick={onOpenMenu}
            aria-haspopup="dialog"
            className="flex h-10 cursor-pointer items-center gap-2 whitespace-nowrap shrink-0 rounded-lg border border-[var(--line)] bg-[var(--surface)] px-3.5 text-sm font-semibold text-[var(--text)] transition-colors hover:border-[var(--accent)] hover:text-[var(--accent)]"
          >
            <Menu className="h-4 w-4" />
            <span>Menu</span>
          </button>
        </div>
      </div>
    </header>
  );
}
