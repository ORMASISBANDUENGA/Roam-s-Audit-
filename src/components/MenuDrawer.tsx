import { useEffect } from 'react';
import { X, ShieldCheck, Moon, Sun } from 'lucide-react';
import type { AppView, UserPreferences } from '../types/audit';

interface MenuDrawerProps {
  open: boolean;
  onClose: () => void;
  currentView: AppView;
  onNavigate: (view: AppView) => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  preferences: UserPreferences;
  onUpdatePreferences: (patch: Partial<UserPreferences>) => void;
  aiAvailable: boolean | null;
}

const ALL_VIEWS: Array<{ view: AppView; label: string; desc: string }> = [
  { view: 'home', label: 'Accueil', desc: 'Présentation et 6 agents' },
  { view: 'dash', label: 'Tableau de bord', desc: 'Historique local des audits' },
  { view: 'new', label: 'Nouvelle analyse', desc: 'GitHub, ZIP, dossier ou exemple' },
  { view: 'res', label: 'Résultats', desc: 'Constats, preuves, rapport, IA' },
  { view: 'map', label: 'Cartographie', desc: 'Graphe 3D et rayon d’impact' },
  { view: 'chain', label: 'Chaînes d’attaque', desc: 'Hypothèses corrélées' },
];

export function MenuDrawer({
  open,
  onClose,
  currentView,
  onNavigate,
  theme,
  onToggleTheme,
  preferences,
  onUpdatePreferences,
  aiAvailable,
}: MenuDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label="Menu de navigation et préférences">
      <div
        className="absolute inset-0 bg-black/60"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside className="relative flex h-full w-full max-w-[360px] flex-col overflow-y-auto border-l border-[var(--line)] bg-[var(--surface)] p-6">
        <div className="flex items-center justify-between border-b border-[var(--line)] pb-4">
          <span className="text-base font-extrabold tracking-tight text-[var(--text)]">
            ROAM’S <span className="text-[var(--accent)]">AUDIT</span>
          </span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer le menu"
            className="flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg border border-[var(--line)] text-[var(--muted)] hover:border-[var(--accent)] hover:text-[var(--text)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav aria-label="Tous les écrans" className="mt-4 flex flex-col gap-1">
          {ALL_VIEWS.map((item) => {
            const active = currentView === item.view;
            return (
              <button
                key={item.view}
                type="button"
                onClick={() => {
                  onNavigate(item.view);
                  onClose();
                }}
                aria-current={active ? 'page' : undefined}
                className={`flex cursor-pointer flex-col rounded-lg px-3.5 py-2.5 text-left transition-colors ${
                  active
                    ? 'border border-[var(--accent)]/40 bg-[var(--surface-2)] text-[var(--accent)]'
                    : 'border border-transparent text-[var(--text)] hover:bg-[var(--surface-2)]'
                }`}
              >
                <span className="text-sm font-semibold">{item.label}</span>
                <span className="text-xs text-[var(--muted)]">{item.desc}</span>
              </button>
            );
          })}
        </nav>

        <div className="mt-6 border-t border-[var(--line)] pt-5">
          <h3 className="text-xs font-semibold text-[var(--muted)]">
            Apparence et confidentialité
          </h3>

          <button
            type="button"
            onClick={onToggleTheme}
            className="mt-3 flex w-full cursor-pointer items-center justify-between rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3.5 py-2.5 text-sm font-semibold text-[var(--text)] hover:border-[var(--accent)]"
          >
            <span>Thème : {theme === 'dark' ? 'Sombre' : 'Clair'}</span>
            {theme === 'dark' ? <Moon className="h-4 w-4 text-[var(--accent)]" /> : <Sun className="h-4 w-4 text-[var(--accent)]" />}
          </button>

          <label className="mt-3 flex cursor-pointer items-start gap-3 rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-3.5 text-sm">
            <input
              type="checkbox"
              checked={preferences.aiConsent}
              onChange={(e) => onUpdatePreferences({ aiConsent: e.target.checked })}
              className="mt-1 h-4 w-4 accent-[var(--accent)]"
            />
            <span>
              <span className="block font-semibold text-[var(--text)]">
                Activer les synthèses et échanges IA
              </span>
              <span className="mt-0.5 block text-xs leading-relaxed text-[var(--muted)]">
                Autorise l’envoi des faits structurés et extraits ciblés à l’API IA serveur pour la compréhension, la conversation et le laboratoire de correction.
                {aiAvailable === false ? ' (Clé serveur non détectée)' : ''}
              </span>
            </span>
          </label>

          <div className="mt-4 flex flex-col gap-2 text-xs">
            <label className="text-[var(--muted)]" htmlFor="pref-profile">
              Profil utilisateur
            </label>
            <select
              id="pref-profile"
              value={preferences.profile}
              onChange={(e) => onUpdatePreferences({ profile: e.target.value })}
              className="rounded-lg border border-[var(--line)] bg-[var(--surface-2)] px-3 py-2 text-sm text-[var(--text)]"
            >
              <option>Développeur indépendant</option>
              <option>Étudiant / chercheur</option>
              <option>Équipe de développement</option>
              <option>Auditeur / responsable sécurité</option>
              <option>Institution</option>
            </select>
          </div>
        </div>

        <div className="mt-auto pt-6 text-xs text-[var(--muted)]">
          <div className="flex items-start gap-2 border-t border-[var(--line)] pt-4">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ok)]" />
            <p className="leading-relaxed">
              Mode local respectueux : les fichiers importés sont lus dans votre navigateur. Aucun dépôt original n’est modifié.
            </p>
          </div>
        </div>
      </aside>
    </div>
  );
}
