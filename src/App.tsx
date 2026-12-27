import { useCallback, useEffect, useState } from 'react';
import { Header } from './components/Header';
import { MenuDrawer } from './components/MenuDrawer';
import { FindingDrawer } from './components/FindingDrawer';
import { HomeView } from './views/HomeView';
import { DashboardView } from './views/DashboardView';
import { NewAuditView } from './views/NewAuditView';
import { ResultsView } from './views/ResultsView';
import { MapView } from './views/MapView';
import { ChainsView } from './views/ChainsView';
import {
  AuditCancelledError,
  deleteAuditHistoryItem,
  loadAuditHistory,
  loadLastAudit,
  runAuditPipeline,
  saveLastAudit,
} from './lib/engine';
import { createSampleProject } from './lib/sampleProject';
import {
  CERTAINTY_LABEL,
  type AgentMission,
  type AppView,
  type AuditHistorySummary,
  type AuditLogEntry,
  type AuditMode,
  type AuditPlanItem,
  type AuditResult,
  type Certainty,
  type ChatMessage,
  type ConflictRecord,
  type Finding,
  type ProjectFacts,
  type RemediationProposal,
  type UserPreferences,
  type VerificationResolution,
  type VirtualFile,
} from './types/audit';

const THEME_KEY = 'ra-theme';
const PREFS_KEY = 'ra-prefs-v2';

const DEFAULT_PREFS: UserPreferences = {
  country: 'FR',
  countryName: 'France',
  language: 'fr',
  profile: 'Développeur indépendant',
  aiConsent: false,
  auditMode: 'hybrid',
};

const VALID_VIEWS: AppView[] = [
  'home',
  'dash',
  'new',
  'res',
  'map',
  'chain',
];

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === 'light' || saved === 'dark') return saved;
    } catch {
      // Ignore
    }
    return 'dark';
  });

  const [view, setView] = useState<AppView>(() => {
    const hash = window.location.hash.replace('#', '') as AppView;
    return VALID_VIEWS.includes(hash) ? hash : 'home';
  });

  const [menuOpen, setMenuOpen] = useState(false);
  const [aiAvailable, setAiAvailable] = useState<boolean | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const [preferences, setPreferences] = useState<UserPreferences>(() => {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (raw) {
        return { ...DEFAULT_PREFS, ...(JSON.parse(raw) as Partial<UserPreferences>) };
      }
    } catch {
      // Ignore
    }
    return DEFAULT_PREFS;
  });

  const [history, setHistory] = useState<AuditHistorySummary[]>(() => loadAuditHistory());

  // Audit execution state
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [activeAgent, setActiveAgent] = useState(0);
  const [activeAgentIndices, setActiveAgentIndices] = useState<number[]>([]);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [missions, setMissions] = useState<AgentMission[]>([]);
  const [verifications, setVerifications] = useState<VerificationResolution[]>([]);
  const [conflicts, setConflicts] = useState<ConflictRecord[]>([]);
  const [pendingApproval, setPendingApproval] = useState<{
    planItems: AuditPlanItem[];
    missingInfo: string[];
    resolve: (decision: { approved: boolean; selectedIds: string[] }) => void;
  } | null>(null);
  const [understanding, setUnderstanding] = useState<{
    facts: ProjectFacts;
    plan: string[];
    explanation: string;
  } | null>(null);

  const [audit, setAudit] = useState<AuditResult | null>(() => loadLastAudit());
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatLoading, setChatLoading] = useState(false);

  // Sync dark class on html root
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // Ignore
    }
  }, [theme]);

  // Sync hash navigation
  useEffect(() => {
    const onHash = () => {
      const next = window.location.hash.replace('#', '') as AppView;
      if (VALID_VIEWS.includes(next)) {
        setView(next);
      }
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  // Probe server health
  useEffect(() => {
    fetch('/api/health')
      .then((r) => r.json())
      .then((d: { aiConfigured?: boolean }) => {
        setAiAvailable(Boolean(d.aiConfigured));
      })
      .catch(() => {
        setAiAvailable(false);
      });
  }, []);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 2600);
    return () => clearTimeout(t);
  }, [toast]);

  const navigate = useCallback((next: AppView) => {
    setView(next);
    window.scrollTo({ top: 0, behavior: 'auto' });
    if (window.location.hash !== `#${next}`) {
      window.history.replaceState(null, '', `#${next}`);
    }
  }, []);

  const updatePreferences = useCallback((patch: Partial<UserPreferences>) => {
    setPreferences((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem(PREFS_KEY, JSON.stringify(next));
      } catch {
        // Ignore
      }
      return next;
    });
  }, []);

  const handleStartAudit = useCallback(
    async (params: {
      projectName: string;
      sourceType: AuditResult['sourceType'];
      files: VirtualFile[];
      commitSha?: string;
    }) => {
      if (running) return;
      navigate('new');
      setRunning(true);
      setProgress(0);
      setActiveAgent(0);
      setActiveAgentIndices([]);
      setLogs([]);
      setMissions([]);
      setVerifications([]);
      setConflicts([]);
      setPendingApproval(null);
      setUnderstanding(null);
      setChatMessages([]);
      setSelectedFindingId(null);

      try {
        const result = await runAuditPipeline({
          projectName: params.projectName,
          sourceType: params.sourceType,
          virtualFiles: params.files,
          aiConsent: preferences.aiConsent && aiAvailable !== false,
          auditMode: preferences.auditMode || 'hybrid',
          commitSha: params.commitSha,
          callbacks: {
            onProgress: (pct, ag, indices) => {
              setProgress(pct);
              setActiveAgent(ag);
              setActiveAgentIndices(indices || []);
            },
            onLog: (entry) => {
              setLogs((prev) => [...prev, entry]);
            },
            onMissionUpdate: (nextMissions) => {
              setMissions(nextMissions);
            },
            onVerificationUpdate: (nextResolutions) => {
              setVerifications(nextResolutions);
            },
            onConflictUpdate: (nextConflicts) => {
              setConflicts(nextConflicts);
            },
            onUnderstanding: (facts, plan, explanation) => {
              setUnderstanding({ facts, plan, explanation });
            },
            onPlanApprovalRequired: ({ planItems, missingInfo }) =>
              new Promise((resolve) => {
                setPendingApproval({ planItems, missingInfo, resolve });
              }),
          },
        });
        setAudit(result);
        setHistory(loadAuditHistory());
        showToast(`Audit terminé : ${result.findings.length} constat(s).`);
      } catch (err) {
        if (err instanceof AuditCancelledError) {
          showToast('Audit annulé avant les investigations approfondies.');
        } else {
          const msg = err instanceof Error ? err.message : 'Erreur inattendue.';
          showToast(`L’analyse a échoué : ${msg}`);
        }
      } finally {
        setPendingApproval(null);
        setActiveAgentIndices([]);
        setRunning(false);
      }
    },
    [running, navigate, preferences.aiConsent, preferences.auditMode, aiAvailable, showToast],
  );

  const handleRunSample = useCallback(() => {
    const sample = createSampleProject();
    void handleStartAudit({
      projectName: sample.name,
      sourceType: 'sample',
      files: sample.files,
    });
  }, [handleStartAudit]);

  const handleDeleteHistory = useCallback(
    (runId: string) => {
      deleteAuditHistoryItem(runId);
      setHistory(loadAuditHistory());
      showToast('Audit retiré de l’historique local.');
    },
    [showToast],
  );

  const handleRecordDecision = useCallback(
    (findingId: string, nextCertainty: Certainty, reason: string) => {
      setAudit((prev) => {
        if (!prev) return prev;
        const now = new Date().toISOString();
        const next: AuditResult = {
          ...prev,
          findings: prev.findings.map((f) =>
            f.id === findingId
              ? {
                  ...f,
                  q: nextCertainty,
                  ec: nextCertainty === 'E' ? reason : f.ec,
                  hist: [
                    ...f.hist,
                    {
                      s: nextCertainty,
                      w: now,
                      r: reason,
                      author: 'Humain',
                    },
                  ],
                }
              : f,
          ),
        };
        saveLastAudit(next);
        return next;
      });
    },
    [],
  );

  const handleSaveRemediation = useCallback(
    (findingId: string, proposal: RemediationProposal) => {
      setAudit((prev) => {
        if (!prev) return prev;
        const next: AuditResult = {
          ...prev,
          findings: prev.findings.map((f) =>
            f.id === findingId ? { ...f, remediation: proposal } : f,
          ),
        };
        saveLastAudit(next);
        return next;
      });
    },
    [],
  );

  const handleSendChat = useCallback(
    async (question: string) => {
      if (!audit) return;
      const nowTime = new Date().toLocaleTimeString('fr-FR', {
        hour: '2-digit',
        minute: '2-digit',
      });
      setChatMessages((prev) => [...prev, { role: 'user', text: question, time: nowTime }]);

      if (!preferences.aiConsent) {
        setChatMessages((prev) => [
          ...prev,
          {
            role: 'assistant',
            text: 'Activez le consentement IA dans le menu ou sur l’écran Nouvelle analyse pour interroger les agents sur ce rapport.',
            time: nowTime,
            error: true,
          },
        ]);
        return;
      }

      setChatLoading(true);
      try {
        const context = {
          project: audit.projectName,
          coverageScore: audit.coverageScore,
          coverage: audit.coverage,
          modules: audit.facts.modules.map((m) => ({
            nom: m.nom,
            declare: m.decl,
            ops: m.ops,
            prot: m.prot,
          })),
          findings: audit.findings.map((f) => ({
            ref: f.ref,
            titre: f.t,
            gravite: f.s,
            certitude: CERTAINTY_LABEL[f.q],
            fichier: `${f.f}${f.l ? `:${f.l}` : ''}`,
            cwe: f.cwe,
            preuve: f.p,
            justification_ecart: f.ec,
            recommandation: f.r,
            agent: f.ag,
          })),
          verifications: (audit.verifications || []).slice(0, 15).map((v) => ({
            de: v.fromAgent,
            vers: v.toAgent,
            cible: v.targetFile,
            resultat: v.outcome,
            resume: v.summary,
          })),
        };

        const resp = await fetch('/api/ai/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            question,
            context,
            history: chatMessages.slice(-4).map((m) => ({ role: m.role, text: m.text })),
          }),
        });
        const json = (await resp.json()) as { text?: string; error?: string };
        const replyTime = new Date().toLocaleTimeString('fr-FR', {
          hour: '2-digit',
          minute: '2-digit',
        });

        if (!resp.ok || !json.text) {
          setChatMessages((prev) => [
            ...prev,
            {
              role: 'assistant',
              text: json.error || 'Le service de conversation n’est pas disponible pour le moment.',
              time: replyTime,
              error: true,
            },
          ]);
        } else {
          setChatMessages((prev) => [
            ...prev,
            { role: 'assistant', text: json.text!, time: replyTime },
          ]);
        }
      } catch {
        setChatMessages((prev) => [
          ...prev,
          {
            role: 'assistant',
            text: 'Erreur réseau lors de la communication avec les agents.',
            time: nowTime,
            error: true,
          },
        ]);
      } finally {
        setChatLoading(false);
      }
    },
    [audit, chatMessages, preferences.aiConsent],
  );

  const selectedFinding: Finding | null =
    audit && selectedFindingId
      ? audit.findings.find((f) => f.id === selectedFindingId) || null
      : null;

  return (
    <div className="flex min-h-screen flex-col bg-[var(--bg)] text-[var(--text)]">
      <Header
        currentView={view}
        onNavigate={navigate}
        onOpenMenu={() => setMenuOpen(true)}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
      />

      <main className="flex-1">
        {view === 'home' && (
          <HomeView theme={theme} onNavigate={navigate} onRunSample={handleRunSample} />
        )}
        {view === 'dash' && (
          <DashboardView
            history={history}
            onDelete={handleDeleteHistory}
            onNavigate={navigate}
            onRunSample={handleRunSample}
          />
        )}
        {view === 'new' && (
          <NewAuditView
            running={running}
            progress={progress}
            activeAgent={activeAgent}
            activeAgentIndices={activeAgentIndices}
            logs={logs}
            missions={missions}
            verifications={verifications}
            conflicts={conflicts}
            pendingApproval={pendingApproval}
            understanding={understanding}
            lastAudit={audit}
            aiConsent={preferences.aiConsent}
            auditMode={(preferences.auditMode || 'hybrid') as AuditMode}
            onToggleAiConsent={(val) => updatePreferences({ aiConsent: val })}
            onChangeAuditMode={(mode) => updatePreferences({ auditMode: mode })}
            onApprovePlan={(selectedIds) => {
              pendingApproval?.resolve({ approved: true, selectedIds });
              setPendingApproval(null);
            }}
            onCancelPlan={() => {
              pendingApproval?.resolve({ approved: false, selectedIds: [] });
              setPendingApproval(null);
            }}
            onStartAudit={handleStartAudit}
            onRunSample={handleRunSample}
            onOpenResults={() => navigate('res')}
            onToast={showToast}
          />
        )}
        {view === 'res' && (
          <ResultsView
            audit={audit}
            aiConsent={preferences.aiConsent}
            chatMessages={chatMessages}
            onSendChat={handleSendChat}
            chatLoading={chatLoading}
            onSelectFinding={(f) => setSelectedFindingId(f.id)}
            onNavigate={navigate}
            onToast={showToast}
          />
        )}
        {view === 'map' && (
          <MapView
            audit={audit}
            theme={theme}
            onSelectFinding={(f) => setSelectedFindingId(f.id)}
            onNavigate={navigate}
          />
        )}
        {view === 'chain' && (
          <ChainsView
            audit={audit}
            onSelectFinding={(f) => setSelectedFindingId(f.id)}
            onNavigate={navigate}
          />
        )}
      </main>

      <footer className="no-print border-t border-[var(--line)] bg-[var(--bg)] px-5 py-6 sm:px-6">
        <div className="mx-auto flex max-w-[1280px] flex-wrap items-center justify-between gap-4 text-xs text-[var(--muted)]">
          <span>
            ROAM’S AUDIT — Comprendre avant de conseiller. Prouver avant d’affirmer.
          </span>
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={() => navigate('new')}
              className="cursor-pointer hover:text-[var(--text)]"
            >
              Nouvelle analyse
            </button>
            <button
              type="button"
              onClick={() => navigate('dash')}
              className="cursor-pointer hover:text-[var(--text)]"
            >
              Tableau de bord
            </button>
          </div>
        </div>
      </footer>

      <MenuDrawer
        open={menuOpen}
        onClose={() => setMenuOpen(false)}
        currentView={view}
        onNavigate={navigate}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
        preferences={preferences}
        onUpdatePreferences={updatePreferences}
        aiAvailable={aiAvailable}
      />

      <FindingDrawer
        finding={selectedFinding}
        projectName={audit?.projectName || ''}
        aiConsent={preferences.aiConsent}
        onClose={() => setSelectedFindingId(null)}
        onToast={showToast}
        onRecordDecision={handleRecordDecision}
        onSaveRemediation={handleSaveRemediation}
      />

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="no-print fixed bottom-6 left-1/2 z-50 -translate-x-1/2 rounded-lg border border-[var(--accent)]/60 bg-[var(--surface-2)] px-4 py-2.5 text-sm font-semibold text-[var(--text)] shadow-lg"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
