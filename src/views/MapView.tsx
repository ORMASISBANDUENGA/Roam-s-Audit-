import { useMemo, useState } from 'react';
import {
  DependencyGraph3D,
  type GraphNodeData,
} from '../components/DependencyGraph3D';
import type { AppView, AuditResult, Finding } from '../types/audit';

interface MapViewProps {
  audit: AuditResult | null;
  theme: 'dark' | 'light';
  onSelectFinding: (finding: Finding) => void;
  onNavigate: (view: AppView) => void;
}

export function MapView({ audit, theme, onSelectFinding, onNavigate }: MapViewProps) {
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);

  const graph = useMemo(() => {
    const rawEdges =
      audit?.facts.resolvedEdges && audit.facts.resolvedEdges.length > 0
        ? audit.facts.resolvedEdges
        : audit?.facts.edges || [];
    if (!audit || rawEdges.length === 0) return null;
    const isResolved = Boolean(audit.facts.resolvedEdges && audit.facts.resolvedEdges.length > 0);
    const deg: Record<string, number> = {};
    rawEdges.forEach(([a, b]) => {
      deg[a] = (deg[a] || 0) + 1;
      deg[b] = (deg[b] || 0) + 1;
    });
    const names = Object.keys(deg)
      .sort((a, b) => deg[b] - deg[a])
      .slice(0, 120);
    const indexOf: Record<string, number> = {};
    names.forEach((n, i) => {
      indexOf[n] = i;
    });

    const edges: Array<[number, number]> = [];
    const seenEdge = new Set<string>();
    rawEdges.forEach(([a, b]) => {
      if (a in indexOf && b in indexOf && a !== b) {
        const key = `${a}->${b}`;
        if (!seenEdge.has(key)) {
          seenEdge.add(key);
          edges.push([indexOf[a], indexOf[b]]);
        }
      }
    });

    // Reverse adjacency for transitive static blast radius
    const dependents: number[][] = names.map(() => []);
    edges.forEach(([from, to]) => {
      dependents[to].push(from);
    });

    const blast = names.map((_, start) => {
      const visited = new Set<number>([start]);
      const stack = [start];
      while (stack.length > 0) {
        const cur = stack.pop()!;
        for (const parent of dependents[cur]) {
          if (!visited.has(parent)) {
            visited.add(parent);
            stack.push(parent);
          }
        }
      }
      return (visited.size - 1) / Math.max(1, names.length - 1);
    });

    const activeFindings = audit.findings.filter((f) => f.q !== 'E');
    const findingsByNode: Finding[][] = names.map((n) =>
      activeFindings.filter((f) =>
        isResolved
          ? f.f === n
          : f.f.split('/').pop()?.replace(/\.\w+$/, '') === n,
      ),
    );

    const nodes: GraphNodeData[] = names.map((name, i) => {
      const nf = findingsByNode[i];
      const worstSeverity: GraphNodeData['worstSeverity'] = nf.some(
        (x) => x.s === 'Critique' || x.s === 'Élevée',
      )
        ? 'critical'
        : nf.length > 0
          ? 'medium'
          : 'none';
      return {
        name,
        degree: deg[name] || 0,
        blast: blast[i],
        worstSeverity,
      };
    });

    return { names, edges, nodes, findingsByNode };
  }, [audit]);

  if (!audit || !graph) {
    return (
      <section className="view-enter mx-auto max-w-[1280px] px-5 py-16 sm:px-6">
        <div className="rounded-xl border border-[var(--line)] bg-[var(--surface)] p-10 text-center">
          <h1 className="text-2xl font-bold text-[var(--text)]">
            Cartographie des modules indisponible
          </h1>
          <p className="mx-auto mt-2 max-w-md text-sm text-[var(--muted)]">
            La cartographie 3D apparaît après l’analyse d’un projet comportant des
            imports relatifs JavaScript, TypeScript ou Python.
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

  const ranked = graph.nodes
    .map((n, i) => ({ ...n, index: i }))
    .sort((a, b) => b.blast - a.blast);

  const selected =
    selectedIndex !== null && graph.nodes[selectedIndex]
      ? {
          node: graph.nodes[selectedIndex],
          index: selectedIndex,
          imports: graph.edges
            .filter(([from]) => from === selectedIndex)
            .map(([, to]) => graph.names[to]),
          importedBy: graph.edges
            .filter(([, to]) => to === selectedIndex)
            .map(([from]) => graph.names[from]),
          findings: graph.findingsByNode[selectedIndex],
        }
      : null;

  return (
    <section className="view-enter mx-auto max-w-[1280px] px-5 py-10 sm:px-6">
      <div className="border-b border-[var(--line)] pb-6">
        <h1 className="text-2xl font-bold tracking-tight text-[var(--text)] sm:text-3xl">
          Cartographie 3D des modules
        </h1>
        <p className="mt-1.5 text-sm text-[var(--muted)]">
          Glissez pour tourner, molette pour zoomer, cliquez une sphère pour inspecter son
          rayon d’impact statique estimé ({graph.nodes.length} modules · {graph.edges.length} liens).
          Rouge : constat critique ou élevé · Orange : constat moyen ou faible · Or : aucun
          constat actif.
        </p>
      </div>

      <div className="mt-6 grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="lg:col-span-8">
          <DependencyGraph3D
            nodes={graph.nodes}
            edges={graph.edges}
            selectedIndex={selectedIndex}
            onSelect={setSelectedIndex}
            theme={theme}
          />
        </div>

        <aside className="max-h-[460px] overflow-y-auto rounded-xl border border-[var(--line)] bg-[var(--surface)] p-5 lg:col-span-4">
          {selected ? (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <h2 className="font-mono text-sm font-bold text-[var(--text)] break-all">
                    {selected.node.name}
                  </h2>
                  <p className="mt-0.5 text-xs text-[var(--muted)]">
                    Rayon d’impact statique estimé :{' '}
                    <span className="font-mono font-semibold text-[var(--accent)] tabular-nums">
                      {Math.round(selected.node.blast * 100)} %
                    </span>{' '}
                    des modules en dépendent (directement ou non).
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedIndex(null)}
                  className="cursor-pointer whitespace-nowrap text-xs font-semibold text-[var(--accent)] hover:underline"
                >
                  Liste
                </button>
              </div>

              <div className="border-t border-[var(--line)] pt-3 text-xs">
                <div className="font-semibold text-[var(--muted)]">Importe</div>
                <p className="mt-1 font-mono text-[var(--text)]">
                  {selected.imports.length > 0 ? selected.imports.join(', ') : 'aucun'}
                </p>
              </div>

              <div className="border-t border-[var(--line)] pt-3 text-xs">
                <div className="font-semibold text-[var(--muted)]">Importé par</div>
                <p className="mt-1 font-mono text-[var(--text)]">
                  {selected.importedBy.length > 0 ? selected.importedBy.join(', ') : 'aucun'}
                </p>
              </div>

              <div className="border-t border-[var(--line)] pt-3 text-xs">
                <div className="font-semibold text-[var(--muted)]">
                  Constats actifs associés ({selected.findings.length})
                </div>
                {selected.findings.length === 0 ? (
                  <p className="mt-1 text-[var(--muted)]">Aucun constat actif sur ce module.</p>
                ) : (
                  <div className="mt-2 space-y-2">
                    {selected.findings.map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => onSelectFinding(f)}
                        className="block w-full cursor-pointer rounded-lg border border-[var(--line)] bg-[var(--surface-2)] p-2.5 text-left hover:border-[var(--accent)]"
                      >
                        <div className="font-mono text-[11px] text-[var(--accent)]">
                          {f.ref} · {f.s}
                        </div>
                        <div className="mt-0.5 font-semibold text-[var(--text)]">{f.t}</div>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div>
              <h2 className="text-sm font-bold text-[var(--text)]">
                Modules classés par rayon d’impact statique estimé
              </h2>
              <p className="mt-1 text-xs text-[var(--muted)]">
                Calculé sur le graphe statique des imports relatifs résolus du projet.
              </p>
              <div className="mt-3 divide-y divide-[var(--line)]">
                {ranked.slice(0, 16).map((item) => (
                  <button
                    key={item.name}
                    type="button"
                    onClick={() => setSelectedIndex(item.index)}
                    className="flex w-full cursor-pointer items-center justify-between gap-3 py-2.5 text-left text-xs hover:text-[var(--accent)]"
                  >
                    <span className="truncate font-mono text-[var(--text)]">{item.name}</span>
                    <span
                      className={`shrink-0 font-mono font-semibold tabular-nums ${
                        item.worstSeverity === 'critical'
                          ? 'text-[var(--danger)]'
                          : item.worstSeverity === 'medium'
                            ? 'text-[var(--accent)]'
                            : 'text-[var(--amber)]'
                      }`}
                    >
                      {Math.round(item.blast * 100)} %
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </aside>
      </div>
    </section>
  );
}
