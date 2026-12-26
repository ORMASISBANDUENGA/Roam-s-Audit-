import { useEffect, useRef } from 'react';
import * as THREE from 'three';

export interface GraphNodeData {
  name: string;
  degree: number;
  blast: number; // 0..1
  worstSeverity: 'critical' | 'medium' | 'none';
}

interface DependencyGraph3DProps {
  nodes: GraphNodeData[];
  edges: Array<[number, number]>;
  selectedIndex: number | null;
  onSelect: (index: number) => void;
  theme: 'dark' | 'light';
}

const detectSoftwareGl = (): boolean => {
  try {
    const gl = document.createElement('canvas').getContext('webgl2');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param));
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
};

export function DependencyGraph3D({
  nodes,
  edges,
  selectedIndex,
  onSelect,
  theme,
}: DependencyGraph3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const onSelectRef = useRef(onSelect);
  const selectedRef = useRef(selectedIndex);
  const themeRef = useRef(theme);
  const updateHighlightsRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    onSelectRef.current = onSelect;
  }, [onSelect]);

  useEffect(() => {
    selectedRef.current = selectedIndex;
    updateHighlightsRef.current?.();
  }, [selectedIndex]);

  useEffect(() => {
    themeRef.current = theme;
    updateHighlightsRef.current?.();
  }, [theme]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container || nodes.length === 0) return;

    const isSoftwareGl = detectSoftwareGl();
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        alpha: true,
        antialias: !isSoftwareGl,
        powerPreference: 'high-performance',
      });
    } catch {
      return;
    }

    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    renderer.domElement.style.touchAction = 'none';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(50, 1, 0.1, 100);
    camera.position.z = 11.5;

    // Deterministic force-directed layout seeded cleanly
    const pos: Array<[number, number, number]> = nodes.map((_, i) => {
      const phi = Math.acos(1 - (2 * (i + 0.5)) / Math.max(1, nodes.length));
      const theta = Math.PI * (1 + Math.sqrt(5)) * i;
      const r = 3.2;
      return [
        r * Math.sin(phi) * Math.cos(theta),
        r * Math.cos(phi),
        r * Math.sin(phi) * Math.sin(theta),
      ];
    });

    for (let it = 0; it < 140; it++) {
      const f: Array<[number, number, number]> = nodes.map(() => [0, 0, 0]);
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const dx = pos[i][0] - pos[j][0];
          const dy = pos[i][1] - pos[j][1];
          const dz = pos[i][2] - pos[j][2];
          const dist = Math.hypot(dx, dy, dz) + 0.05;
          const k = 0.7 / (dist * dist);
          f[i][0] += (dx / dist) * k;
          f[i][1] += (dy / dist) * k;
          f[i][2] += (dz / dist) * k;
          f[j][0] -= (dx / dist) * k;
          f[j][1] -= (dy / dist) * k;
          f[j][2] -= (dz / dist) * k;
        }
      }
      for (const [a, b] of edges) {
        if (a >= nodes.length || b >= nodes.length) continue;
        const dx = pos[b][0] - pos[a][0];
        const dy = pos[b][1] - pos[a][1];
        const dz = pos[b][2] - pos[a][2];
        const dist = Math.hypot(dx, dy, dz) + 0.05;
        const k = (dist - 1.9) * 0.055;
        f[a][0] += (dx / dist) * k;
        f[a][1] += (dy / dist) * k;
        f[a][2] += (dz / dist) * k;
        f[b][0] -= (dx / dist) * k;
        f[b][1] -= (dy / dist) * k;
        f[b][2] -= (dz / dist) * k;
      }
      for (let i = 0; i < nodes.length; i++) {
        for (let a = 0; a < 3; a++) {
          pos[i][a] += Math.max(-0.28, Math.min(0.28, f[i][a] - pos[i][a] * 0.015));
        }
      }
    }

    // Center layout
    const center = [0, 1, 2].map(
      (a) => pos.reduce((sum, p) => sum + p[a], 0) / Math.max(1, pos.length),
    );

    const group = new THREE.Group();
    scene.add(group);

    const geometries: THREE.BufferGeometry[] = [];
    const materials: THREE.Material[] = [];
    const meshes: THREE.Mesh[] = [];

    nodes.forEach((n, i) => {
      const radius = 0.19 + Math.min(0.32, n.degree * 0.035);
      const geo = new THREE.SphereGeometry(radius, 18, 18);
      const baseColor =
        n.worstSeverity === 'critical'
          ? 0xff453a
          : n.worstSeverity === 'medium'
            ? 0xff6a13
            : 0xffd84a;
      const mat = new THREE.MeshBasicMaterial({
        color: baseColor,
        transparent: true,
        opacity: 0.95,
      });
      const mesh = new THREE.Mesh(geo, mat);
      mesh.position.set(
        pos[i][0] - center[0],
        pos[i][1] - center[1],
        pos[i][2] - center[2],
      );
      mesh.userData = { index: i, baseColor };
      group.add(mesh);
      meshes.push(mesh);
      geometries.push(geo);
      materials.push(mat);
    });

    const linePts: THREE.Vector3[] = [];
    edges.forEach(([a, b]) => {
      if (a >= nodes.length || b >= nodes.length) return;
      linePts.push(
        new THREE.Vector3(
          pos[a][0] - center[0],
          pos[a][1] - center[1],
          pos[a][2] - center[2],
        ),
        new THREE.Vector3(
          pos[b][0] - center[0],
          pos[b][1] - center[1],
          pos[b][2] - center[2],
        ),
      );
    });
    const lineGeo = new THREE.BufferGeometry().setFromPoints(linePts);
    const lineMat = new THREE.LineBasicMaterial({
      color: 0xff9b3d,
      transparent: true,
      opacity: 0.42,
    });
    const lineSegs = new THREE.LineSegments(lineGeo, lineMat);
    group.add(lineSegs);
    geometries.push(lineGeo);
    materials.push(lineMat);

    const updateHighlights = () => {
      const sel = selectedRef.current;
      const isLight = themeRef.current === 'light';
      lineMat.color.setHex(isLight ? 0xb36b00 : 0xff9b3d);
      lineMat.opacity = isLight ? 0.35 : 0.42;

      meshes.forEach((m, i) => {
        const mat = m.material as THREE.MeshBasicMaterial;
        const isConnected =
          sel === null ||
          sel === i ||
          edges.some(([a, b]) => (a === sel && b === i) || (b === sel && a === i));
        mat.opacity = isConnected ? 1 : 0.25;
        const scale = sel === i ? 1.4 : 1;
        m.scale.setScalar(scale);
        if (nodes[i].worstSeverity === 'none') {
          mat.color.setHex(isLight ? 0xb36b00 : 0xffd84a);
        }
      });
    };
    updateHighlightsRef.current = updateHighlights;
    updateHighlights();

    const resize = () => {
      const w = container.clientWidth;
      const h = container.clientHeight;
      if (!w || !h) return;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    };
    resize();
    window.addEventListener('resize', resize);

    let drag = false;
    let moved = 0;
    let lastX = 0;
    let lastY = 0;
    let ry = 0;
    let rx = 0.2;

    const raycaster = new THREE.Raycaster();
    const pointerNdc = new THREE.Vector2();

    const onDown = (e: PointerEvent) => {
      drag = true;
      moved = 0;
      lastX = e.clientX;
      lastY = e.clientY;
      renderer.domElement.setPointerCapture(e.pointerId);
    };
    const onMove = (e: PointerEvent) => {
      if (!drag) return;
      ry += (e.clientX - lastX) * 0.008;
      rx += (e.clientY - lastY) * 0.008;
      moved += Math.abs(e.clientX - lastX) + Math.abs(e.clientY - lastY);
      lastX = e.clientX;
      lastY = e.clientY;
    };
    const onUp = (e: PointerEvent) => {
      drag = false;
      if (moved < 6) {
        const rect = renderer.domElement.getBoundingClientRect();
        pointerNdc.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
        pointerNdc.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
        raycaster.setFromCamera(pointerNdc, camera);
        const hits = raycaster.intersectObjects(meshes, false);
        if (hits.length > 0) {
          const hitIndex = hits[0].object.userData.index as number;
          onSelectRef.current(hitIndex);
        }
      }
    };
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      camera.position.z = Math.max(4.5, Math.min(24, camera.position.z + e.deltaY * 0.01));
    };

    const canvas = renderer.domElement;
    canvas.addEventListener('pointerdown', onDown);
    canvas.addEventListener('pointermove', onMove);
    canvas.addEventListener('pointerup', onUp);
    canvas.addEventListener('wheel', onWheel, { passive: false });

    let frameId = 0;
    let disposed = false;

    const afterDraw = (cb: () => void) => {
      const gl = renderer.getContext() as WebGL2RenderingContext | null;
      if (!gl || typeof gl.fenceSync !== 'function') {
        frameId = window.setTimeout(cb, 120);
        return;
      }
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) {
          if (sync) gl.deleteSync(sync);
          return;
        }
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 8);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 8);
    };

    const tick = () => {
      if (disposed) return;
      if (!drag && !reducedMotion) {
        ry += isSoftwareGl ? 0.01 : 0.0025;
      }
      group.rotation.y = ry;
      group.rotation.x = rx;
      renderer.render(scene, camera);
      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    };
    tick();

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      window.removeEventListener('resize', resize);
      canvas.removeEventListener('pointerdown', onDown);
      canvas.removeEventListener('pointermove', onMove);
      canvas.removeEventListener('pointerup', onUp);
      canvas.removeEventListener('wheel', onWheel);
      geometries.forEach((g) => g.dispose());
      materials.forEach((m) => m.dispose());
      renderer.dispose();
      if (canvas.parentNode === container) {
        container.removeChild(canvas);
      }
    };
  }, [nodes, edges]);

  return (
    <div
      ref={mountRef}
      role="img"
      aria-label="Graphe 3D interactif des dépendances entre modules"
      className="h-[460px] w-full cursor-grab overflow-hidden rounded-xl border border-[var(--line)] bg-[var(--surface)] active:cursor-grabbing"
    />
  );
}
