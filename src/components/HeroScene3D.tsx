import { useEffect, useRef } from 'react';
import * as THREE from 'three';

interface HeroScene3DProps {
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

export function HeroScene3D({ theme }: HeroScene3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const themeRef = useRef(theme);
  const applyTintRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    themeRef.current = theme;
    applyTintRef.current?.();
  }, [theme]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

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
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(48, 1, 0.1, 100);
    camera.position.z = 9.2;

    const group = new THREE.Group();
    scene.add(group);

    // Composite central geometry representing the Orchestrator & 7 specialized agents
    const outerGeo = new THREE.IcosahedronGeometry(1.75, 1);
    const outerMat = new THREE.MeshBasicMaterial({
      color: 0xff6a13,
      wireframe: true,
      transparent: true,
      opacity: 0.55,
    });
    const outerMesh = new THREE.Mesh(outerGeo, outerMat);
    group.add(outerMesh);

    const haloGeo = new THREE.IcosahedronGeometry(2.15, 1);
    const haloMat = new THREE.MeshBasicMaterial({
      color: 0xff6a13,
      wireframe: true,
      transparent: true,
      opacity: 0.14,
      blending: THREE.AdditiveBlending,
    });
    const haloMesh = new THREE.Mesh(haloGeo, haloMat);
    outerMesh.add(haloMesh);

    const innerGeo = new THREE.OctahedronGeometry(0.78, 0);
    const innerMat = new THREE.MeshBasicMaterial({
      color: 0xffd84a,
      wireframe: false,
    });
    const innerMesh = new THREE.Mesh(innerGeo, innerMat);
    group.add(innerMesh);

    const ringGeo = new THREE.TorusGeometry(3.15, 0.015, 8, 120);
    const ringMat = new THREE.MeshBasicMaterial({
      color: 0xffb020,
      transparent: true,
      opacity: 0.35,
    });
    const ringMesh = new THREE.Mesh(ringGeo, ringMat);
    ringMesh.rotation.x = Math.PI * 0.42;
    group.add(ringMesh);

    // 6 orbiting agent nodes connected by radial lines
    const nodeGeo = new THREE.SphereGeometry(0.18, 16, 16);
    const nodeMat = new THREE.MeshBasicMaterial({ color: 0xffb020 });
    const nodes: THREE.Mesh[] = [];
    const lines: THREE.Line[] = [];
    const lineMat = new THREE.LineBasicMaterial({
      color: 0xff6a13,
      transparent: true,
      opacity: 0.45,
    });

    for (let i = 0; i < 6; i++) {
      const m = new THREE.Mesh(nodeGeo, nodeMat);
      group.add(m);
      nodes.push(m);

      const lg = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(0, 0, 0),
        new THREE.Vector3(0, 0, 0),
      ]);
      const line = new THREE.Line(lg, lineMat);
      group.add(line);
      lines.push(line);
    }

    // Ambient spatial field particles
    const particleCount = 420;
    const positions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      positions[i * 3] = (Math.random() - 0.5) * 26;
      positions[i * 3 + 1] = (Math.random() - 0.5) * 18;
      positions[i * 3 + 2] = (Math.random() - 0.5) * 22;
    }
    const ptsGeo = new THREE.BufferGeometry();
    ptsGeo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
    const ptsMat = new THREE.PointsMaterial({
      color: 0xffb020,
      size: 0.045,
      transparent: true,
      opacity: 0.55,
    });
    const pts = new THREE.Points(ptsGeo, ptsMat);
    scene.add(pts);

    const applyTint = () => {
      const isLight = themeRef.current === 'light';
      outerMat.color.setHex(isLight ? 0xd94f00 : 0xff6a13);
      outerMat.opacity = isLight ? 0.72 : 0.62;
      innerMat.color.setHex(isLight ? 0xb36b00 : 0xffd84a);
      nodeMat.color.setHex(isLight ? 0xd94f00 : 0xffb020);
      lineMat.color.setHex(isLight ? 0xb36b00 : 0xff6a13);
      lineMat.opacity = isLight ? 0.35 : 0.45;
      ringMat.color.setHex(isLight ? 0xb36b00 : 0xffb020);
      ringMat.opacity = isLight ? 0.28 : 0.35;
      ptsMat.color.setHex(isLight ? 0x8a4b00 : 0xffb020);
      ptsMat.opacity = isLight ? 0.45 : 0.55;
      haloMat.opacity = isLight ? 0.05 : 0.14;
      haloMat.blending = isLight ? THREE.NormalBlending : THREE.AdditiveBlending;
      haloMat.needsUpdate = true;
    };
    applyTintRef.current = applyTint;
    applyTint();

    const resize = () => {
      const w = container.clientWidth;
      const h = container.clientHeight;
      if (!w || !h) return;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      const desktop = w >= 900;
      group.position.x = desktop ? 2.5 : 0;
      group.position.y = desktop ? 0 : -1.5;
      group.scale.setScalar(desktop ? 1.02 : 0.72);
    };
    resize();
    window.addEventListener('resize', resize);

    let mx = 0;
    let my = 0;
    const onMove = (e: PointerEvent) => {
      mx = e.clientX / Math.max(1, window.innerWidth) - 0.5;
      my = e.clientY / Math.max(1, window.innerHeight) - 0.5;
    };
    window.addEventListener('pointermove', onMove);

    let frameId = 0;
    let disposed = false;
    let t = 0;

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
      t += reducedMotion ? 0 : isSoftwareGl ? 0.035 : 0.008;

      outerMesh.rotation.y = t * 0.5;
      outerMesh.rotation.x = t * 0.28;
      innerMesh.rotation.y = -t * 1.2;
      innerMesh.rotation.z = t * 0.9;
      innerMesh.scale.setScalar(1 + Math.sin(t * 2.5) * 0.06);
      ringMesh.rotation.z = t * 0.2;

      for (let i = 0; i < nodes.length; i++) {
        const angle = t * 0.45 + (i * Math.PI * 2) / nodes.length;
        const radius = 3.15 + Math.sin(t * 1.1 + i) * 0.25;
        const nx = Math.cos(angle) * radius;
        const ny = Math.sin(t * 0.65 + i * 1.2) * 1.15;
        const nz = Math.sin(angle) * radius;
        nodes[i].position.set(nx, ny, nz);

        const attr = lines[i].geometry.attributes.position as THREE.BufferAttribute;
        attr.setXYZ(1, nx, ny, nz);
        attr.needsUpdate = true;
      }

      pts.rotation.y = t * 0.04;
      group.rotation.y += (mx * 0.65 - group.rotation.y) * 0.05;
      group.rotation.x += (my * 0.45 - group.rotation.x) * 0.05;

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
      window.removeEventListener('pointermove', onMove);
      outerGeo.dispose();
      outerMat.dispose();
      haloGeo.dispose();
      haloMat.dispose();
      innerGeo.dispose();
      innerMat.dispose();
      ringGeo.dispose();
      ringMat.dispose();
      nodeGeo.dispose();
      nodeMat.dispose();
      lineMat.dispose();
      lines.forEach((l) => l.geometry.dispose());
      ptsGeo.dispose();
      ptsMat.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  return (
    <div
      ref={mountRef}
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 h-full w-full"
    />
  );
}
