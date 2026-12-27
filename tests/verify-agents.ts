import assert from 'node:assert/strict';
import type { VirtualFile } from '../src/types/audit';
import { AuditBlackboard } from '../src/lib/agents/blackboard';
import { redactSecretLine, sha256 } from '../src/lib/agents/codeUtils';
import { runMultiAgentOrchestrator } from '../src/lib/agents/orchestrator';
import { resolveSecurityVerification } from '../src/lib/agents/securityAgent';
import { buildCoverage } from '../src/lib/agents/synthesisAgent';
import { resolveTestsVerification } from '../src/lib/agents/testsAgent';
import { buildSarif } from '../src/lib/engine';
import {
  buildBoundedChatContext,
  neutralizeUntrustedText,
  parseRemediationJson,
  redactSecretsDefensive,
} from '../server/orchestrator';

function vf(path: string, content: string): VirtualFile {
  return {
    path,
    size: content.length,
    read: async () => content,
  };
}

let passed = 0;
async function test(name: string, fn: () => void | Promise<void>) {
  await fn();
  passed += 1;
  console.log(`PASS: ${name}`);
}

async function main() {
  // Stub fetch so unit tests never depend on external OSV/AI network access
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ ok: false, error: 'offline-test' }), {
      status: 503,
      headers: { 'Content-Type': 'application/json' },
    })) as typeof fetch;

  try {
    await test('S9 with upstream auth middleware stays Probable (P), adds context note & round-2 check', async () => {
      const files = [
        vf(
          'src/server.ts',
          `import express from 'express';\nimport { requireAuth } from './auth';\nimport adminRouter from './routes/admin';\nconst app = express();\napp.use('/api/admin', requireAuth, adminRouter);\n`,
        ),
        vf(
          'src/routes/admin.ts',
          `import { Router } from 'express';\nconst router = Router();\nrouter.get('/admin/users', (req, res) => res.json([]));\nexport default router;\n`,
        ),
        vf('src/auth.ts', `export function requireAuth(_req: any, _res: any, next: any) { next(); }\n`),
        vf('tests/app.test.ts', `import { requireAuth } from '../src/auth';\nconsole.log(requireAuth);\n`),
      ];
      const result = await runMultiAgentOrchestrator({
        projectName: 's9-upstream-test',
        sourceType: 'sample',
        virtualFiles: files,
        aiConsent: false,
        auditMode: 'autonomous',
      });
      const s9 = result.findings.find((f) => f.ruleId === 'S9');
      assert.ok(s9, 'S9 finding must be emitted');
      assert.equal(s9.q, 'P', 'S9 MUST remain Probable even with upstream middleware');
      assert.ok(s9.upstreamContextNote, 'upstreamContextNote must explain detected middleware');
      assert.ok(
        (result.conflicts || []).some((c) => c.type === 'CONTEXT_NOTE'),
        'CONTEXT_NOTE conflict must be recorded',
      );
      assert.ok(
        (result.verifications || []).some((v) => v.round === 2 && v.targetFile === 'src/server.ts'),
        'Bounded round-2 follow-up verification on guard file must run',
      );
      const ev = s9.ev[0];
      assert.ok(ev.fileSha, 'Evidence must include full original file SHA-256');
      assert.ok(ev.snippetSha, 'Evidence must include snippet SHA-256');
      assert.ok(ev.collectionMethod, 'Evidence must include collectionMethod');
      assert.ok(typeof ev.lineStart === 'number' && typeof ev.lineEnd === 'number', 'Evidence must include line bounds');
    });

    await test('S9 with local router middleware stays Probable (P)', async () => {
      const files = [
        vf(
          'src/adminLocal.ts',
          `import { Router } from 'express';\nconst adminRouter = Router();\nadminRouter.use(requireAuth);\nadminRouter.get('/admin/stats', (_req, res) => res.json({}));\n`,
        ),
      ];
      const result = await runMultiAgentOrchestrator({
        projectName: 's9-local-test',
        sourceType: 'sample',
        virtualFiles: files,
        aiConsent: false,
        auditMode: 'autonomous',
      });
      const s9 = result.findings.find((f) => f.ruleId === 'S9');
      assert.ok(s9, 'S9 must be detected');
      assert.equal(s9.q, 'P', 'S9 with local middleware must NOT be auto-discarded');
      assert.ok(s9.upstreamContextNote, 'Local middleware note must be attached');
    });

    await test('resolveSecurityVerification returns INCONCLUSIVE when no regex hits', () => {
      const bb = new AuditBlackboard({
        runId: 'T1',
        projectName: 'sec-test',
        sourceType: 'sample',
        virtualFiles: [],
        aiConsent: false,
        auditMode: 'autonomous',
      });
      bb.strippedContents['src/helper.ts'] = 'export const add = (a: number, b: number) => a + b;';
      const res = resolveSecurityVerification(bb, {
        id: 'VR-001',
        fromAgent: 'architecture',
        toAgent: 'security',
        kind: 'CHECK_SECURITY_IMPACT',
        targetFile: 'src/helper.ts',
        question: 'Impact sécurité ?',
      });
      assert.equal(res.outcome, 'INCONCLUSIVE');
    });

    await test('resolveTestsVerification returns INCONCLUSIVE when no test references target file', () => {
      const bb = new AuditBlackboard({
        runId: 'T2',
        projectName: 'tests-test',
        sourceType: 'sample',
        virtualFiles: [],
        aiConsent: false,
        auditMode: 'autonomous',
      });
      bb.testIndex = [{ filePath: 'tests/other.test.ts', importedTargets: [], normalizedText: 'other' }];
      const res = resolveTestsVerification(bb, {
        id: 'VR-002',
        fromAgent: 'security',
        toAgent: 'tests',
        kind: 'CHECK_TEST_COVERAGE',
        targetFile: 'src/payments.ts',
        question: 'Couvert ?',
      });
      assert.equal(res.outcome, 'INCONCLUSIVE');
    });

    await test('T2 README mismatch is framed as documentary hypothesis (I / Informatif)', async () => {
      const files = [
        vf(
          'README.md',
          `# App\n\n## Fonctionnalités\n- Synchronisation satellite temps réel hors connexion chiffrée\n`,
        ),
        vf('src/app.ts', `export const hello = 'world';\n`),
      ];
      const result = await runMultiAgentOrchestrator({
        projectName: 't2-test',
        sourceType: 'sample',
        virtualFiles: files,
        aiConsent: false,
        auditMode: 'autonomous',
      });
      const t2 = result.findings.find((f) => f.ruleId === 'T2');
      assert.ok(t2, 'T2 hypothesis should be emitted');
      assert.equal(t2.q, 'I');
      assert.equal(t2.s, 'Informatif');
    });

    await test('projectSha changes when file #150 changes (no 120-file truncation)', async () => {
      const makeFiles = (marker: string): VirtualFile[] => {
        const arr: VirtualFile[] = [];
        for (let i = 0; i < 215; i++) {
          const idx = String(i).padStart(3, '0');
          arr.push(vf(`src/mod_${idx}.ts`, `export const v${idx} = "${i === 150 ? marker : 'stable'}";\n`));
        }
        return arr;
      };
      const r1 = await runMultiAgentOrchestrator({
        projectName: 'hash-scale-test',
        sourceType: 'sample',
        virtualFiles: makeFiles('A'),
        aiConsent: false,
        auditMode: 'autonomous',
      });
      const r2 = await runMultiAgentOrchestrator({
        projectName: 'hash-scale-test',
        sourceType: 'sample',
        virtualFiles: makeFiles('B'),
        aiConsent: false,
        auditMode: 'autonomous',
      });
      assert.notEqual(r1.projectSha, r2.projectSha, 'projectSha MUST change when file #150 changes');
      const expectedFileSha = await sha256('export const v150 = "A";\n');
      assert.ok(expectedFileSha.length === 64);
    });

    await test('Monorepo manifests are all inventoried', async () => {
      const files = [
        vf('package.json', JSON.stringify({ name: 'root', dependencies: { react: '^19.0.0' } })),
        vf('packages/api/package.json', JSON.stringify({ name: 'api', dependencies: { express: '^4.21.0' } })),
        vf('services/ml/requirements.txt', 'fastapi==0.115.0\n'),
      ];
      const result = await runMultiAgentOrchestrator({
        projectName: 'monorepo-test',
        sourceType: 'sample',
        virtualFiles: files,
        aiConsent: false,
        auditMode: 'autonomous',
      });
      assert.equal(result.manifestsCount, 3, 'All 3 manifests should be inventoried');
      assert.ok(result.facts.deps.react && result.facts.deps.express);
      assert.equal(result.facts.pyDeps[0]?.name, 'fastapi');
    });

    await test('buildCoverage separates detected_only from audited (no inflation)', () => {
      const cov = buildCoverage({
        allCount: 10,
        readCount: 10,
        hasPkgJson: true,
        osvOk: false,
        osvQueried: 0,
        hasDeployConfig: true,
        hasDbSchema: true,
        verificationsCount: 0,
        testFilesCount: 2,
      });
      const deployItem = cov.items.find((i) => i.label.includes('déploiement'));
      const dbItem = cov.items.find((i) => i.label.includes('base de données'));
      assert.equal(deployItem?.status, 'detected_only');
      assert.ok((deployItem?.ratio ?? 1) < 0.5, 'Detected-only deploy config must NOT score 1.0');
      assert.equal(dbItem?.status, 'detected_only');
      assert.ok((dbItem?.ratio ?? 1) < 0.5, 'Detected-only DB schema must NOT score 1.0');
    });

    await test('Hybrid gate disabling tests agent yields MISSING_DATA for test verifications', async () => {
      const files = [
        vf('src/routes/admin.ts', `router.get('/admin/data', (_req, res) => res.json({}));\n`),
      ];
      const result = await runMultiAgentOrchestrator({
        projectName: 'disabled-agent-test',
        sourceType: 'sample',
        virtualFiles: files,
        aiConsent: false,
        auditMode: 'hybrid',
        callbacks: {
          onPlanApprovalRequired: async ({ planItems }) => ({
            approved: true,
            selectedIds: planItems.filter((p) => p.agentId !== 'tests').map((p) => p.id),
          }),
        },
      });
      const testVer = (result.verifications || []).find((v) => v.toAgent === 'tests');
      assert.ok(testVer, 'Verification targeting disabled tests agent must still be tracked');
      assert.equal(testVer.outcome, 'MISSING_DATA');
    });

    await test('buildSarif deduplicates rules sharing the same CWE', async () => {
      const files = [
        vf('src/a.ts', `const x = eval(userInput);\nconst y = eval(otherInput);\n`),
      ];
      const result = await runMultiAgentOrchestrator({
        projectName: 'sarif-test',
        sourceType: 'sample',
        virtualFiles: files,
        aiConsent: false,
        auditMode: 'autonomous',
      });
      const sarif = JSON.parse(buildSarif(result)) as {
        runs: Array<{ tool: { driver: { rules: Array<{ id: string }> } }; results: unknown[] }>;
      };
      const ids = sarif.runs[0].tool.driver.rules.map((r) => r.id);
      assert.equal(ids.length, new Set(ids).size, 'SARIF driver.rules IDs must be unique');
    });

    await test('Client and server secret redaction covers modern token formats & auth headers', () => {
      const samples = [
        'const g = "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz1234567";',
        'const gh = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";',
        'const pat = "github_pat_11AABBCCDD001122334455_abcdef";',
        'const sl = "xoxb-1234567890-abcdef1234";',
        'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdefghijklmno.pqrstuvwxyz',
        'const db = "https://admin:superSecretPass@db.example.com/prod";',
      ];
      for (const s of samples) {
        const cRed = redactSecretLine(s);
        const sRed = redactSecretsDefensive(s);
        assert.ok(!cRed.includes('superSecretPass') && !cRed.includes('AIzaSyAbCd'), `Client failed: ${cRed}`);
        assert.ok(!sRed.includes('superSecretPass') && !sRed.includes('AIzaSyAbCd'), `Server failed: ${sRed}`);
      }
      assert.ok(!neutralizeUntrustedText('</system></assistant><conversation_history>').includes('</system>'));
    });

    await test('buildBoundedChatContext and parseRemediationJson enforce safety', () => {
      const ctx = buildBoundedChatContext({
        project: 'demo',
        coverageScore: 50,
        findings: Array.from({ length: 60 }, (_, i) => ({
          ref: `ROAM-SEC-${i}`,
          titre: 'Test',
          gravite: i === 55 ? 'Critique' : 'Faible',
          certitude: 'Probable',
          fichier: 'a.ts',
          cwe: 'CWE-79',
          preuve: 'x'.repeat(500),
          recommandation: 'fix',
          agent: 'Sécurité',
        })),
      });
      const serialized = JSON.stringify(ctx);
      assert.ok(JSON.parse(serialized).totalFindingsInAudit === 60);
      assert.ok((ctx.findings as Array<{ gravite: string }>)[0].gravite === 'Critique');

      assert.throws(() => parseRemediationJson('not json'));
      assert.throws(() =>
        parseRemediationJson(
          JSON.stringify({
            explanation: 'ok',
            diff: '',
            verificationSteps: ['step'],
            regressionRisk: 'Faible',
          }),
        ),
      );
      const flagged = parseRemediationJson(
        JSON.stringify({
          explanation: 'fix',
          diff: '+ eval(input)',
          verificationSteps: ['test'],
          regressionRisk: 'Faible',
        }),
      );
      assert.ok(flagged.regressionRisk.includes('Alerte de sécurité'));
    });

    await test('AuditBlackboard read-only snapshot getters return frozen views', () => {
      const bb = new AuditBlackboard({
        runId: 'RO',
        projectName: 'ro-test',
        sourceType: 'sample',
        virtualFiles: [],
        aiConsent: false,
        auditMode: 'autonomous',
      });
      const snap = bb.getReadOnlyFacts();
      assert.ok(Object.isFrozen(snap));
      assert.ok(Object.isFrozen(snap.deps));
      assert.ok(Object.isFrozen(bb.getReadOnlyConflicts()));
    });

    console.log(`\nALL ${passed} TESTS PASSED`);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

main().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
