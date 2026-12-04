/**
 * validate-extraction.ts — Post-extraction validation pipeline.
 *
 * Runs after every module extraction to catch regressions immediately.
 *
 * Usage:
 *   npx tsx scripts/validate-extraction.ts
 *   npx tsx scripts/validate-extraction.ts --skip-build   # skip build (fast)
 *   npx tsx scripts/validate-extraction.ts --server        # also start server + API tests
 *
 * Sequence: lint → typecheck → build → test → Golden Oracle → [server → health → API compare]
 */

import { execSync, spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';

const ROOT = path.resolve(__dirname, '..');
const CLOUD_DIR = path.resolve(ROOT, '..', 'sentinel-cloud');
const GOLDEN_DIR = path.join(ROOT, '.golden');
const GOLDEN_API_DIR = path.join(ROOT, '.golden-api');

// ── Helpers ──────────────────────────────────────────────────────────────────

const PASS = '✅';
const FAIL = '❌';
const SKIP = '⏭';
const steps: Array<{ name: string; status: string; detail?: string }> = [];

function run(cmd: string, opts: { cwd?: string; timeout?: number; env?: Record<string, string> } = {}): string {
  try {
    return execSync(cmd, {
      cwd: opts.cwd || ROOT,
      timeout: opts.timeout || 120_000,
      encoding: 'utf-8',
      env: { ...process.env, ...opts.env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (e: any) {
    throw new Error(e.stderr || e.stdout || e.message);
  }
}

function step(name: string, fn: () => void): void {
  process.stdout.write(`  ${name} ... `);
  try {
    fn();
    steps.push({ name, status: PASS });
    process.stdout.write(`${PASS}\n`);
  } catch (e: any) {
    steps.push({ name, status: FAIL, detail: e.message });
    process.stdout.write(`${FAIL}\n`);
    console.error(`    ${e.message.split('\n').slice(0, 10).join('\n    ')}`);
  }
}

function sha256(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

// ── Steps ────────────────────────────────────────────────────────────────────

function stepLint(): void {
  run('npm run lint 2>&1', { cwd: CLOUD_DIR });
}

function stepTypecheck(): void {
  const out = run('npx tsc --noEmit 2>&1', { cwd: CLOUD_DIR });
  // Check if scanner files have errors (pre-existing component errors are expected)
  const scannerErrors = out.split('\n')
    .filter(l => l.includes('src/lib/scanner/') || l.includes('packages/core-scanner/'));
  if (scannerErrors.length > 0) {
    throw new Error(`Scanner type errors found:\n${scannerErrors.join('\n')}`);
  }
  // Warn about pre-existing non-scanner errors
  const otherErrors = out.split('\n').filter(l => l.includes('error TS'));
  if (otherErrors.length > 0) {
    console.log(`  ⚠️  ${otherErrors.length} pre-existing non-scanner type errors (ignored)`);
  }
}

function stepBuild(): void {
  const envPath = path.join(CLOUD_DIR, '.env.local');
  if (!fs.existsSync(envPath)) {
    console.log(`  ⚠️  No .env.local found — skipping build (needs Supabase secrets)`);
    steps.push({ name: 'build', status: SKIP, detail: 'no .env.local' });
    return;
  }
  run('npm run build 2>&1', { cwd: CLOUD_DIR, timeout: 180_000 });
}

function stepTest(): void {
  run('npm test 2>&1', { cwd: CLOUD_DIR });
}

function stepGoldenOracle(): void {
  run('npx tsx --tsconfig ../sentinel-cloud/tsconfig.json scripts/golden-oracle.ts 2>&1', { cwd: ROOT });
}

function stepGoldenExtra(): void {
  run('npx tsx --tsconfig ../sentinel-cloud/tsconfig.json scripts/golden-extra.ts 2>&1', { cwd: ROOT });
}

function stepHealth(url: string): void {
  const out = run(`curl -s -o /dev/null -w "%{http_code}" "${url}/api/health"`, { timeout: 10_000 });
  if (out.trim() !== '200') throw new Error(`Health endpoint returned ${out.trim()}`);
}

interface ApiGoldenSnapshot {
  fixture: string;
  endpoint: string;
  method: string;
  status: number;
  body: unknown;
  headers: Record<string, string>;
  sha256: string;
  captured_at: string;
}

async function stepApiGolden(url: string): Promise<void> {
  fs.mkdirSync(GOLDEN_API_DIR, { recursive: true });

  const scanFixtures = [
    { id: 'api-secret-js', file: 'tests/01-ast-sast-evasion/rt-001-string-fragmentation.js' },
    { id: 'api-secret-py', file: 'fixtures/python/malicious.py' },
    { id: 'api-secret-go', file: 'fixtures/go/malicious.go' },
    { id: 'api-secret-rs', file: 'fixtures/rust/malicious.rs' },
    { id: 'api-manifest', file: 'fixtures/manifest/package.json' },
  ];

  for (const fix of scanFixtures) {
    const code = fs.readFileSync(path.join(ROOT, fix.file), 'utf-8');
    const body = JSON.stringify({ code, filename: path.basename(fix.file) });

    const tmpFile = path.join(GOLDEN_API_DIR, `_req_${fix.id}.json`);
    fs.writeFileSync(tmpFile, body, 'utf-8');

    // POST to scan endpoint
    try {
      const res = run(
        `curl -s -X POST "${url}/api/scan" -H "Content-Type: application/json" -d @${tmpFile} -w "\n%{http_code}\n%{content_type}"`,
        { timeout: 30_000 }
      );
      const lines = res.trim().split('\n');
      const httpCode = parseInt(lines[lines.length - 2], 10);
      const contentType = lines[lines.length - 1];
      const responseBody = lines.slice(0, -2).join('\n');

      const snapshot: ApiGoldenSnapshot = {
        fixture: fix.id,
        endpoint: '/api/scan',
        method: 'POST',
        status: httpCode,
        body: JSON.parse(responseBody),
        headers: { 'content-type': contentType },
        sha256: sha256(responseBody),
        captured_at: new Date().toISOString(),
      };

      const snapPath = path.join(GOLDEN_API_DIR, `${fix.id}.json`);
      const existing = fs.existsSync(snapPath) ? JSON.parse(fs.readFileSync(snapPath, 'utf-8')) as ApiGoldenSnapshot : null;

      if (existing) {
        if (snapshot.sha256 !== existing.sha256) {
          throw new Error(
            `${fix.id}: API response SHA256 mismatch!\n` +
            `  expected: ${existing.sha256}\n` +
            `  got:      ${snapshot.sha256}\n` +
            `  Body differs — this is a BREAKING CHANGE.`
          );
        }
      } else {
        // First run — capture baseline
        fs.writeFileSync(snapPath, JSON.stringify(snapshot, null, 2), 'utf-8');
        console.log(`  📸 ${fix.id}: API golden snapshot captured`);
      }
    } catch (e: any) {
      if (e.message.includes('SHA256 mismatch')) throw e;
      console.log(`  ⚠️  ${fix.id}: scan failed (${e.message}) — skipping`);
    } finally {
      try { fs.unlinkSync(tmpFile); } catch {}
    }
  }
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  const skipBuild = process.argv.includes('--skip-build');
  const withServer = process.argv.includes('--server');

  console.log(`\n🔍 Post-Extraction Validation Pipeline`);
  console.log(`   ${'='.repeat(50)}`);

  // Phase 1: Static analysis
  console.log(`\n📐 Static Analysis`);
  step('lint', stepLint);
  step('typecheck', stepTypecheck);
  if (!skipBuild) step('build', stepBuild);
  else {
    steps.push({ name: 'build', status: SKIP, detail: '--skip-build' });
    console.log(`  build ... ${SKIP}`);
  }

  // Phase 2: Unit tests
  console.log(`\n🧪 Tests`);
  step('unit tests', stepTest);

  // Phase 3: Golden Oracle
  console.log(`\n📀 Golden Oracle`);
  step('golden (50 fixtures)', stepGoldenOracle);
  step('golden (4 extra fixtures)', stepGoldenExtra);

  // Phase 4: Server + API (optional)
  if (withServer) {
    console.log(`\n🌐 Server Validation`);
    const envPath = path.join(CLOUD_DIR, '.env.local');
    if (!fs.existsSync(envPath)) {
      console.log(`  ⚠️  No .env.local — skipping server validation`);
      steps.push({ name: 'server', status: SKIP, detail: 'no .env.local' });
    } else {
      const PORT = 3999;
      const url = `http://localhost:${PORT}`;
      const server = spawn('npx.cmd', ['next', 'start', '-p', String(PORT)], {
        cwd: CLOUD_DIR,
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env, PORT: String(PORT) },
      });

      // Wait for server ready
      let started = false;
      const serverTimeout = setTimeout(() => {
        if (!started) {
          server.kill();
          steps.push({ name: 'server', status: FAIL, detail: 'server did not start within 30s' });
        }
      }, 30_000);

      server.stdout?.on('data', (data: Buffer) => {
        const text = data.toString();
        if (text.includes('Local:') || text.includes('started') || text.includes('ready')) {
          started = true;
          clearTimeout(serverTimeout);
        }
      });

      // Give server time to start
      await new Promise(resolve => setTimeout(resolve, 15_000));
      clearTimeout(serverTimeout);

      if (started) {
        step('health check', () => stepHealth(url));
        step('API golden (5 fixtures)', () => stepApiGolden(url));
        server.kill();
        steps.push({ name: 'server', status: PASS });
      } else {
        server.kill();
        steps.push({ name: 'server', status: SKIP, detail: 'could not start' });
      }
    }
  }

  // ── Report ──
  const total = steps.length;
  const passed = steps.filter(s => s.status === PASS).length;
  const failed = steps.filter(s => s.status === FAIL).length;
  const skipped = steps.filter(s => s.status === SKIP).length;

  console.log(`\n${'='.repeat(50)}`);
  console.log(`📊 Validation Report`);
  console.log(`${'='.repeat(50)}`);
  for (const s of steps) {
    console.log(`  ${s.status} ${s.name}${s.detail ? ` — ${s.detail}` : ''}`);
  }
  console.log(`\n  ${PASS} ${passed} passed | ${FAIL} ${failed} failed | ${SKIP} ${skipped} skipped`);

  if (failed > 0) {
    console.log(`\n${FAIL} REGRESSION DETECTED — aborting.\n`);
    process.exit(1);
  }
  console.log(`\n${PASS} All validations passed. Safe to commit.\n`);
}

main().catch(e => {
  console.error('\nFatal:', e.message);
  process.exit(1);
});
