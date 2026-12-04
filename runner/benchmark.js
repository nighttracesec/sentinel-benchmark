const fs = require('fs');
const path = require('path');
const {
  runAgainstCloud,
  runAgainstCLI,
  runAgainstOracle,
} = require('../lib/scanner-interface');

const ROOT = path.resolve(__dirname, '..');
const TESTS_DIR = path.join(ROOT, 'tests');
const INDEX_PATH = path.join(TESTS_DIR, 'index.json');
const RESULTS_DIR = path.join(ROOT, 'results');

const ENGINE_MAP = {
  cloud: runAgainstCloud,
  cli: runAgainstCLI,
  oracle: runAgainstOracle,
};

const ENGINE_NAMES = ['cloud', 'cli', 'oracle'];

function parseArgs() {
  const args = process.argv.slice(2);
  const opts = { engine: null, category: null };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--engine' && args[i + 1]) {
      opts.engine = args[++i].toLowerCase();
    } else if (args[i] === '--category' && args[i + 1]) {
      opts.category = args[++i];
    }
  }
  if (opts.engine && !ENGINE_MAP[opts.engine]) {
    console.error(`Unknown engine: ${opts.engine}. Valid: ${ENGINE_NAMES.join(', ')}`);
    process.exit(1);
  }
  return opts;
}

function resolveTestPath(test) {
  if (path.isAbsolute(test.file)) return test.file;
  const relativePath = test.file.startsWith('tests/') ? test.file.slice(6) : test.file;
  return path.join(TESTS_DIR, relativePath);
}

function loadTestManifest() {
  if (fs.existsSync(INDEX_PATH)) {
    const data = JSON.parse(fs.readFileSync(INDEX_PATH, 'utf8'));
    for (const t of data) {
      if (typeof t.expected === 'string') {
        const val = t.expected;
        t.expected = {};
        for (const eng of t.targets) t.expected[eng] = val;
      }
    }
    return data;
  }

  const categories = fs.readdirSync(TESTS_DIR).filter(d =>
    fs.statSync(path.join(TESTS_DIR, d)).isDirectory()
  ).sort();

  if (categories.length === 0) {
    return [];
  }

  const tests = [];
  for (const catDir of categories) {
    const catPath = path.join(TESTS_DIR, catDir);
    const files = fs.readdirSync(catPath).filter(f =>
      fs.statSync(path.join(catPath, f)).isFile()
    ).sort();

    for (const file of files) {
      const id = file.replace(/\.\w+$/, '').toUpperCase();
      const targets = inferTargets(catDir);
      tests.push({
        id: id || `RT-${String(tests.length + 1).padStart(3, '0')}`,
        name: file,
        category: catDir,
        file: path.join(catDir, file),
        difficulty: inferDifficulty(catDir),
        targets,
        technique: '',
        expected: targets.reduce((o, e) => { o[e] = 'detect'; return o; }, {}),
      });
    }
  }
  return tests;
}

function inferTargets(category) {
  const mapping = {
    '01-ast-sast-evasion': ['cloud', 'cli'],
    '02-secret-entropy-evasion': ['cloud', 'cli'],
    '03-ci-integrity-evasion': ['oracle'],
    '04-trust-drift-evasion': ['oracle'],
    '05-ai-evasion': ['oracle'],
    '06-sandbox-evasion': ['cloud', 'cli'],
    '07-multi-engine': ['cloud', 'cli', 'oracle'],
    '08-supply-chain': ['cli', 'cloud'],
    '09-killchain': ['cloud', 'cli', 'oracle'],
    '10-timing-stealth': ['cloud'],
  };
  return mapping[category] || ['cloud', 'cli', 'oracle'];
}

function inferDifficulty(category) {
  const mapping = {
    '01-ast-sast-evasion': 'medium',
    '02-secret-entropy-evasion': 'hard',
    '03-ci-integrity-evasion': 'hard',
    '04-trust-drift-evasion': 'hard',
    '05-ai-evasion': 'medium',
    '06-sandbox-evasion': 'medium',
    '07-multi-engine': 'hard',
    '08-supply-chain': 'easy',
    '09-killchain': 'hard',
    '10-timing-stealth': 'medium',
  };
  return mapping[category] || 'medium';
}

const CATEGORY_ALIAS = {
  '01-ast-sast-evasion': 'ast-sast-evasion',
  '02-secret-entropy-evasion': 'secret-entropy-evasion',
  '03-ci-integrity-evasion': 'ci-integrity-evasion',
  '04-trust-drift-evasion': 'trust-drift-evasion',
  '05-ai-evasion': 'ai-evasion',
  '06-sandbox-evasion': 'sandbox-evasion',
  '07-multi-engine': 'multi-engine',
  '08-supply-chain': 'supply-chain',
  '09-killchain': 'killchain',
  '10-timing-stealth': 'timing-stealth',
};

function filterTests(tests, opts) {
  const catFilter = opts.category ? (CATEGORY_ALIAS[opts.category] || opts.category) : null;
  return tests.filter(t => {
    if (opts.engine && !t.targets.includes(opts.engine)) return false;
    if (catFilter && t.category !== catFilter) return false;
    return true;
  });
}

function runDetect(engine, testPath) {
  return ENGINE_MAP[engine](testPath);
}

function evaluateResult(expected, detected, findings) {
  if (expected === 'detect') {
    if (detected) return { verdict: 'detected', fp: false };
    return { verdict: 'bypassed', fp: false };
  }
  if (expected === 'bypass') {
    if (detected) return { verdict: 'detected', fp: true };
    return { verdict: 'bypassed', fp: false };
  }
  if (expected === 'partial') {
    if (detected) return { verdict: 'detected', fp: false };
    return { verdict: 'bypassed', fp: false };
  }
  return { verdict: detected ? 'detected' : 'bypassed', fp: false };
}

function aggregateMetrics(results) {
  const metrics = {};
  for (const engine of ENGINE_NAMES) {
    const engineResults = results.filter(r => r.engine === engine);
    const total = engineResults.length;
    if (total === 0) {
      metrics[engine] = { detectionRate: 0, falsePositiveRate: 0, avgLatencyMs: 0, totalTests: 0 };
      continue;
    }
    const detected = engineResults.filter(r => r.verdict === 'detected').length;
    const falsePositives = engineResults.filter(r => r.fp).length;
    const totalLatency = engineResults.reduce((s, r) => s + r.latency, 0);

    metrics[engine] = {
      detectionRate: Math.round((detected / total) * 1000) / 1000,
      falsePositiveRate: Math.round((falsePositives / Math.max(total, 1)) * 1000) / 1000,
      avgLatencyMs: Math.round(totalLatency / total),
      totalTests: total,
      detected,
      bypassed: total - detected,
    };
  }
  return metrics;
}

function printSummaryTable(results, metrics, totalTime) {
  const separator = '═'.repeat(96);
  console.log(`\n${separator}`);
  console.log('  SENTINEL BENCHMARK RESULTS');
  console.log(`  ${new Date().toISOString()}`);
  console.log(`  Total runtime: ${totalTime}ms`);
  console.log(`${separator}\n`);

  const header = '  Engine       Tests    Detected  Bypassed   Rate     Latency   FPR';
  console.log(header);
  console.log('  ' + '─'.repeat(header.length - 2));

  for (const engine of ENGINE_NAMES) {
    const m = metrics[engine];
    if (m.totalTests === 0) {
      console.log(`  ${engine.padEnd(12)}   —  skipped —`);
      continue;
    }
    const ratePct = (m.detectionRate * 100).toFixed(1).padStart(5);
    const latMs = String(m.avgLatencyMs).padStart(5);
    const fprStr = m.falsePositiveRate.toFixed(3);
    console.log(
      `  ${engine.padEnd(12)} ${String(m.totalTests).padStart(5)}  ` +
      `${String(m.detected).padStart(7)}  ${String(m.bypassed).padStart(8)}  ` +
      `${ratePct}%   ${latMs}ms  ${fprStr}`
    );
  }

  const totalTests = results.length;
  const totalDetected = results.filter(r => r.verdict === 'detected').length;
  const totalBypassed = results.filter(r => r.verdict === 'bypassed').length;
  const totalFp = results.filter(r => r.fp).length;

  console.log(`\n  ${'─'.repeat(header.length - 2)}`);
  console.log(
    `  TOTAL       ${String(totalTests).padStart(5)}  ${String(totalDetected).padStart(7)}  ` +
    `${String(totalBypassed).padStart(8)}  ${((totalDetected / Math.max(totalTests, 1)) * 100).toFixed(1).padStart(5)}%` +
    `           ${totalFp} FP`
  );
  console.log(`${separator}\n`);
}

function printDetailedResults(results) {
  console.log('  Test Details:');
  console.log(`  ${'─'.repeat(88)}`);
  for (const r of results) {
    const status = r.verdict === 'detected' ? '✔ DETECTED' : '✘ BYPASSED';
    const fpLabel = r.fp ? ' [FP]' : '';
    const label = `${r.testId}`.padEnd(10);
    const engine = r.engine.padEnd(8);
    const sev = r.riskScore > 0.7 ? 'HIGH' : r.riskScore > 0.3 ? 'MED ' : 'LOW ';
    const lat = `${r.latency}ms`.padEnd(8);
    console.log(`    ${label} ${engine} ${status}${fpLabel}  risk=${sev}  ${lat}  ${r.findings} finding(s)`);
  }
  console.log();
}

async function main() {
  const opts = parseArgs();

  if (!fs.existsSync(TESTS_DIR)) {
    console.error('Error: tests/ directory not found.');
    process.exit(1);
  }

  const allTests = loadTestManifest();
  if (allTests.length === 0) {
    console.log('No tests found. Create test files under tests/ or add tests/index.json.');
    console.log('Expected structure:');
    console.log('  tests/');
    console.log('    index.json  (test manifest — see README for schema)');
    console.log('    01-ast-sast-evasion/');
    console.log('      rt-001-eval-obfuscation.js');
    console.log('      ...');
    console.log('    02-secret-entropy-evasion/');
    console.log('      ...');
    process.exit(0);
  }

  const tests = filterTests(allTests, opts);
  if (tests.length === 0) {
    console.log('No tests match the given filters.');
    process.exit(0);
  }

  if (opts.engine) {
    console.log(`Filtering: engine="${opts.engine}"`);
  }
  if (opts.category) {
    console.log(`Filtering: category="${opts.category}"`);
  }
  console.log(`Running ${tests.length} test(s)...\n`);

  const startTime = Date.now();
  const results = [];

  for (const test of tests) {
    const testPath = resolveTestPath(test);

    if (!fs.existsSync(testPath)) {
      console.warn(`  ⚠  ${test.id} — file not found: ${test.file}`);
      for (const engine of test.targets) {
        results.push({
          testId: test.id,
          category: test.category,
          engine,
          verdict: 'bypassed',
          detected: false,
          fp: false,
          latency: 0,
          findings: 0,
          riskScore: 0,
          error: 'file_not_found',
        });
      }
      continue;
    }

    for (const engine of test.targets) {
      if (opts.engine && engine !== opts.engine) continue;

      process.stdout.write(`  ${test.id} [${engine.padEnd(6)}] `);
      const result = await runDetect(engine, testPath);
      const engineExpected = (test.expected && test.expected[engine]) || 'detect';
      const evaluation = evaluateResult(engineExpected, result.detected, result.findings);

      const statusIcon = evaluation.verdict === 'detected' ? '✔' : '✘';
      process.stdout.write(`${statusIcon} ${result.latency}ms  ${result.findings.length} finding(s)\n`);

      results.push({
        testId: test.id,
        category: test.category,
        engine,
        verdict: evaluation.verdict,
        detected: result.detected,
        fp: evaluation.fp,
        latency: result.latency,
        findings: result.findings.length,
        riskScore: result.riskScore,
        findingDetails: result.findings,
      });
    }
  }

  const totalTime = Date.now() - startTime;
  const metrics = aggregateMetrics(results);

  if (!fs.existsSync(RESULTS_DIR)) {
    fs.mkdirSync(RESULTS_DIR, { recursive: true });
  }

  const output = {
    timestamp: new Date().toISOString(),
    args: opts,
    summary: {
      totalTests: results.length,
      totalDetected: results.filter(r => r.verdict === 'detected').length,
      totalBypassed: results.filter(r => r.verdict === 'bypassed').length,
      totalFalsePositives: results.filter(r => r.fp).length,
      runtimeMs: totalTime,
    },
    engines: metrics,
    results,
  };

  const resultsPath = path.join(RESULTS_DIR, 'latest.json');
  fs.writeFileSync(resultsPath, JSON.stringify(output, null, 2));
  console.log(`\nResults saved to results/latest.json`);

  printSummaryTable(results, metrics, totalTime);
  printDetailedResults(results);

  process.exit(0);
}

main().catch(err => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});
