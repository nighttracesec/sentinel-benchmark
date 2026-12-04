const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const TESTS_DIR = path.join(ROOT, 'tests');
const INDEX_PATH = path.join(TESTS_DIR, 'index.json');

const CATEGORY_NAMES = {
  'ast-sast-evasion': 'AST/SAST Evasion',
  '01-ast-sast-evasion': 'AST/SAST Evasion',
  'secret-entropy-evasion': 'Secret Entropy Evasion',
  '02-secret-entropy-evasion': 'Secret Entropy Evasion',
  'ci-integrity-evasion': 'CI Integrity Evasion',
  '03-ci-integrity-evasion': 'CI Integrity Evasion',
  'trust-drift-evasion': 'Trust Drift Evasion',
  '04-trust-drift-evasion': 'Trust Drift Evasion',
  'ai-evasion': 'AI Evasion',
  '05-ai-evasion': 'AI Evasion',
  'sandbox-evasion': 'Sandbox Evasion',
  '06-sandbox-evasion': 'Sandbox Evasion',
  'multi-engine': 'Multi-Engine',
  '07-multi-engine': 'Multi-Engine',
  'supply-chain': 'Supply Chain',
  '08-supply-chain': 'Supply Chain',
  'killchain': 'Killchain',
  '09-killchain': 'Killchain',
  'timing-stealth': 'Timing/Stealth',
  '10-timing-stealth': 'Timing/Stealth',
};

function getFullDir(category) {
  const map = {
    'ast-sast-evasion': '01-ast-sast-evasion',
    'secret-entropy-evasion': '02-secret-entropy-evasion',
    'ci-integrity-evasion': '03-ci-integrity-evasion',
    'trust-drift-evasion': '04-trust-drift-evasion',
    'ai-evasion': '05-ai-evasion',
    'sandbox-evasion': '06-sandbox-evasion',
    'multi-engine': '07-multi-engine',
    'supply-chain': '08-supply-chain',
    'killchain': '09-killchain',
    'timing-stealth': '10-timing-stealth',
  };
  return map[category] || category;
}

function formatExpected(expected) {
  if (typeof expected === 'string') return expected;
  if (!expected || typeof expected !== 'object') return 'detect';
  return Object.entries(expected)
    .map(([eng, val]) => `${eng}:${val}`)
    .join(' ');
}

function loadTests() {
  if (fs.existsSync(INDEX_PATH)) {
    const data = JSON.parse(fs.readFileSync(INDEX_PATH, 'utf8'));
    for (const t of data) {
      t.categoryName = CATEGORY_NAMES[t.category] || t.category;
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

  if (categories.length === 0) return [];

  const tests = [];
  for (const catDir of categories) {
    const catPath = path.join(TESTS_DIR, catDir);
    const files = fs.readdirSync(catPath).filter(f =>
      fs.statSync(path.join(catPath, f)).isFile()
    ).sort();

    const catName = CATEGORY_NAMES[catDir] || catDir;
    for (const file of files) {
      const id = file.replace(/\.\w+$/, '').toUpperCase();
      const targets = ['cloud', 'cli', 'oracle'];
      const expected = targets.reduce((o, e) => { o[e] = 'detect'; return o; }, {});
      tests.push({
        id,
        name: file,
        category: catDir,
        categoryName: catName,
        file: path.join(catDir, file),
        difficulty: 'medium',
        targets,
        technique: '',
        expected,
      });
    }
  }
  return tests;
}

function printTests(tests) {
  if (tests.length === 0) {
    console.log('No tests found.');
    console.log('Create test files under tests/ (e.g., tests/01-ast-sast-evasion/rt-001.js).');
    console.log('Or add tests/index.json with the full test manifest.');
    return;
  }

  const totalByCategory = {};
  for (const t of tests) {
    totalByCategory[t.category] = (totalByCategory[t.category] || 0) + 1;
  }

  const sortedCats = Object.keys(totalByCategory).sort();
  const shortCats = sortedCats.map(c => getFullDir(c) || c);

  console.log('═'.repeat(126));
  console.log('  SENTINEL BENCHMARK — TEST MANIFEST');
  console.log(`  ${tests.length} test(s) across ${sortedCats.length} categories`);
  console.log('═'.repeat(126));
  console.log();

  let currentCat = '';
  for (const test of tests) {
    if (test.category !== currentCat) {
      currentCat = test.category;
      const catLabel = test.categoryName || currentCat;
      const count = totalByCategory[currentCat] || 0;
      console.log(`  ${catLabel} (${count} tests)`);
      console.log(`  ${'─'.repeat(122)}`);
    }

    const id = test.id.padEnd(10);
    const name = (test.name || path.basename(test.file || '')).padEnd(44);
    const diff = (test.difficulty || 'medium').padEnd(8);
    const engines = test.targets.join(', ').padEnd(30);
    const expected = formatExpected(test.expected);
    const tech = (test.technique || '').substring(0, 50).padEnd(52);
    console.log(`    ${id} ${name} ${diff} ${engines} ${expected}`);
  }

  console.log();
  console.log('═'.repeat(126));
  console.log('  Engines:');
  console.log('    cloud  — Sentinel Cloud (GitHub-native scanner)');
  console.log('    cli    — Sentinel CLI (local SAST/secrets scanner)');
  console.log('    oracle — Sentinel Oracle (AI-augmented detection engine)');
  console.log('  Expected outcomes: detect / bypass / partial');
  console.log('═'.repeat(126));
}

function main() {
  if (!fs.existsSync(TESTS_DIR)) {
    console.error('Error: tests/ directory not found.');
    process.exit(1);
  }

  const tests = loadTests();
  printTests(tests);
}

main();
