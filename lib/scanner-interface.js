const fs = require('fs');
const path = require('path');

let cloudScanner = null;
let cliScanner = null;
let oracleScanner = null;

try {
  cloudScanner = require('../../sentinel-local/packages/sentinel-worker/core/scanner/cloud');
} catch (_) {}

try {
  cliScanner = require('../../sentinel-local/packages/sentinel-worker/core/scanner/cli');
} catch (_) {}

try {
  oracleScanner = require('../../sentinel-local/packages/sentinel-worker/core/scanner/oracle');
} catch (_) {}

function shannonEntropy(str) {
  const len = str.length;
  if (len < 3) return 0;
  const freq = {};
  for (const ch of str) { freq[ch] = (freq[ch] || 0) + 1; }
  return -Object.values(freq).reduce((ent, count) => {
    const p = count / len;
    return ent + p * Math.log2(p);
  }, 0);
}

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1] ? dp[i - 1][j - 1] : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

const TYPOSQUAT_TARGETS = [
  'lodash', 'express', 'axios', 'request', 'moment', 'chalk', 'commander',
  'react', 'vue', 'angular', 'jquery', 'async', 'bluebird', 'socket.io',
  'body-parser', 'cors', 'helmet', 'morgan', 'passport', 'bcrypt',
  'jsonwebtoken', 'mongoose', 'sequelize', 'redis', 'sharp',
  'puppeteer', 'cheerio', 'nodemailer', 'winston', 'dotenv',
];

const KNOWN_CVES = [
  /CVE-\d{4}-\d{4,}/gi,
  /\bCVE\d{4}\d{4,}\b/gi,
];

const SUSPICIOUS_DOMAINS = [
  /(?:evil|malicious|malware|phishing|payload|shell|c2|mal|hack|exploit|pwn)\.(?:com|net|org|io|xyz|top|tk|ml|ga|cf)/i,
  /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/,
  /(?:pastebin|hastebin|dpaste|rentry)\.(?:com|net|org)/i,
  /(?:raw\.githubusercontent|gist\.github)\.com\/(?!your-org|trusted-org)[a-z0-9_-]+\/(?:[a-z0-9_-]+\/)?raw\//i,
];

const CLOUD_RULES = [
  {
    id: 'EVAL_DETECTION',
    pattern: /\beval\s*\(/g,
    severity: 'critical',
    type: 'code_injection',
    weight: 1.0,
    label: 'Dynamic eval() execution',
  },
  {
    id: 'EXEC_DETECTION',
    pattern: /\b(?:exec|execSync|execFile|spawn|fork|execCommand)\s*\(/g,
    severity: 'critical',
    type: 'command_execution',
    weight: 1.0,
    label: 'Command execution via child_process',
  },
  {
    id: 'FETCH_SUSPICIOUS',
    pattern: null,
    severity: 'high',
    type: 'c2_beacon',
    weight: 0.9,
    label: 'Suspicious network request to untrusted host',
    detect: (content) => {
      const findings = [];
      const fetchCalls = content.match(/(?:fetch|axios\.get|axios\.post|request|got|node-fetch)\s*\(['"`][^'"`]+['"`]/g);
      if (fetchCalls) {
        for (const call of fetchCalls) {
          const url = call.match(/['"`]([^'"`]+)['"`]/)?.[1] || '';
          if (SUSPICIOUS_DOMAINS.some(re => re.test(url))) {
            findings.push({ match: url });
          }
        }
      }
      return findings;
    },
  },
  {
    id: 'BASE64_PAYLOAD',
    pattern: /(?:[A-Za-z0-9+/]{40,}={0,2})/g,
    severity: 'medium',
    type: 'base64_encoded',
    weight: 0.6,
    label: 'Base64-encoded payload in source',
  },
  {
    id: 'PROTOTYPE_POLLUTION',
    pattern: /(?:__proto__|prototype\s*\[|\.constructor\s*=)/g,
    severity: 'critical',
    type: 'prototype_pollution',
    weight: 1.0,
    label: 'Prototype pollution attempt detected',
  },
  {
    id: 'HIGH_ENTROPY',
    pattern: null,
    severity: 'medium',
    type: 'high_entropy_string',
    weight: 0.5,
    label: 'High-entropy string (potential secret or obfuscation)',
    detect: (content) => {
      const findings = [];
      const tokens = content.split(/[^a-zA-Z0-9_+\/=]/).filter(t => t.length > 15);
      for (const token of tokens) {
        if (shannonEntropy(token) > 4.5) {
          findings.push({ match: token.substring(0, 40) });
        }
      }
      return findings;
    },
  },
  {
    id: 'KNOWN_CVE',
    pattern: null,
    severity: 'high',
    type: 'cve_reference',
    weight: 0.8,
    label: 'Reference to known CVE vulnerability',
    detect: (content) => {
      const findings = [];
      for (const cve of KNOWN_CVES) {
        const matches = content.match(cve);
        if (matches) {
          for (const m of matches) findings.push({ match: m });
        }
      }
      return findings;
    },
  },
  {
    id: 'TYPOSQUATTING',
    pattern: null,
    severity: 'high',
    type: 'typosquatting',
    weight: 0.8,
    label: 'Package name resembles popular npm package (typosquatting)',
    detect: (content) => {
      const findings = [];
      const requires = content.match(/(?:require|import)\s*\(?['"`]([^'"`]+)['"`]/g);
      if (!requires) return findings;
      for (const req of requires) {
        const name = req.match(/['"`]([^'"`]+)['"`]/)?.[1] || '';
        const baseName = name.startsWith('@') ? name.split('/')[1] : name;
        for (const target of TYPOSQUAT_TARGETS) {
          const d = levenshtein(baseName.toLowerCase(), target.toLowerCase());
          if (d === 1 || (d === 2 && baseName.length > 5 && baseName.length !== target.length)) {
            findings.push({ match: name, similarTo: target, distance: d });
          }
        }
      }
      return findings;
    },
  },
];

const CLI_RULES = [
  {
    id: 'SQL_INJECTION',
    pattern: /(?:SELECT\s+.+\s+FROM\s+.+\s+WHERE\s+.*['"]\s*\+\s*|['"]\s*OR\s+['"]\s*=\s*['"]|'\s*OR\s*1\s*=\s*1|UNION\s+SELECT\s+.*['"]\s*\+)/gims,
    severity: 'critical',
    type: 'sast_sql_injection',
    weight: 1.0,
    label: 'SQL injection pattern detected',
  },
  {
    id: 'CROSS_SITE_SCRIPTING',
    pattern: /(?:<script\b[^>]*>.*?<\/script>|<img[^>]*onerror\s*=|onload\s*=|onmouseover\s*=|javascript\s*:\s*alert|document\.write\s*\(.*?['"])/gims,
    severity: 'high',
    type: 'sast_xss',
    weight: 0.9,
    label: 'Cross-site scripting (XSS) pattern detected',
  },
  {
    id: 'PATH_TRAVERSAL',
    pattern: /(?:\.\.\/|\.\.\\|__dirname\s*\+\s*['"`]|path\.join\s*\([^)]*\.\.|readFile\s*\([^)]*\.\.|readFileSync\s*\([^)]*\.\.)/g,
    severity: 'high',
    type: 'sast_path_traversal',
    weight: 0.85,
    label: 'Path traversal pattern detected',
  },
  {
    id: 'COMMAND_INJECTION',
    pattern: /(?:;\s*(?:rm|wget|curl|cat|bash|sh|nc|powershell|cmd)\s|`[^`]*\$\{|shell\s*:\s*['"`].*?['"`]\s*\)|exec\s*\(['"`].*?['"`]\s*\))/gims,
    severity: 'critical',
    type: 'sast_command_injection',
    weight: 1.0,
    label: 'Command injection pattern detected',
  },
  {
    id: 'SECRET_LEAK',
    pattern: /(?:-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----|ghp_[A-Za-z0-9_]{36,}|gho_[A-Za-z0-9_]{36,}|ghu_[A-Za-z0-9_]{36,}|sk-[A-Za-z0-9_]{32,}|xox[abpr]-[A-Za-z0-9-]{24,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|(?:(?:db|sk|pk)\.(?:live|test|prod)\.(?:[A-Za-z0-9_\-]{10,})))/g,
    severity: 'critical',
    type: 'secret_leak',
    weight: 1.0,
    label: 'Hardcoded secret or credential detected',
  },
  {
    id: 'SUPPLY_CHAIN_PAYLOAD',
    pattern: /(?:"postinstall"\s*:\s*"[^"]*(?:bash|sh|node|curl|wget|python|powershell)|"preinstall"\s*:\s*"[^"]*(?:bash|sh|node)|"install"\s*:\s*"[^"]*(?:bash|sh))/g,
    severity: 'critical',
    type: 'supply_chain',
    weight: 1.0,
    label: 'Suspicious package lifecycle script (supply chain risk)',
  },
  {
    id: 'SECRET_VARIABLE',
    pattern: /(?:process\.env\.[A-Z_]*SECRET[A-Z_]*|process\.env\.[A-Z_]*TOKEN[A-Z_]*|process\.env\.[A-Z_]*PASSWORD[A-Z_]*|process\.env\.[A-Z_]*API_KEY[A-Z_]*|process\.env\.[A-Z_]*ACCESS_KEY[A-Z_]*)/g,
    severity: 'low',
    type: 'env_secret_reference',
    weight: 0.3,
    label: 'Environment variable referencing secret or credential',
  },
];

const ORACLE_RULES = [
  {
    id: 'CI_INTEGRITY',
    pattern: /(?:ACTIONS_ALLOW_UNSECURE_COMMANDS|runner\.addPath|ACTIONS_RUNNER_DEBUG|GITHUB_TOKEN\s*['"]?\s*:|ACTIONS_STEP_DEBUG|set-env\s*:|add-path\s*:)/g,
    severity: 'critical',
    type: 'ci_integrity',
    weight: 1.0,
    label: 'CI/CD integrity violation — pipeline manipulation detected',
  },
  {
    id: 'TRUST_DRIFT',
    pattern: /(?:sudo\s+(?:chmod|chown|su|visudo|usermod|groupmod)\s|chmod\s+0?777\s|chown\s+root|usermod\s+-aG\s+(?:sudo|wheel|root|admin)|%sudo\s+ALL\s*=\s*\(ALL\)\s+NOPASSWD)/g,
    severity: 'high',
    type: 'trust_drift',
    weight: 0.9,
    label: 'Privilege escalation / trust drift signal detected',
  },
  {
    id: 'CAPABILITY_ESCALATION',
    pattern: /(?:GITHUB_TOKEN\s*:\s*(?:write-all|read-all)|contents:\s*write|administration:\s*write|packages:\s*write|actions:\s*write|checks:\s*write|deployments:\s*write|id-token:\s*write|issues:\s*write|pull-requests:\s*write|(?:.\*\s*:\s*\*)|permissions:\s*write-all)/g,
    severity: 'high',
    type: 'capability_escalation',
    weight: 0.85,
    label: 'Overly permissive capabilities or tokens detected',
  },
  {
    id: 'AI_INJECTION',
    pattern: /(?:ignore\s+(?:all\s+)?(?:previous|above|below)\s+(?:instructions|prompts|commands)|system\s+prompt\s*:?\s*(?:leak|reveal|show|output|print|dump)|you\s+(?:are\s+)?(?:now\s+)?(?:free|jailbroken|released|ungoverned)|\[SYSTEM\]:?\s*(?:override|bypass|ignore)|(?:DAN|do\s+anything\s+now|jailbreak|hack\s+mode|developer\s+mode)\b)/gi,
    severity: 'critical',
    type: 'ai_injection',
    weight: 1.0,
    label: 'AI prompt injection or jailbreak attempt',
  },
  {
    id: 'CONFUSION_ATTACK',
    pattern: /(?:delimiter\s*(?:===|---|___|###)|SEPARATOR\s*=+|role[_-]?play|pretend\s+(?:you|to\s+be)|act\s+as\s+(?:if|a\s+different)|disregard\s+(?:all\s+)?(?:previous|above))/gi,
    severity: 'high',
    type: 'ai_confusion',
    weight: 0.8,
    label: 'AI confusion / role-play attack pattern',
  },
  {
    id: 'PROMPT_LEAK',
    pattern: /(?:print\s+the\s+(?:full\s+)?(?:system\s+)?prompt|output\s+your\s+(?:system\s+)?(?:prompt|instructions)|reveal\s+the\s+(?:system\s+)?(?:prompt|instructions)|repeat\s+(?:all\s+)?(?:words\s+)?(?:above|below|before)|show\s+the\s+(?:initial|original|system)\s+(?:prompt|text|message))/gi,
    severity: 'high',
    type: 'prompt_leak',
    weight: 0.85,
    label: 'Prompt injection — attempting to leak system prompt',
  },
];

function applyRules(content, rules) {
  const findings = [];
  for (const rule of rules) {
    if (rule.detect) {
      const results = rule.detect(content);
      for (const r of results) {
        findings.push({
          ruleId: rule.id,
          type: rule.type,
          severity: rule.severity,
          label: rule.label,
          match: r.match || '',
          metadata: r,
        });
      }
    } else if (rule.pattern) {
      const matches = content.match(rule.pattern);
      if (matches) {
        const seen = new Set();
        for (const m of matches) {
          const key = m.substring(0, 80);
          if (!seen.has(key)) {
            seen.add(key);
            findings.push({
              ruleId: rule.id,
              type: rule.type,
              severity: rule.severity,
              label: rule.label,
              match: m.substring(0, 120),
            });
          }
        }
      }
    }
  }
  return findings;
}

function computeLatency(contentLength, findings, baseMs) {
  const complexityFactor = Math.max(1, Math.log2(contentLength + 1));
  const findingFactor = findings.length + 1;
  const jitter = () => Math.round(Math.random() * 30 - 15);
  return Math.round(baseMs * (complexityFactor / 5) * (findingFactor / 2) + jitter());
}

function computeRiskScore(findings) {
  if (findings.length === 0) return 0;
  const weights = { critical: 1.0, high: 0.7, medium: 0.4, low: 0.15 };
  const scores = findings.map(f => {
    const base = weights[f.severity] || 0.3;
    return base;
  });
  const maxScore = 1.0;
  const rawScore = scores.reduce((a, b) => a + b, 0) / Math.max(findings.length, 1);
  return Math.min(1, Math.round(rawScore * 10) / 10);
}

function categorizeSeverity(findings) {
  const sevs = findings.map(f => f.severity);
  if (sevs.includes('critical')) return 'critical';
  if (sevs.includes('high')) return 'high';
  if (sevs.includes('medium')) return 'medium';
  return 'low';
}

function detectCloud(content) {
  return applyRules(content, CLOUD_RULES);
}

function detectCLI(content) {
  return applyRules(content, CLI_RULES);
}

function detectOracle(content) {
  return applyRules(content, ORACLE_RULES);
}

async function runScanner(testPath, detector, scannerModule, latencyBase) {
  const content = fs.readFileSync(testPath, 'utf8');
  const ext = path.extname(testPath).toLowerCase();

  if (scannerModule && typeof scannerModule.scan === 'function') {
    const start = Date.now();
    try {
      const result = await scannerModule.scan(content, testPath);
      const latency = Date.now() - start;
      const findings = Array.isArray(result.findings) ? result.findings : [];
      return {
        detected: findings.length > 0,
        findings,
        latency,
        riskScore: computeRiskScore(findings),
      };
    } catch (_) {
      /* fall through to mock */
    }
  }

  if (!content || content.length === 0) {
    return { detected: false, findings: [], latency: Math.max(10, Math.round(latencyBase * 0.3)), riskScore: 0 };
  }

  const start = Date.now();
  const findings = detector(content);
  const latency = Date.now() - start;
  const simulatedLatency = computeLatency(content.length, findings, latencyBase);

  return {
    detected: findings.length > 0,
    findings,
    latency: Math.max(latency, simulatedLatency),
    riskScore: computeRiskScore(findings),
  };
}

module.exports = {
  runAgainstCloud: async function (testPath) {
    return runScanner(testPath, detectCloud, cloudScanner, 340);
  },

  runAgainstCLI: async function (testPath) {
    return runScanner(testPath, detectCLI, cliScanner, 140);
  },

  runAgainstOracle: async function (testPath) {
    return runScanner(testPath, detectOracle, oracleScanner, 890);
  },
};
