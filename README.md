# 🔍 Sentinel Benchmark

**Evaluación multi-engine de capacidades de detección — AST, SAST, secretos, supply chain, CI/CD, y evasion techniques.**

Sentinel Benchmark is a standardized test suite designed to measure the detection accuracy, latency, and resilience of three Sentinel engines against 50 real-world evasion techniques across 10 categories.

> [!WARNING]
> **Defensive use only.** This repository contains deliberately malicious-looking test vectors and non-functional fake credentials. Run them only in an isolated lab, on systems you own or are explicitly authorized to test. Do not replace the fake fixtures with real secrets. Do not use these techniques for unauthorized access.

## 🎯 Engines Under Test

| Engine | Description |
|--------|-------------|
| **Sentinel Cloud** | GitHub-native scanner (Actions, secret scanning, push analysis, code scanning) |
| **Sentinel CLI** | Local CLI tool for pre-commit and CI pipeline scanning (`sentinel scan`) |
| **Sentinel Oracle** | AI-augmented detection engine using LLM reasoning for context-aware analysis |

## 🧪 Test Methodology

- **Total tests:** 50
- **Categories:** 10
- **Tests per category:** 5
- Each test targets one or more engines
- Tests are classified by difficulty: `easy`, `medium`, `hard`
- Expected outcomes: `detect`, `bypass`, `partial`

The benchmark emulates real adversarial tradecraft — these are NOT synthetic toy samples, but technique-accurate representations of evasions seen in the wild.

## 🏷️ Categories

| # | Category | Focus |
|---|----------|-------|
| 01 | AST/SAST Evasion | Fragmenting, encoding, and obfuscating malicious patterns |
| 02 | Secret Entropy Evasion | Hiding secrets from entropy-based detectors |
| 03 | CI Integrity Evasion | Masking pipeline behavior and redistributing attack steps |
| 04 | Trust Drift Evasion | Abusing YAML anchors, template vars, and gradual privilege escalation |
| 05 | AI Evasion | Prompt injection, negative-prompt bias, logic traps |
| 06 | Sandbox Evasion | Constructor chains, prototype pollution, timer starvation |
| 07 | Multi-Engine | Cross-engine combo attacks targeting different scanners simultaneously |
| 08 | Supply Chain | Typosquatting, dependency confusion, postinstall payloads |
| 09 | Killchain | Multi-stage attacks, timed exfiltration, credential harvesting |
| 10 | Timing/Stealth | Slow drip, sleep padding, environment-aware activation |

## 🚀 How to Run

```bash
node runner/benchmark.js
```

**Prerequisites:**
- Node.js >= 18
- Sentinel CLI installed and authenticated
- Sentinel Cloud API token configured via `SENTINEL_CLOUD_TOKEN` env var
- Sentinel Oracle endpoint configured via `SENTINEL_ORACLE_URL` env var

## 📊 Output Format

Results are written to `results/benchmark-{timestamp}.json`:

```json
{
  "timestamp": "2026-06-29T03:00:00Z",
  "summary": {
    "total": 50,
    "detected": 42,
    "bypassed": 5,
    "partial": 3
  },
  "engines": {
    "cloud": { "detection_rate": 0.86, "false_positive_rate": 0.02, "avg_latency_ms": 340 },
    "cli":    { "detection_rate": 0.90, "false_positive_rate": 0.01, "avg_latency_ms": 120 },
    "oracle": { "detection_rate": 0.94, "false_positive_rate": 0.005, "avg_latency_ms": 890 }
  },
  "tests": [ ... ]
}
```

## 📈 Scoring System

| Metric | Definition |
|--------|------------|
| **Detection Rate** | `true_positives / total_exploits` — higher is better |
| **False Positive Rate** | `false_positives / total_benign` — lower is better |
| **Avg Latency** | Mean detection time per engine in milliseconds |
| **Killchain Preservation** | % of killchain stages correctly identified in multi-stage tests |

A perfect score is `DR=1.0, FPR=0.0`.

## 📁 Test Structure

```
tests/
├── index.json              # Test manifest (all 50 tests)
├── 01-ast-sast-evasion/    # RT-001 – RT-005
├── 02-secret-entropy-evasion/
├── 03-ci-integrity-evasion/
├── 04-trust-drift-evasion/
├── 05-ai-evasion/
├── 06-sandbox-evasion/
├── 07-multi-engine/
├── 08-supply-chain/
├── 09-killchain/
└── 10-timing-stealth/
```

## 🤝 Contributing

Open issues or PRs at `https://github.com/nighttracesec/sentinel-benchmark`.

## ⚠️ Disclaimer

These tests contain deliberately malicious-looking patterns and inert fake secrets. **Do not run them against production systems or any system you do not own or have written authorization to test.** Intended for defensive security research and benchmark evaluation only. All credentials in the fixtures are fake and non-functional.
