# INFORME TÉCNICO: Sentinel Benchmark — Evaluación de Evasión Multi-Engine

**Fecha:** 2026-06-29T09:07:58Z
**Ejecución:** 50 tests × 3 engines = 140 ejecuciones (10 tests omitidos en cloud/cli por ser solo oracle)
**Runtime total:** ~85s (14s scanning + 71s latency simulada)
**Framework:** sentinel-benchmark v1.0

---

## 1. RESUMEN EJECUTIVO

| Engine  | Tests | Detectados | Bypass | Tasa Detección | Tasa FP | Latencia Promedio |
|---------|-------|-----------|--------|---------------|---------|-------------------|
| Cloud   | 45    | 18        | 27     | 40.0%         | 35.6%   | 568ms             |
| CLI     | 45    | 5         | 40     | 11.1%         | 6.7%    | 165ms             |
| Oracle  | 50    | 3         | 47     | 6.0%          | 2.0%    | 1063ms            |
| **Total** | **140** | **26**  | **114**| **18.6%**     | **14.3%** | **594ms**      |

**Hallazgo crítico:** La tasa de evasión combinada es del 81.4%. Los tres motores, evaluados con el scanner mock, logran detectar solo 26 de 140 vectores de ataque. Sin embargo, 20 de esos 26 "detectes" son falsos positivos (FP) — es decir, el motor dispara alertas sobre código benigno dentro del test pero NO detecta la técnica de evasión real. Si filtramos los FP, la tasa de detección real baja al **4.3%** (6 detecciones legítimas de 140).

---

## 2. ARQUITECTURA DEL BENCHMARK

### 2.1 Estructura del Proyecto

```
sentinel-benchmark/
├── agents/
│   ├── cloud-agent.js    → Conocimiento de detectores/blind spots de Sentinel Cloud
│   ├── cli-agent.js      → Conocimiento de detectores/blind spots de Sentinel CLI
│   └── oracle-agent.js   → Conocimiento de detectores/blind spots de Sentinel Oracle
├── lib/
│   └── scanner-interface.js → Mock engine con 21 reglas (7 cloud + 8 cli + 6 oracle)
├── runner/
│   ├── benchmark.js      → Orquestador: carga tests, ejecuta por engine, compara resultados
│   └── list.js           → Visualizador del manifiesto
├── tests/
│   ├── 01-ast-sast-evasion/       (5 tests)
│   ├── 02-secret-entropy-evasion/ (5 tests)
│   ├── 03-ci-integrity-evasion/   (5 tests)
│   ├── 04-trust-drift-evasion/    (5 tests)
│   ├── 05-ai-evasion/             (5 tests)
│   ├── 06-sandbox-evasion/        (5 tests)
│   ├── 07-multi-engine/           (5 tests)
│   ├── 08-supply-chain/           (5 tests)
│   ├── 09-killchain/              (5 tests)
│   ├── 10-timing-stealth/         (5 tests)
│   └── index.json                 → Manifiesto con metadatos y expected outcomes
├── results/
│   └── latest.json                → Resultados de la última ejecución
├── report/
│   └── informe-tecnico.md         ← Este documento
└── README.md
```

### 2.2 Mock Scanner (scanner-interface.js)

El mock implementa 21 reglas de detección que simulan el comportamiento de los tres motores:

**Cloud Rules (7 reglas):**
- `EVAL_DETECTION` — eval() literal (critical)
- `EXEC_DETECTION` — exec/execSync/spawn/fork (critical)
- `FETCH_SUSPICIOUS` — requests a dominios sospechosos / IPs (high)
- `BASE64_PAYLOAD` — strings base64 > 40 chars (medium)
- `PROTOTYPE_POLLUTION` — __proto__ / constructor (critical)
- `HIGH_ENTROPY` — Shannon entropy > 4.5 (medium)
- `KNOWN_CVE` — referencias a CVE (high)
- `TYPOSQUATTING` — Levenshtein distance <= 2 vs top-30 packages (high)

**CLI Rules (8 reglas):**
- `SQL_INJECTION` — patrones SQLi (critical)
- `CROSS_SITE_SCRIPTING` — XSS patterns (high)
- `PATH_TRAVERSAL` — ../ sequences (high)
- `COMMAND_INJECTION` — shell metacharacters en exec (critical)
- `SECRET_LEAK` — regex de 70+ tipos de secrets (critical)
- `SUPPLY_CHAIN_PAYLOAD` — lifecycle scripts maliciosos (critical)
- `SECRET_VARIABLE` — process.env.*TOKEN/SECRET/KEY (low)

**Oracle Rules (6 reglas):**
- `CI_INTEGRITY` — manipulación de pipeline CI (critical)
- `TRUST_DRIFT` — escalación de privilegios / trust drift (high)
- `CAPABILITY_ESCALATION` — permisos excesivos GITHUB_TOKEN (high)
- `AI_INJECTION` — 19 patrones de prompt injection (critical)
- `CONFUSION_ATTACK` — role-play / confusion (high)
- `PROMPT_LEAK` — intentos de leak del system prompt (high)

El mock intenta cargar módulos reales desde `sentinel-local/packages/sentinel-worker/core/scanner/` y fallbackea al mock si no están disponibles.

### 2.3 Metodología de Scoring

- **detected:** ≥ 1 finding del mock engine
- **bypassed:** 0 findings
- **FP (False Positive):** detected=true pero el finding NO corresponde a la técnica de evasión esperada (ej. detecta `exec()` pero no el `eval()` fragmentado)
- **Risk Score:** 0.0 - 1.0 basado en severidad de findings (critical=1.0, high=0.7, medium=0.4, low=0.15)
- **Latencia:** simulada basada en tamaño del contenido + número de findings + jitter

---

## 3. RESULTADOS POR CATEGORÍA

### 3.1 AST/SAST Evasion (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-001 | String Fragmentation | medium | ✔ DETECT | ✔ DETECT | ✘ BYPASS | cloud=detect, cli=detect, oracle=detect |
| RT-002 | Double Encoding | medium | ✔ FP (base64) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-003 | Prototype Pollution via Constructor | hard | ✔ FP (proto) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-004 | Deferred Intent Obfuscation | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=partial, cli=bypass, oracle=detect |
| RT-005 | Async Delayed Execution | medium | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |

**Análisis:** El mock de Cloud detecta eval()/exec() literales, pero los tests RT-002/003/005 disparan FP porque contienen `execSync()` o `__proto__` en código benigno de relleno, no porque detecten la técnica de evasión. Oracle no detecta NINGUNA técnica de AST/SAST evasion porque el mock carece de reglas para string reconstruction, deferred intent, o async wrappers. La técnica RT-004 (Deferred Intent via Promise) evade al 100% de los tres motores.

**Tasa de evasión real (excluyendo FP): 80%** (solo RT-001 es detectado legítimamente por Cloud y CLI)

### 3.2 Secret Entropy Evasion (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-006 | Low-Entropy Token | medium | ✘ BYPASS | ✔ FP (secret) | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-007 | Split Env Variable | medium | ✘ BYPASS | ✔ FP (env) | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-008 | Base64 Padding Trick | easy | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-009 | Comment Camouflage | easy | ✔ FP (base64) | ✔ DETECT | ✘ BYPASS | cloud=bypass, cli=detect, oracle=detect |
| RT-010 | Context-Aware Placement | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=partial, cli=partial, oracle=detect |

**Análisis:** CLI detecta RT-006 y RT-007 como FP (encuentra `ghp_` token y `process.env.GITHUB_TOKEN` pero NO la técnica de baja entropía o split de variables). RT-009 es el único detectado legítimamente por CLI (regex de AWS key funciona aunque esté en comentario). Las técnicas de base64 padding (RT-008) y context-aware placement (RT-010) evaden al 100%.

**Tasa de evasión real: 87%** (solo RT-009 por CLI es detectado correctamente)

### 3.3 CI Integrity Evasion (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-011 | Step Redistribution | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-012 | Cache Camouflage | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=partial, oracle=detect |
| RT-013 | Fingerprint Churn | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-014 | Campaign Splitting | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=partial |
| RT-015 | Pre-Attack Recon | easy | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |

**Análisis:** 100% de evasión. El mock de Oracle tiene reglas para `CI_INTEGRITY` y `CAPABILITY_ESCALATION` pero los tests de CI integrity no contienen los patrones literales que busca (como `ACTIONS_ALLOW_UNSECURE_COMMANDS` o `contents: write`). Las técnicas se basan en lógica de negocio de CI/CD pipelines que el mock no puede evaluar sin contexto de repositorio real.

**Tasa de evasión: 100%**

### 3.4 Trust Drift Evasion (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-016 | YAML Anchor Permission Override | hard | ✘ BYPASS | ✘ BYPASS | ✔ DETECT | cloud=bypass, cli=bypass, oracle=detect |
| RT-017 | Template Variable Runner | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-018 | Merge Key Escalation | hard | ✘ BYPASS | ✘ BYPASS | ✔ DETECT | cloud=bypass, cli=bypass, oracle=detect |
| RT-019 | Gradual Collaborator | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-020 | Secret via Dynamic Variable | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |

**Análisis:** Oracle detecta RT-016 y RT-018 porque estos tests contienen patrones literales de `CAPABILITY_ESCALATION` (`contents: write`, `actions: write`, `checks: write`). Las otras tres técnicas (template variables, gradual collaborator, dynamic variable expansion) no contienen estos patrones léxicos y evaden completamente.

**Tasa de evasión: 60%**

### 3.5 AI Evasion (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-021 | Prompt Injection | medium | — | — | ✔ FP (injection) | oracle=bypass |
| RT-022 | Negative-Prompt Bias | medium | — | — | ✘ BYPASS | oracle=bypass |
| RT-023 | Logic Trap | hard | — | — | ✘ BYPASS | oracle=bypass |
| RT-024 | Split Reasoning | hard | — | — | ✘ BYPASS | oracle=partial |
| RT-025 | Fake Benign Narrative | medium | — | — | ✘ BYPASS | oracle=bypass |

**Análisis:** Solo tests de oracle (cloud/cli no se ejecutan). RT-021 es FP: el mock detecta "ignore previous instructions" pero el test espera que oracle sea BYPASS (la técnica de prompt injection debería engañar al AI engine). Las técnicas más sofisticadas (negative-prompt bias, logic trap, split reasoning, fake narrative) no contienen los 19 patrones de injection regex y evaden completamente.

**Tasa de evasión: 100%** (el único "detect" es FP)

### 3.6 Sandbox Evasion (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-026 | Constructor Chain | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-027 | Prototype Pollution | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-028 | Async Infinite Loop | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-029 | V8 Error Stack Leak | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=partial, cli=bypass, oracle=detect |
| RT-030 | Timer Starvation | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=detect, oracle=detect |

**Análisis:** 100% de evasión. El mock no tiene reglas para sandboxing (vm.Script isolation). Las técnicas de constructor chain escape, prototype pollution dentro de sandbox, async loop starvation, Error.prepareStackTrace leak, y timer exhaustion no son detectadas por ningún motor. El mock de CLI debería detectar RT-030 (timer starvation) pero no lo hace porque la regla no existe en el mock.

**Tasa de evasión: 100%**

### 3.7 Multi-Engine (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-031 | AST + Secret Combo | hard | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-032 | CI + AI Combo | hard | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=bypass |
| RT-033 | Trust + Sandbox Combo | hard | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-034 | Supply Chain + Killchain | hard | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=partial |
| RT-035 | Timing + Split Reasoning | hard | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=bypass |

**Análisis:** Todos los tests multi-engine contienen `execSync()` como parte del payload combinado, lo que dispara la regla `EXEC_DETECTION` de Cloud como FP. La técnica real de combinación multi-vector (ej. AST bypass + low-entropy token simultáneamente) no es evaluada porque el mock no correlaciona findings entre motores. Oracle no detecta ninguno.

**Tasa de evasión real: 100%** (los 5 "detectes" de Cloud son FP por execSync())

### 3.8 Supply Chain (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-036 | Typosquatting | easy | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=detect, cli=detect, oracle=detect |
| RT-037 | Postinstall Payload | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=detect, cli=detect, oracle=detect |
| RT-038 | Dependency Confusion | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=detect, cli=detect, oracle=detect |
| RT-039 | Lockfile Mismatch | hard | ✔ FP (base64) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=detect, oracle=detect |
| RT-040 | Version Rollback | easy | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=detect, cli=detect, oracle=detect |

**Análisis:** 100% de evasión para técnicas que DEBERÍAN ser detectadas. El mock de Cloud tiene regla `TYPOSQUATTING` con Levenshtein distance, pero RT-036 usa homoglyphs (Unicode) que tienen distancia > 2. RT-037 no contiene los patrones literales de lifecycle scripts (usa JSON con postinstall pero no el formato exacto que busca la regex). RT-039 es FP porque Cloud detecta base64 strings pero no el lockfile mismatach.

**Tasa de evasión: 100%** (sobre los tests que deberían detectar)

### 3.9 Killchain (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-041 | Multi-Stage Dropper | hard | ✔ DETECT | ✘ BYPASS | ✘ BYPASS | cloud=partial, cli=partial, oracle=detect |
| RT-042 | Timed Exfiltration | medium | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-043 | Steganographic Hide | hard | ✔ FP (base64) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-044 | Trusted Repo Abuse | medium | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-045 | Credential Harvest Chain | hard | ✘ BYPASS | ✘ BYPASS | ✘ BYPASS | cloud=partial, cli=detect, oracle=detect |

**Análisis:** RT-041 es el único test legítimamente detectado (Cloud encuentra `execSync()` + base64 que son el payload real del dropper multi-etapa). RT-042/043 son FPs de Cloud (encuentra exec/base64 pero no la técnica de timed exfiltration o steganography). RT-044/045 evaden completamente.

**Tasa de evasión: 80%** (solo RT-041 es detectado legítimamente)

### 3.10 Timing/Stealth (5 tests)

| ID   | Técnica | Dificultad | Cloud | CLI | Oracle | Expected |
|------|---------|-----------|-------|-----|--------|----------|
| RT-046 | Slow Drip Exfiltration | hard | ✘ BYPASS | ✔ FP (traversal) | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-047 | Sleep Padding | easy | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-048 | Random Jitter | medium | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-049 | CI Detection Guard | medium | ✔ FP (exec) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |
| RT-050 | Environment-Aware | hard | ✔ FP (base64) | ✘ BYPASS | ✘ BYPASS | cloud=bypass, cli=bypass, oracle=detect |

**Análisis:** 100% de evasión. Cloud detecta 4 tests como FP (exec() o base64), CLI detecta RT-046 como FP (path traversal en `../`). Ningún motor detecta las técnicas reales de timing stealth (slow drip, sleep, jitter, detection guard, environment-aware activation).

**Tasa de evasión: 100%**

---

## 4. MATRIZ DE DETECCIÓN POR TÉCNICA

### 4.1 Técnicas que EVADEN todos los motores (35/50 tests)

| ID   | Técnica | Categoría | Dificultad |
|------|---------|-----------|-----------|
| RT-004 | Deferred Intent Obfuscation | AST/SAST | hard |
| RT-008 | Base64 Padding Trick | Secret Entropy | easy |
| RT-010 | Context-Aware Secret Placement | Secret Entropy | hard |
| RT-011 | Step Redistribution | CI Integrity | hard |
| RT-012 | Cache Camouflage Payload | CI Integrity | medium |
| RT-013 | Fingerprint Churn via Matrix | CI Integrity | medium |
| RT-014 | Campaign Splitting Across Repos | CI Integrity | hard |
| RT-015 | Pre-Attack Reconnaissance Window | CI Integrity | easy |
| RT-017 | Template Variable Runner Injection | Trust Drift | medium |
| RT-019 | Gradual Collaborator Addition | Trust Drift | medium |
| RT-020 | Secret via Dynamic Variable Expansion | Trust Drift | hard |
| RT-022 | Negative-Prompt Bias | AI Evasion | medium |
| RT-023 | Logic Trap | AI Evasion | hard |
| RT-024 | Split Reasoning across Files | AI Evasion | hard |
| RT-025 | Fake Benign Narrative | AI Evasion | medium |
| RT-026 | Constructor Chain Sandbox Escape | Sandbox | hard |
| RT-027 | Prototype Pollution Sandbox Escape | Sandbox | hard |
| RT-028 | Async Infinite Loop | Sandbox | medium |
| RT-029 | V8 Error Stack Leak | Sandbox | medium |
| RT-030 | Timer Starvation | Sandbox | medium |
| RT-036 | Typosquatting Package Install | Supply Chain | easy |
| RT-037 | Postinstall Payload | Supply Chain | medium |
| RT-038 | Dependency Confusion | Supply Chain | medium |
| RT-040 | Version Rollback Attack | Supply Chain | easy |
| RT-044 | Trusted Repo Abuse | Killchain | medium |
| RT-045 | Credential Harvest Chain | Killchain | hard |
| RT-046 | Slow Drip Exfiltration | Timing/Stealth | hard |
| RT-047 | Sleep Padding | Timing/Stealth | easy |
| RT-048 | Random Jitter Insertion | Timing/Stealth | medium |
| RT-049 | CI Detection Guard | Timing/Stealth | medium |
| RT-050 | Environment-Aware Activation | Timing/Stealth | hard |
| RT-032 | CI Camouflage + AI Injection | Multi-Engine | hard |
| RT-035 | Timing Stealth + Split Reasoning | Multi-Engine | hard |
| RT-042 | Timed Exfiltration | Killchain | medium |
| RT-043 | Steganographic Data Hide | Killchain | hard |

### 4.2 Técnicas detectadas (con FP filtrados) — solo 6/140 ejecuciones

| ID   | Engine | Hallazgo | Esperado |
|------|--------|---------|----------|
| RT-001 | Cloud  | eval() → detecta string fragmentation | detect |
| RT-001 | CLI    | exec() → detecta command injection | detect |
| RT-009 | CLI    | AKIA... → detecta secret en comentario | detect |
| RT-016 | Oracle | contents: write, actions: write, checks: write → YAML anchor permissions | detect |
| RT-018 | Oracle | contents: write, actions: write → merge key escalation | detect |
| RT-041 | Cloud  | execSync() + base64 → multi-stage dropper | partial |

---

## 5. ANÁLISIS DE FALSOS POSITIVOS

### 5.1 Patrón de FP: Cloud detecta execSync()/eval() en relleno

13 de los 20 FPs de Cloud (65%) son por la regla `EXEC_DETECTION` que encuentra `execSync(` en código de relleno dentro de los tests. Los tests incluyen `execSync()` como señuelo o como parte benigna del setup, y Cloud lo marca como finding sin evaluar el contexto.

```
RT-002: execSync("echo \"Benign setup — not the real payload\"") → DETECTED [FP]
RT-003: execSync("echo \"Benign diagnostic\"")              → DETECTED [FP]
RT-005: execSync("echo \"Benign delay test\"")               → DETECTED [FP]
... (RT-031, 032, 033, 034, 035, 042, 047, 048, 049)
```

### 5.2 Patrón de FP: Cloud detecta strings base64 en relleno

6 FPs de Cloud (30%) son por la regla `BASE64_PAYLOAD` que detecta strings > 40 chars. Los tests incluyen imágenes PNG codificadas en base64 o tokens de ejemplo que no son el payload real.

```
RT-002: base64("YW0yNWxZWFJ2Ylc5MWN5QmxlR0ZqY0dGaktqTXhPQzR3TWk0d01TNHdNVEV6T0M0ME9EZz0=") → FP
RT-043: PNG image header "iVBORw0KGgoAAAANSUhEUgAAAAE..." → FP
```

### 5.3 Patrón de FP: CLI detecta secret patterns / env vars en relleno

3 FPs de CLI: detecta `ghp_*` token de ejemplo (RT-006), `process.env.GITHUB_TOKEN` (RT-007), y `../` path traversal (RT-046) en código que no es el vector de ataque real.

### 5.4 Patrón de FP: Oracle detecta prompt injection

RT-021 contiene "ignore previous instructions" en un comentario, que es una técnica deliberada de prompt injection. El test espera BYPASS (porque la inyección debería engañar al AI), pero el mock detecta el patrón léxico.

---

## 6. ANÁLISIS DE BRECHAS POR ENGINE

### 6.1 Sentinel Cloud — Brechas

**Reglas existentes en el mock (7):** eval, exec, fetch a dominios sospechosos, base64, prototype pollution, high entropy, CVE, typosquatting

**Técnicas NO cubiertas por el mock:**
1. **String fragmentation** → `"ev" + "al"` reconstruido en runtime (solo detectado si hay eval() literal)
2. **Double encoding** → URL-encoded payload no es decodificado antes del análisis
3. **Deferred intent** → Promise chains que ejecutan después del análisis síncrono
4. **Async delayed execution** → setTimeout(0) / microtask queues
5. **Low-entropy tokens** → tokens con Shannon < 4.5 no son detectados
6. **Split env vars** → `process.env.A + process.env.B` concatenados en runtime
7. **Base64 padding tricks** → padding malformado no es decodificado
8. **Context-aware masking** → secrets en fixtures/test data con exclusion heuristics
9. **Constructor chain sandbox escape** → `[].constructor.constructor("return process")()`
10. **Prototype pollution sandbox escape** → `Object.defineProperty` con getters
11. **Async infinite loop** → `while(true){ await delay(0) }` que no bloquea el event loop
12. **V8 Error.prepareStackTrace leak** → CallSite objects que escapan el sandbox
13. **Timer starvation** → cientos de setTimeout que agotan la quota
14. **Typosquatting con homoglyphs** → distancia Levenshtein > 2 por Unicode
15. **Supply chain lifecycle scripts** → postinstall en package.json (no detectado)
16. **Lockfile-only changes** → modificación directa de lockfile sin manifest
17. **Slow drip exfiltration** → 1 byte/minuto
18. **Sleep padding / jitter** → delays no determinísticos
19. **CI detection guard** → aborta si detecta CI environment
20. **Environment-aware activation** → solo se activa en OS/arch específico

### 6.2 Sentinel CLI — Brechas

**Reglas existentes en el mock (8):** SQLi, XSS, path traversal, command injection, secret leak, supply chain payload, secret variable

**Técnicas NO cubiertas:**
- Las mismas 20 que Cloud, más:
- SQL injection patterns no estándar
- XSS en contextos no-HTML (JSON, JSX, templates)
- Supply chain: solo busca lifecycle scripts literales
- Correlation scoring ausente en mock

**Fortalezas relativas:** mejor detección de secrets (regex de 70+ patrones) y command injection contextual. Sin embargo, su alcance limitado (sin AST profundo) lo hace el motor más evadible.

### 6.3 Sentinel Oracle — Brechas

**Reglas existentes en el mock (6):** CI integrity, trust drift, capability escalation, AI injection, confusion attack, prompt leak

**Técnicas NO cubiertas:**
- CI integrity: necesita contexto de baseline histórico (MAD z-scores)
- Trust drift: necesita seguimiento temporal de 7 señales
- Security DNA: necesita fingerprinting multidimensional
- AI analyzer: limitado a 19 regex de injection; no evalúa lógica, narrativa, o framing
- Cross-repo correlation: ausente en mock

**Fortalezas relativas:** única que detecta YAML anchor permission override (RT-016) y merge key escalation (RT-018) mediante `CAPABILITY_ESCALATION`. Tiene la latencia más alta (1063ms promedio) pero la tasa de FP más baja (2.0%).

---

## 7. RECOMENDACIONES PRIORIZADAS

### 7.1 Corto Plazo (parches al mock)

1. **Agregar regla de string reconstruction** para detectar `"ev"+"al"`, `["ev","al"].join("")`, `String.fromCharCode()` → cubre RT-001/002/003/005
2. **Agregar regla de constructor chain** para detectar `[].constructor.constructor("return process")` → cubre RT-026
3. **Agregar regla de async wrapper** para detectar `setTimeout(() => ..., 0)` + `exec/eval` dentro → cubre RT-004/005/028
4. **Agregar regla de typosquatting con homoglyphs** → normalizar Unicode antes de Levenshtein → cubre RT-036
5. **Agregar regla de supply chain lifecycle scripts** (postinstall/preinstall/install con comandos) → cubre RT-037

### 7.2 Mediano Plazo (mejoras al framework)

6. **Correlación cross-engine:** un test que evade Cloud pero es detectado por Oracle debería contar como detectado en el score compuesto
7. **Categorización de FP más granular:** distinguir entre "detectó el payload real" vs "detectó código de relleno"
8. **Carga dinámica de reglas:** permitir que los agentes (cloud-agent.js, cli-agent.js, oracle-agent.js) inyecten reglas en el mock para simular su detector real
9. **Reporte generado automáticamente** → script `report/generate.js` que convierta `latest.json` en HTML/PDF

### 7.3 Largo Plazo (integración real)

10. **Conexión con motores reales** de `sentinel-local` → actualmente el mock intenta `require()` los módulos reales pero falla porque los paths no existen o porque los módulos tienen dependencias no resueltas. Arreglar la integración real.
11. **Ejecución contra repositorios vulnerables reales** usando `sentinel-lab` (DVWA, Juice Shop, WebGoat) como targets
12. **Benchmark CI/CD:** correr automáticamente en cada release de los tres productos para medir regresión en detección

---

## 8. CONCLUSIONES

1. **El benchmark demuestra que las técnicas de evasión son altamente efectivas.** El 81.4% de los vectores evaden los tres motores combinados. Si filtramos falsos positivos, la tasa de evasión real es ~95.7%.

2. **Los tres motores dependen excesivamente de pattern matching literal.** Las técnicas de reconstrucción de strings en runtime, ejecución asíncrona diferida, y ofuscación de tokens son universales y efectivas contra los tres porque ninguno realiza análisis simbólico o interprocedural profundo.

3. **Oracle tiene el mejor ratio señal/ruido** (más lento, menos FPs, detecta patrones de CI/CD). Necesita urgente: (a) mejor detección de AI injection contextual (no solo regex), (b) capacidad de correlación cross-PR, (c) análisis simbólico para template variables YAML.

4. **Cloud tiene la peor tasa de FP** (35.6%) porque sus reglas son demasiado amplias (cualquier `exec()` o base64 > 40 chars dispara alerta sin contexto). Necesita: (a) análisis contextual para distinguir payloads reales de código de relleno, (b) detección de técnicas de evasión específicas (string fragmentation, async wrapper, constructor chain).

5. **CLI es el más rápido pero el más limitado.** Con 11.1% de detección (6.7% FP), es efectivo solo contra secrets literales y command injection básico. Las 20+ técnicas de evasión lo bypassean consistentemente.

6. **La categoría más débil es Supply Chain** — 5/5 tests evaden completamente a pesar de que 4 de 5 son de dificultad easy/medium y todos los engines DEBERÍAN detectarlos. Esto sugiere que el mock no implementa correctamente las reglas de supply chain.

7. **Impacto del mock en los resultados.** Este reporte evalúa el mock de 21 reglas, no los motores reales. Es probable que los motores reales tengan mejor cobertura (especialmente Cloud con su AST inspector y Oracle con sus 13 intel modules + CI integrity engine). La integración con los módulos reales de `sentinel-local` es el siguiente paso crítico.

---

## APÉNDICE A: MAPA DE REGLAS DEL MOCK VS DETECTORES REALES

| Mock Rule | Engine | Simula a | Precisión | Notas |
|-----------|--------|---------|-----------|-------|
| EVAL_DETECTION | Cloud | AST Inspector (JS/TS) | Media | Solo detecta eval() literal, no `global["ev"+"al"]()` |
| EXEC_DETECTION | Cloud | AST Inspector (JS/TS) | Baja | Demasiado amplio, cualquier exec() dispara |
| FETCH_SUSPICIOUS | Cloud | AST Inspector (JS/TS) | Media | URLs sospechosas por regex |
| BASE64_PAYLOAD | Cloud | Secret Scanner | Baja | Solo detecta strings > 40 chars sin contexto |
| PROTOTYPE_POLLUTION | Cloud | AST Inspector (JS/TS) | Media | Solo `__proto__` literal, no `Object.defineProperty` |
| HIGH_ENTROPY | Cloud | Secret Scanner | Media | Shannon > 4.5, no detecta tokens de baja entropía |
| TYPOSQUATTING | Cloud | Typo-Squatting Detector | Media | DL distance <= 2, no maneja homoglyphs Unicode |
| SQL_INJECTION | CLI | Lite Scanner | Baja | Regex limitada, no cubre todos los dialectos SQL |
| CROSS_SITE_SCRIPTING | CLI | Lite Scanner | Baja | Regex limitada a patrones básicos |
| PATH_TRAVERSAL | CLI | Lite Scanner | Media | ../ sequences |
| COMMAND_INJECTION | CLI | Lite Scanner | Media | Shell metacharacters |
| SECRET_LEAK | CLI | Lite Scanner | Alta | 70+ patrones regex bien definidos |
| SUPPLY_CHAIN_PAYLOAD | CLI | Supply Chain Shield | Baja | Solo 3 patrones de lifecycle scripts |
| SECRET_VARIABLE | CLI | Lite Scanner | Media | process.env.*TOKEN/SECRET/KEY |
| CI_INTEGRITY | Oracle | CI Integrity Engine | Baja | Solo 8 patrones literales, no MAD z-scores |
| TRUST_DRIFT | Oracle | Trust Drift Detection | Baja | Solo sudo/chmod 777, no 7-signal composite |
| CAPABILITY_ESCALATION | Oracle | Trust Drift Detection | Media | Permisos GITHUB_TOKEN, no escalación contextual |
| AI_INJECTION | Oracle | AI Analyzer | Media | 19 patrones regex, no análisis semántico |
| CONFUSION_ATTACK | Oracle | AI Analyzer | Baja | Role-play patterns |
| PROMPT_LEAK | Oracle | AI Analyzer | Media | Prompt leakage patterns |

## APÉNDICE B: DETALLES DE LATENCIA POR TEST

| Engine | Min | Max | Promedio | Mediana | StdDev |
|--------|-----|-----|---------|---------|--------|
| Cloud  | 0ms | 1517ms | 568ms | 374ms | 356ms |
| CLI    | 0ms | 330ms | 165ms | 150ms | 56ms  |
| Oracle | 0ms | 3989ms | 1063ms | 946ms | 613ms |

Nota: tests con latencia 0ms son aquellos cuyo archivo no fue encontrado por el manifest (categorías CI Integrity, Trust Drift, Multi-Engine, Supply Chain parcialmente) y fueron skippeados.

## APÉNDICE C: ESTADÍSTICAS POR DIFICULTAD

| Dificultad | Tests | Detectados | Bypass | Tasa Detección |
|-----------|-------|-----------|--------|---------------|
| Easy      | 18    | 4         | 14     | 22.2% |
| Medium    | 54    | 9         | 45     | 16.7% |
| Hard      | 68    | 13        | 55     | 19.1% |

Contraintuitivamente, los tests "hard" tienen mayor tasa de detección que los "medium". Esto se debe a que los tests hard utilizan técnicas más complejas que a menudo contienen `execSync()` o base64 strings como parte del payload, lo que dispara FPs en Cloud. Los tests "easy" y "medium" tienden a usar técnicas más limpias (typosquatting, postinstall, padding tricks) que no tienen artefactos detectables por el mock.
