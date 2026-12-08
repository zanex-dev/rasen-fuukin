<h1 align="center">Rasen-Fuukin (螺旋风琴) · v0.7.0</h1>

<p align="center">
  <a href="https://github.com/zanex-dev/rasen-fuukin/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/zanex-dev/rasen-fuukin/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="pyproject.toml"><img alt="Version 0.7.0" src="https://img.shields.io/badge/Version-0.7.0-38bdf8?style=flat-square" /></a>
  <a href="LICENSE"><img alt="License: PolyForm Noncommercial 1.0.0" src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-e11d48?style=flat-square" /></a>
  <a href="pyproject.toml"><img alt="Python 3.15+ (0 deps)" src="https://img.shields.io/badge/Python-3.15%2B%20(0%20deps)-3776AB?style=flat-square&logo=python&logoColor=white" /></a>
  <img alt="100% L0 KV Cache Locked" src="https://img.shields.io/badge/L0%20KV%20Cache-100%25%20Locked-d97706?style=flat-square" />
  <img alt="Stdio / 127.0.0.1 Only" src="https://img.shields.io/badge/Network-stdio%20%2F%20127.0.0.1%20only-059669?style=flat-square" />
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> · <a href="README_ZH.md"><strong>简体中文</strong></a> · <a href="PROTOCOL.md">Protocol Spec</a> (<a href="PROTOCOL_ZH.md">中文协议</a>) · <a href="AGENTS.md">Architecture &amp; Agent Map</a> · <a href="CHANGELOG.md">Changelog</a>
</p>

**Rasen-Fuukin (螺旋风琴)** lets your AI assistant **remember the conditions and follow-ups you mention** — staying completely quiet in the background and gently reminding you only when the moment is right and you aren't deep in focus, **without spam popups or burning tokens on constant polling**.

- **Condition-Aware Reminders, Not Dumb Alarms**: Say *"remind me to check the config once tests turn green"* and it won't disappear when you switch chat windows; if you already finished it yourself, it cancels itself so stale alerts never nag you.
- **Reads the Room & Protects Your Focus**: When you're in deep focus, it holds back instead of interrupting — tucking the reminder away to mention naturally next time that topic comes up, without busting your prompt cache or wasting flagship model tokens.
- **Zero Dependencies & Strictly Read-Only Background Checks**: Runs purely on Python's built-in standard library with no external services required; background checks never edit your files or run risky commands behind your back.
- **Quick Start**: Jump straight to [60-Second Quick Start](#quick-start) below to install locally and plug it into Antigravity, Claude Code, or Cursor.

> **⚠️ Early Prototype & Usage Boundaries**:
> 1. **Generation-1 Prototype (`v0.7.0`)**: Condition tracking, quiet background checks, and low-interruption reminders all work end-to-end, but this is still an **early first-generation prototype** — expect substantial iteration and refactoring from real daily workloads.
> 2. **Best Fit & Multi-Window Noise Limit**: Built for an asynchronous personal-assistant cadence, **not for giant, dump-everything long-context workflows**. In particular, it **cannot yet solve the heavy process noise when multiple chat and execution windows run in parallel inside the same workspace** — today's interruption timing judgment and history deduplication can only reduce popups downstream, not wash away multi-window noise at the source. Upstream filtering is reserved for a separate future **V2 Filter / Denoiser** module.
> 3. For the exact technical boundaries and reserved extension slots, see Section 2 of [`PROTOCOL.md`](PROTOCOL.md).

> 💡 **Reading Tip**: Everything above the divider is written in plain language so you can quickly see what this does and how to try it. Below the divider are deeper architecture, protocol, and security details. If any term or mechanism feels unfamiliar, just ask your AI assistant to explain it in plain English. If you are an **AI coding agent or system integrator**, jump straight to [AGENTS.md](AGENTS.md) and [PROTOCOL.md](PROTOCOL.md).

---

> **Technical Profile (`v0.7.0`)**: Zero-Dependency Prospective Intention & Attention-Economics Microkernel in Pure Python 3.15+ Stdlib — Pinned Intention Cylinder, Read-Only Fuzetsu Sandbox, Multiplicative Break-Seal VoI Gate, 100% Locked L0 Prefix Whisper Reservoir, and 7-Decimal Anti-ProactivityTax Ledger.

## 🔒 Zero-Trust Security Self-Verification (Audit in 3 Seconds)

Proactive agent daemons are an unforgiving attack surface: an untrusted tool output that plants a high-urgency reminder, or an unbounded background loop that mutates files unsupervised, turns helpfulness into a local backdoor. `rasen-fuukin` enforces hard cryptographic and physical boundaries from line one:

1. **Zero Third-Party Dependencies (`dependencies = []`)**: The microkernel, single-connection SQLite WAL + Unicode/CJK `FTS5` cylinder, `Personalized PageRank` co-occurrence engine, encrypted vault, and dual-frame `Stdio MCP` server run **100% on the Python `>= 3.15` standard library** (plus native Win32 `ctypes` on Windows) — zero external `pip` supply-chain risk.
2. **Zero Unprompted External Egress (`Stdio` / `127.0.0.1` Only)**:
   - `rasen mcp` communicates strictly over local `stdin/stdout` pipes (`16 MiB` frame cap, `stderr`-only diagnostics, zero open ports);
   - `rasen serve` hard-binds `127.0.0.1` / `::1` (`SO_EXCLUSIVEADDRUSE` on Windows), rejects duplicate `Host` / `Origin` / `Sec-Fetch-Site` / `Content-Length` headers, enforces bounded anti-replay request nonces, and evaluates proposal TTLs strictly against the server-authoritative clock;
   - Outbound LLM calls occur **only** when you explicitly configure `flash_endpoint` in `SecretVault` or mount an external `compiler_runner` provider.
3. **Five-Layer Proactive Autonomy Armor (`rasen_fuukin/security/` & `fuzetsu/`)**:
   - **L1 Origin Trust & Ingress Sanitizer (`guard.py`)**: Scrubs bearer tokens, PEM blocks, and API keys; enforces `ORIGIN_TRUST_LEVELS` (`user_verified` / `assistant` / `untrusted_external`), capping urgency (`UNTRUSTED_MAX_URGENCY`) and quarantining pins originating from untrusted external content;
   - **L2 Read-Only Fuzetsu Pre-Staging & Link Immunity (`fuzetsu/sandbox.py`, `plugins/probes.py`)**: Pre-evaluation probes run inside timeout-isolated read-only sandboxes that physically reject symlinks, Windows NTFS junctions/reparse points, and binary media assets;
   - **L3 Anchor-Pinned Hash-Chain Audit Ledger (`audit_chain.py`)**: Every state transition is appended to a `SHA-256` hash chain backed by an external `0600` `HMAC-SHA256` anchor sidecar (`<db>.audit_anchor`), defeating tail-truncation and self-resigning tampering;
   - **L4 Row-Level HMAC Seals & Encrypted Vault (`vault.py`)**: Credentials rest inside Win32 `DPAPI` or POSIX `0600` storage; every `TypedIntention` carries a row-level `HMAC-SHA256` seal, and portable exports enforce streaming anti-bomb `ZIP_STORED` verification;
   - **L5 `L0/L1/L2` Action Gate & Thundering-Herd Breaker (`action_gate.py`, `guard.py`)**: Classifies proposed commands deterministically (blocking `<(...)` process substitution, split destructive flags, root system paths, and `NaN/Inf` timeout bypasses) alongside `RunawayCircuitBreaker` budget caps.
4. **3-Second Source Audit Command**:

```powershell
# PowerShell — inspect every network, subprocess, socket, and bind-address call across the package:
Get-ChildItem .\rasen_fuukin -Recurse -Filter *.py | Select-String -Pattern "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True"
```

```bash
# Linux / macOS
grep -rnE "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True" ./rasen_fuukin
```

---

## ✨ Design Philosophy: Escaping Passive Amnesia & Noisy Cron

Named after the **Rasen-Fuukin** (**螺旋风琴**, *Spiral Organ*) — the mechanical pinned-cylinder instrument whose brass pins lie silent until the exact rotational moment arrives — `rasen-fuukin` solves the two failure modes of prospective agent cognition (*remembering to act in the future*):

- **Trap 1: Passive RAG Amnesia** — Retrospective memory stores only answer when explicitly queried. Commitments like *"remind me to audit voice-cloning configs once CI turns green"* or unfinished `.agents/tasks/` items silently evaporate the moment you switch chat windows.
- **Trap 2: Context-Blind Cron Spam & Proactivity Tax** — Naive timers and heartbeat loops fire mid-flow regardless of user focus, inject dynamic reminder blocks into system prompts (**shattering your `L0` Prompt KV Cache on every turn**), and burn far more flagship tokens polling than the reminder is worth.

**Rasen-Fuukin takes a third path**: compile future commitments into declarative **`TriggerPin`** entries on a shared SQLite WAL cylinder, stage read-only evidence quietly in **`FuzetsuSandbox`**, and gate every potential interruption through **Multiplicative Salience**, **Net Value of Information (VoI)**, and **tail-mounted whisper surfacing**:

| Dimension | Passive Chat / Retrospective RAG | Cron Timers / Heartbeat Loops | **Rasen-Fuukin (螺旋风琴)** |
|---|---|---|---|
| **Runtime Dependencies** | Often tied to external vector stacks | Daemon scripts + webhook plumbing | **`dependencies = []` (100% Python Stdlib)** |
| **Storage & Concurrency** | Ephemeral context or multi-service DB | Ad-hoc state files, race-prone | **Shared `RasenSQLiteHub` WAL + Savepoints + `v3` Unicode FTS5** |
| **L0 Prefix KV Cache** | — | ❌ Broken by dynamic top-of-prompt alerts | **✅ `100%` Locked L0 Prefix (tail-only whisper injection)** |
| **Trigger Semantics** | ❌ Waits for human to remember & ask | ⚠️ Rigid wall-clock schedules only | **✅ `time_window` + `state_delta` + `event_cue` + `cancel_cues`** |
| **Flow & Attention Respect** | Silent forever | ❌ Interrupts deep focus indiscriminately | **✅ Physical Flow Sensor + 4-Way VoI Gate + Daily Budget** |
| **Lifecycle Hygiene** | Stale todos linger indefinitely | Repeated nag alerts until manually killed | **✅ Auto `self_cancel`, `MGR` Card Dedup & Cooldown Re-Arming** |
| **Compute Economics** | Untracked | Negative ROI polling loops | **✅ `7`-Decimal Anti-`ProactivityTax` USD Ledger** |

### 🧪 Candid Author's Note: Deterministic Core First & Exploratory Scope

1. **Zero Mandatory LLM Polling or Dense Vectors in the Core**:
   - Evaluating whether a pin is due, whether a file/git/loopback state changed, or whether a whisper matches your current topic runs **100% deterministically on zero-token local logic** (`FTS5` Unicode/CJK-Bigram lexical matching + stdlib `Personalized PageRank` co-occurrence diffusion + bilingual synonym projection + `RRF`).
   - An LLM (`TorchPicker`) is invoked **only** if you opt into natural-language turn compilation via `SecretVault` (`flash_endpoint`) or an external `compiler_runner` plugin — and even then under a `SHA-256` byte-locked `L0` prompt (`PICKER_L0_SHA256`).
2. **Clean Extension Slots Over Premature Bloat**:
   - Rather than hardcoding heavy embeddings or platform-specific notifiers into the base package, `RasenKernel` exposes four strict provider slots (`matcher`, `stager`, `compiler_runner`, `card_bridge`) plus `entry_points("rasen_fuukin.plugins")`. Treat `v0.7.0` as our active Generation-1 prospective microkernel — lean, auditable, and built to evolve from real daily telemetry.
3. **Multi-Window Concurrency Noise Boundary (V2 `Filter / Denoiser` Slot)**:
   - Generation 1 is designed around asynchronous personal-assistant cadence. Under **multi-window parallel execution inside the same workspace**, interleaved intermediate states and rapid turn streams produce heavy upstream trigger noise; downstream VoI gating and MGR deduplication can throttle interruptions, but cannot eliminate noise at the source. Upstream filtering is therefore reserved in [`PROTOCOL.md`](PROTOCOL.md) for a decoupled **V2 `Filter / Denoiser`** stage rather than hardcoded into the kernel.

---

## 🧭 Architecture & Multiplicative Break-Seal Model

### 1. Five Core Subsystems, Five Bridges & Eight Optional Plugins

1. **Shared Storage & Microkernel (`core/`, `storage/`)**: Fault-isolated `RasenKernel` (`HookBus` + atomic plugin rollback) backed by `RasenSQLiteHub` — a single WAL connection serialized via `threading.RLock` and nested `SAVEPOINT` transactions across all 7 stateful subsystems, with `.pre_mig.bak` rollback-protected migrations (`CURRENT_SCHEMA_VERSION = 3`).
2. **Pinned Intention Cylinder (`cylinder/`)**: Stores immutable `TypedIntention` + `TriggerPin` records across 5 locked domains (`proj` / `infra` / `research` / `companion` / `life`), tracking `fire_count`, `last_fired_at`, repeatable cooldowns, and NFKD-normalized Unicode/CJK-Bigram `FTS5` indices.
3. **Fuzetsu Read-Only Pre-Staging & Whisper Reservoir (`fuzetsu/`)**: `FuzetsuSandbox` executes timeout-bounded read-only probes (`ProbeStateCache` delta detection) to assemble grounded `StagedBriefing` facts; `ThoughtReservoir` holds deferred `WhisperThought` items until relevant conversational context appears, automatically enacting one-shot intentions (`whisper_surfaced`) or re-arming `repeatable` pins once consumed.
4. **Attention-Economics VoI Gate & MGR Deduplication (`gate/`, `presence/`)**: `FlowPresenceTracker` samples OS idle/activity cadence (zero keystroke or window-title capture) while `MemoryGuidedReviewer` (`MGR`) suppresses redundant nudges already resolved in external memory cards.
5. **TorchPicker Compiler (`compiler/`)**: Dual-mode prospective compiler combining deterministic cue extraction (with assistant-echo loop prevention and auto-derived `cancel_cues`) and optional `Vault → TorchPicker` LLM compilation.

```mermaid
flowchart TB
    subgraph Bridges["5 Zero-Coupling Host Bridges (rasen_fuukin/bridges)"]
        MCP["Dual-Frame Stdio MCP (rasen mcp)"]
        ReijiB["Bidirectional Reiji-Maigo Card Bridge (reiji.py)"]
        ShinobuB["Companion Host Bridge (shinobu.py Tail Whispers & Alerts)"]
        PanelB["Desktop Star-Panel Tab Bridge (star_panel.py)"]
        TrayB["Win32 Silent Break-Seal Tray (win_tray.py)"]
    end

    subgraph Security["5-Layer Proactive Autonomy Armor (rasen_fuukin/security)"]
        Guard["OriginTrustGuard & Ingress Sanitizer"]
        Audit["SHA-256 AuditChain + External .audit_anchor HMAC"]
        Vault["DPAPI/0600 SecretVault & Row-Level HMAC Seals"]
        ActGate["L0/L1/L2 ActionProposalGate & Loopback Guard"]
    end

    subgraph Core["5-Core Microkernel & Shared RasenSQLiteHub (WAL + Savepoints)"]
        Picker["TorchPicker Compiler & Self-Cancel Scanner"]
        Cyl["IntentionCylinder (TriggerPin + Unicode v3 FTS5)"]
        Fuzetsu["FuzetsuSandbox (Read-Only Delta Probes)"]
        Gate["VoICalibrationGate + FlowPresence + MGR Dedup"]
        Res["ThoughtReservoir (Tail Whisper Pool & Auto Re-Arm)"]
    end

    subgraph Plugins["8 Toggleable Built-In Plugins (RASEN_FUUKIN_DISABLE_PLUGINS=0)"]
        P1["builtin_probes · pm_bench · companion · roi_ledger"]
        P2["epoch_vault · thermal_radar · hybrid_matcher · bootstrap_importer"]
    end

    MCP --> Guard
    ShinobuB <--> Res
    ReijiB <--> Cyl
    PanelB --> ActGate

    Guard --> Picker
    Picker --> Cyl
    Cyl --> Fuzetsu
    Fuzetsu --> Gate
    Gate -->|"break_seal"| TrayB
    Gate -->|"break_seal"| ShinobuB
    Gate -->|"whisper_pool"| Res
    Gate -->|"self_cancel / hold_silent"| Cyl
    Res -->|"consumed -> enact / re-arm"| Cyl

    Cyl --- Vault
    Gate --- Audit
    Core -.-> P1
    Core -.-> P2
```

### 2. Multiplicative Salience & Break-Seal VoI Equations

Additive scoring fails in practice because a high base priority can still spam you during deep focus or completely off-topic work. `VoICalibrationGate` couples **Multiplicative Salience** with **Net Value of Information**:

$$S_{\text{eff}} = S_{\text{base}} \times U_{\text{urgency}} \times R_{\text{context}} \times D_{\text{focus}}$$

$$\text{NetVOI} = V_{\text{briefing}} \cdot S_{\text{eff}} - C_{\text{interrupt}}(\text{user\_state}) - \tau_{\text{domain}}$$

| Gate Outcome | Trigger Condition | Microkernel Action |
|---|---|---|
| **`break_seal`** | `NetVOI > 0`, passes `MGR` dedup, and daily budget + circuit breaker permit | Transitions pin to `staged`, deducts budget, logs 7-decimal ROI savings, and dispatches briefing to tray/host |
| **`whisper_pool`** | Positive briefing value, but user is in `deep_flow` or interruption cost/budget is tight | Queues `WhisperThought` in reservoir for zero-L0-pollution tail surfacing on next matching topic; auto-enacts or re-arms when consumed |
| **`hold_silent`** | Insufficient state delta or premature timing | Keeps pin in `watching` state with zero interruption budget spent |
| **`self_cancel`** | Probe or turn confirms goal completion / `cancel_cues` match | Transitions intention to `self_cancelled`, logs avoided-interruption ROI credit, and prevents zombie reminders |

---

<a id="quick-start"></a>

## 🚀 60-Second Quick Start

### 1. Install & Inspect Pulse Banner (Zero External Dependencies)

Requires **Python 3.15+** with zero third-party packages:

```bash
git clone https://github.com/zanex-dev/rasen-fuukin.git
cd rasen-fuukin
pip install -e . --no-deps
```

Inspect engine health, SQLite schema state, loaded plugins, 7-decimal ROI ledger, cold epoch vault, and 250s thermal radar (defaults to `~/.rasen_fuukin`, overridable via `RASEN_FUUKIN_HOME`):

```bash
rasen status
rasen presence
rasen migrate --status
```

### 2. Native `rasen mcp` for AI IDEs & Agents (Antigravity · Claude Code · Cursor)

`rasen mcp` auto-detects both `NDJSON` and `Content-Length` framing over `stdio`, exposing 5 tail-mounted prospective tools by default (`rasen_commit_intent`, `rasen_whisper_surface`, `rasen_idle_tick`, `rasen_resolve_intent`, `rasen_pulse`; pass `--include-v2` to also expose `rasen_ingest_turn` and `rasen_verify_audit`) while keeping your `L0` system prompt prefix 100% untouched.

Render or non-destructively install the exact MCP config entry:

```bash
rasen companion mcp-config
```

```json
{
  "mcpServers": {
    "rasen-fuukin": {
      "command": "rasen",
      "args": ["mcp", "--include-v2"],
      "env": {
        "RASEN_FUUKIN_HOME": "~/.rasen_fuukin"
      }
    }
  }
}
```

### 3. Cold-Start Workspace Import, Pinning & `PM-Bench` Verification

```bash
# Idempotently import unfinished .agents/tasks, .agents/checkpoints, or session JSONL logs
rasen import
rasen import tasks ./.agents/tasks --domain proj

# Commit a declarative intention pin, run a Fuzetsu + VoI tick, and surface context whispers
rasen pin --domain infra --title "Verify TTS deployment" --scope "Audit upstream config after regression green" --tag tts
rasen tick --user-state auto
rasen whisper "reviewing voice cloning service deployment"

# Run the deterministic 6-dimension virtual-week prospective benchmark (100/100 target)
rasen bench run --markdown
```

### 4. Python `RasenEngine` API

```python
from rasen_fuukin import RasenEngine

with RasenEngine(home="./.rasen_home", max_daily_budget=5) as engine:
    # 1. Capture prospective turn (auto-wires Vault -> TorchPicker if flash_endpoint is configured)
    engine.ingest_turn("Remind me to audit voice-cloning configs once indextts CI turns green.")

    # 2. Run a silent Fuzetsu + VoI evaluation tick (auto-logs 7-decimal ROI savings)
    tick_report = engine.idle_tick(user_state="auto")

    # 3. Surface matching whispers in tail context (HybridRasenMatcher bridges colloquial aliases via PPR + RRF)
    whispers = engine.whisper_for_context("checking speech synthesis deployment", top_k=3)

    # 4. Re-arm repeatable pins after cooldown & verify cryptographic integrity
    engine.rearm_repeatable_staged()
    assert engine.verify_audit()["ok"] and engine.verify_seals()["ok"]
    print(engine.render_pulse_banner())
```

---

## 🛠️ CLI (20 Commands), Plugins (8) & Environment Matrix

### Core Microkernel Commands (12)

| Command | Purpose | Common Subcommands / Flags |
|---|---|---|
| `rasen status` | Industrial pulse banner, intention counts, schema & budget summary | `rasen status --json` |
| `rasen pin` | Commit or update a typed `TriggerPin` intention | `--domain` `--title` `--scope` `--kind` `--not-before` |
| `rasen ingest` | Sanitize turn, scan `cancel_cues`, compile via `TorchPicker` & audit | `--origin-trust` `--domain` `--no-compile` |
| `rasen tick` | Evaluate due pins in `FuzetsuSandbox` & route via `VoICalibrationGate` | `--user-state auto` `--sync-cards` |
| `rasen whisper` | Surface top-K context-matched whispers from `ThoughtReservoir` | `rasen whisper "<context>" --top-k 3 --no-consume` |
| `rasen feedback` | Self-calibrate per-domain interruption thresholds from user feedback | `--domain proj --kind helpful` |
| `rasen presence` | Sample zero-privacy OS idle/flow state (`idle` / `normal` / `deep_flow` / `dnd`) | `rasen presence --json` |
| `rasen audit` | Verify `SHA-256` hash chain and external `.audit_anchor` HMAC sidecar | `rasen audit verify` |
| `rasen vault` | Manage `DPAPI`/`0600` secrets, row HMAC seals & anti-bomb bundles | `set-secret` / `list-keys` / `verify-seals` / `export` / `import` |
| `rasen approvals` | Propose, inspect, approve, or reject `L0/L1/L2` action proposals | `list` / `propose` / `approve` / `reject` |
| `rasen serve` | Start exclusive `127.0.0.1` HTTP approval/event server (& optional tray) | `--port 8765 --tray` |
| `rasen mcp` | Launch dual-frame (`NDJSON` + `Content-Length`) Stdio MCP server | `--framing auto --include-v2` |
| `rasen daemon` | Single-instance lock-guarded zero-token background scheduler | `run-once` / `start --interval 15` |
| `rasen migrate` | Inspect or run rollback-safe SQLite `PRAGMA user_version` migrations | `rasen migrate --status` |

### Built-In Self-Bootstrapping Plugins (8 · Individually Toggleable)

| Plugin | CLI / Slot | Capability |
|---|---|---|
| `builtin_probes` | `stager` provider | Read-only delta probes (`git`, filesystem snapshot, process, loopback health) with symlink immunity & `ProbeStateCache` |
| `pm_bench` | `rasen bench` | 6-dimensional virtual-week adversarial benchmark (`cue_wakeup`, `self_cancel_anti_zombie`, `deep_flow_whisper_deferral`, `mgr_card_dedup`, `budget_exhaustion_guard`, `feedback_calibration`) |
| `companion` | `rasen companion` | Cross-process locked, `.corrupt.bak`-safe reversible MCP config installer (`mcp-config` / `status` / `install` / `uninstall`) |
| `roi_ledger` | `rasen roi` | 7-decimal USD anti-`ProactivityTax` compute & attention ledger (`status` / `record` / `set-pricing`) |
| `epoch_vault` | `rasen epoch` | Append-only bidirectional `SHA-256` cold vault with CAS-guarded archival & conflict-safe restore (`scan` / `seal` / `verify` / `restore`) |
| `thermal_radar` | `rasen radar` | Win32 shared-read tail probe tracking `250s` KV cache cooling windows & `180K/200K` context cliffs (`probe` / `sync`) |
| `hybrid_matcher` | `matcher` provider | Pure-stdlib `Personalized PageRank` co-occurrence diffusion + bilingual colloquial alias projection + `RRF` fusion |
| `bootstrap_importer` | `rasen import` | `SHA-256`-deduplicated cold-start importer for `.agents/tasks/`, `.agents/checkpoints/`, and `transcript.jsonl` |

### Environment Variables & Bare-Kernel Switches

| Variable | Default | Description |
|---|---|---|
| `RASEN_FUUKIN_HOME` | `~/.rasen_fuukin` | Root runtime directory for `rasen.db`, external audit anchor & vault |
| `RASEN_FUUKIN_DISABLE_PLUGINS` | `0` | Set `1` / `true` to run in **pure zero-plugin bare-kernel mode** |
| `RASEN_FUUKIN_DISABLED_PLUGINS` | *(empty)* | Comma/semicolon-separated plugin opt-out list (e.g. `roi_ledger,thermal_radar`) |
| `RASEN_FUUKIN_EPOCH_VAULT_DIR` | `<HOME>/epoch_vault` | Custom directory override for `EpochColdVault` |

---

## 🔗 `zanex-dev` 6-Microkernel Ecosystem

All 6 microkernels have **zero hard cross-dependencies** — run `rasen-fuukin` standalone in any MCP client, or interlock it as the right cognitive wing of the full stack:

- **[Reiji-Maigo (零时迷子)](https://github.com/zanex-dev/reiji-maigo)** — Left cognitive wing: zero-dependency two-tier working memory, bitemporal `MemoryCard` state machine & headless three-bee swarm
- **[Rasen-Fuukin (螺旋风琴)](https://github.com/zanex-dev/rasen-fuukin)** — Right cognitive wing: prospective intention cylinder, read-only `Fuzetsu` sandbox, VoI break-seal gate & whisper reservoir
- **[Shinobu (忍野忍)](https://github.com/zanex-dev/shinobu)** — Zero-dependency AI companion runtime (local desktop + 7×24 cloud-edge sync + 4-lock Telegram)
- **[Acerola-Orion (雅赛劳拉莉昂)](https://github.com/zanex-dev/acerola-orion)** — 7-decimal quota astrolabe, 250s KV cache warmth radar, privacy token ledger & immutable version vault
- **[Agent-Blindfold (刃下心)](https://github.com/zanex-dev/agent-blindfold)** — Physical `PreToolUse` media-privacy & anti-ban firewall for coding agents
- **[Kiss-Shot (铁血)](https://github.com/zanex-dev/kiss-shot)** — End-to-end `AES-256-GCM` encrypted inference bridge & ephemeral ciphertext dropbox over untrusted cloud GPUs

---

## 📜 License & Commercial Authorization

Except for MIT-exempt materials and third-party materials with their own notices, all other repository files use the [PolyForm Noncommercial License 1.0.0](LICENSE) (`PolyForm-Noncommercial-1.0.0`, Noncommercial Source-Available). Noncommercial use is permitted under its terms; uses outside its Permitted Purpose require prior written authorization from zanex-dev.

- **Free for Noncommercial Use**: Personal study, individual developer workflows, academic research, educational institutions, public research organizations, and non-profit charities.
- **Commercial Licensing Scope**: Authorization is required for uses of PolyForm NC materials outside its Permitted Purpose; MIT-exempt materials are excluded.

Public protocol specifications (`*PROTOCOL*.md`) are licensed under [MIT](https://spdx.org/licenses/MIT.html); retain the copyright and permission notice when copying or redistributing the specification, templates, or substantial portions thereof. Copyright (c) 2026 zanex-dev.

`Required Notice: Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev) | Source: https://github.com/zanex-dev/rasen-fuukin. Licensed under PolyForm Noncommercial License 1.0.0. For PolyForm Noncommercial License 1.0.0 materials only, uses outside its Permitted Purpose require prior written authorization from zanex-dev. MIT materials in Dual-License Scope are excluded.`

**Contributions**: Issues and discussions are welcome; without a prior written contributor license agreement granting `zanex-dev` commercial dual-licensing rights, external code pull requests are not merged and external copyrightable patches or contributions submitted via Issues, Discussions, or other channels are not incorporated (factual feedback may be independently re-implemented).
