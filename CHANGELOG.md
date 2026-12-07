# Changelog

**English** | [简体中文](./CHANGELOG_ZH.md)

All notable changes to **`rasen-fuukin`** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-12-07 — Python 3.15+ Baseline, Industrial FuzetsuSandbox, PM-Bench v2.0 & Full-Stack Wave 1–2 Hardening

Upgrades **`rasen-fuukin`** to a modern **Python `>= 3.15` zero-dependency (`dependencies = []`)** baseline, ships **Upgrade A** (industrial-grade isolated `FuzetsuSandbox`) and **Upgrade B** (**PM-Bench v2.0** 12-dimension real-engine adversarial suite with CLI score gating), and closes every concurrency, audit-anchor, and seal-integrity edge uncovered across Waves 1–2 (**`478` dual-mode tests passing with `-W error::ResourceWarning`**).

### Baseline & Tooling
- **Python 3.15+ Native Baseline (`pyproject.toml`, `.github/workflows/ci.yml`)**:
  - Upgraded `requires-python` to `>=3.15` and removed legacy compatibility shims while preserving zero third-party dependencies.

### Major Functional Upgrades (Upgrade A & Upgrade B)
- **Industrial `FuzetsuSandbox` Isolation & Telemetry (`rasen_fuukin/fuzetsu/sandbox.py`)**:
  - Added full-chain worker thread isolation, streaming byte-budget allowlist sanitization, per-target timeout circuit breaker, cooperative `threading.Event` cancellation, hardened clock/cancel lifecycle management, and structured `status()` telemetry.
- **`PM-Bench v2.0` 12-Dimension Adversarial Suite & CLI Gate (`rasen_fuukin/plugins/pm_bench.py`, `cli.py`)**:
  - Expanded `PM-Bench` with 6 real-engine adversarial dimensions alongside the 6 virtual-week dimensions (`rasen bench run --suite {v1,v2,all}`), added `--fail-below SCORE` CI gating, and polished Markdown scorecard output.

### Security, Audit-Chain & Seal Integrity (Waves 1–2 & Convergence)
- **Tamper-Evident Audit Chain, Windows Sidecar Resilience & Seal Anti-Laundering (`security/audit_chain.py`, `security/vault.py`, `cylinder/store.py`)**:
  - Enforced canonical audit hashing, post-commit external sidecar updates, audit-vault anchor preservation across overwrite imports, and Windows transient sidecar lag tolerance while keeping tampering strictly fail-closed.
  - Closed tampered-seal laundering paths, isolated corrupt rows cleanly, made vault locks reentrant and write-free on read paths, and blocked cross-origin credential redirects.
- **Loopback Server, Action Gate & Engine Lifecycle (`security/loopback_server.py`, `security/action_gate.py`, `core/kernel.py`, `engine.py`, `compiler/picker.py`)**:
  - Hardened `L0` target executable identity checks, eliminated loopback shutdown deadlocks, enforced reliable non-blocking `503` rejection under budget pressure, added atomic kernel plugin rollback, fixed `HTTPError` stream closure, prevented engine init hub leaks, and fixed `TorchPicker` Chinese relative-duration and completion edge cases.
- **Storage, Bridges & Zero `ResourceWarning` (`storage/`, `plugins/*`, `bridges/*`)**:
  - Added SQLite-backed `ProbeStateCache`, enforced pre-read I/O byte limits, capped inflight probes and `hybrid_matcher` PPR graph caches under locks, split whisper scoring out of write transactions, protected hot monologues on `EpochColdVault` restore, bounded `Shinobu` ingest queues, halted `Stdio MCP` on fatal framing desync, and moved `StarPanel` Tk actions to async execution.

## [0.6.0] - 2026-11-29 — Tri-System Cognitive Runtime Unification, Unicode v3 FTS & Adversarial Security Hardening

Breaks down the runtime isolation wall between **`rasen-fuukin`**, **`shinobu-core` (忍野忍)**, and **`reiji-maigo` (零时迷子)** while keeping **zero hard cross-dependencies (`dependencies = []`)** and a **100% locked `L0` Prompt KV Cache**, paired with Schema `v3` full-Unicode indexing, five-layer adversarial security hardening, and standalone bilingual flagship documentation (**`378/378` tests passing**).

### Tri-System Cognitive Runtime Unification (`Shinobu × Reiji-Maigo × Rasen-Fuukin`)
- **Zero-`L0`-Pollution Companion Whisper & Break-Seal Loop (`rasen_fuukin/bridges/shinobu.py`)**:
  - Interlocks directly with `Shinobu` `v1.3.0` (`before_turn` & `episode_archived` hooks): surfaces context-matched whispers strictly at the tail of live companion turns without mutating frozen `L0` system prefixes, avoids assistant-echo compilation loops, and dispatches throttled `rasen.break_seal` proactive notifications.
- **Live Bidirectional `Reiji-Maigo` Foresight & Resolution Spine (`rasen_fuukin/bridges/reiji.py`)**:
  - Auto-probes and syncs active foresight `MemoryCard` entries from `reiji-maigo` `v0.3.0`, filters revoked/superseded/expired cards identically across direct and fallback bridges, suppresses already-resolved nudges via `MemoryGuidedReviewer` (`MGR`), and writes enacted intention evidence back via `record_intention_resolved()`.

### Security & Zero-Trust Hardening
- **External Anti-Truncation Audit Anchor (`rasen_fuukin/security/audit_chain.py`, `engine.py`)**:
  - Anchored `AuditChainLedger` to a `0600` external `HMAC-SHA256` sidecar (`<db>.audit_anchor`) wired automatically through `SecretVault` on file-backed engines, detecting tail-truncation or row deletion with strict `anchor_mismatch` reporting and zero silent self-resigning.
- **Loopback Server Anti-Smuggling & Server-Authoritative Clock (`rasen_fuukin/security/loopback_server.py`)**:
  - Blocked duplicate `Host`, `Origin`, `Sec-Fetch-Site` (`403`), and `Content-Length` (`400`) headers via full header-list inspection, and enforced server-authoritative timestamps on `POST /v1/approvals` so client-supplied `now_epoch` payloads can never bypass proposal TTL expiry.
- **Deterministic Shell Gate & Symlink/Reparse Immunity (`rasen_fuukin/security/action_gate.py`, `plugins/probes.py`)**:
  - Hardened `ActionProposalGate` against `<` / `<(...)` / `>(...)` process substitution and input redirection, split destructive `rm` flag combinations, critical OS root paths, `NaN`/`Inf`/`bool` numeric edge cases, and retroactive `now_epoch < created_at` clock skew.
  - Hardened `fs_snapshot` and `sqlite_ro` probes to reject target and ancestor symlinks plus Windows NTFS junctions/reparse points (`0x400`) with `followlinks=False` traversal.

### Storage, Concurrency & State Integrity
- **Nested Transaction Recovery & Locked Importer Writes (`rasen_fuukin/storage/sqlite_pool.py`, `plugins/bootstrap_importer.py`)**:
  - Guaranteed automatic `ROLLBACK` / `ROLLBACK TO SAVEPOINT` when `COMMIT` or `RELEASE SAVEPOINT` raises, preventing dangling `in_transaction` connections on `RasenSQLiteHub`.
  - Routed `RasenBootstrapImporter` exclusively through `db_hub.transaction()` instead of raw `executescript()`, adding malformed `turn_ts` fallback normalization.
- **CAS-Guarded Epoch Archival & Cross-Process Thermal Cursor Locks (`plugins/epoch_vault.py`, `plugins/thermal_radar.py`)**:
  - Added status-and-timestamp `CAS` predicates to `EpochColdVault` hot-DB cleanup to prevent `TOCTOU` races against concurrent mutations, preserved `fire_count` / `last_fired_at` across `seal` and `restore`, and skipped active intentions during restore instead of `INSERT OR REPLACE` overwrites.
  - Protected `ThermalRadar` cursor persistence with an in-process lock + cross-process `.thermal_cursors.json.lock` + atomic `NamedTemporaryFile` replacement, advancing byte offsets strictly up to the last complete `\n` newline.
- **Evidence-Preserving Intention Resolution, Cooldown Gating & Daemon/Tray Safety (`engine.py`, `cylinder/store.py`, `daemon/runner.py`, `bridges/win_tray.py`, `compiler/picker.py`)**:
  - Preserved `evidence_note` updates when resolving `staged` intentions via `resolve_intention(..., allow_reopen=True)`, enforced cooldown checks on `repeatable` pins still in `watching` state, prevented `RasenDaemonRunner` from prematurely releasing locks or closing caller-owned bridges, guarded Win32 tray window-class registration against UAF/timeout leaks, and bounded `TorchPicker` relative-time arithmetic against overflow.

### Unicode v3 Retrieval, Bridges & Documentation
- **Schema `v3` Full-Unicode Mixed Tokenizer (`cylinder/matcher.py`, `storage/migrations.py`)**:
  - Upgraded `tokenize_mixed` with NFKD accent folding and full script coverage (Latin, Hangul, Hiragana/Katakana, Cyrillic, and CJK bigrams), paired with idempotent `_migrate_v3_rebuild_cylinder_fts` (`CURRENT_SCHEMA_VERSION = 3`).
- **Dual-Frame Stdio MCP Cap & Resilient Reiji Bridge (`bridges/mcp_stdio.py`, `bridges/reiji.py`)**:
  - Added a `16 MiB` `MAX_MESSAGE_BYTES` frame ceiling and wire-consistent `-32700` parse-error framing in `auto` mode on `RasenMCPServer`; unified inactive/expired foresight filtering and fallback exception safety in `ReijiCardBridge`.
- **Bilingual Flagship Documentation (`README.md`, `README_ZH.md`, `CHANGELOG.md`, `CHANGELOG_ZH.md`, `AGENTS.md`)**:
  - Split documentation into full standalone English (`README.md`) and Simplified Chinese (`README_ZH.md`) flagship guides with 3-second zero-trust audit verification, comparative architecture tables, and bilingual changelogs.

## [0.5.1] - 2026-11-28 — Initial Public Release (Pinned Intention Cylinder, Break-Seal VoI Gate & Full-Stack Microkernel)

> *" Silent upon the brass cylinder until the exact rotational moment arrives — zero broken L0 caches, zero noisy cron spam, and zero third-party dependencies."*

### Added
- **5-Core Zero-Dependency Prospective Microkernel (`rasen_fuukin/core/`, `storage/`, `cylinder/`, `fuzetsu/`, `gate/`, `compiler/`, `presence/`)**:
  - Fault-isolated `RasenKernel` (`HookBus`, 4 provider slots, `entry_points("rasen_fuukin.plugins")`) and single-connection `RasenSQLiteHub` WAL storage with `.pre_mig.bak` rollback-safe schema migrations.
  - `IntentionCylinder` (`TriggerPin` + `TypedIntention`), timeout-isolated read-only `FuzetsuSandbox`, `ThoughtReservoir` tail whisper pool with automatic `staged` enactment and repeatable cooldown re-arming, `VoICalibrationGate` multiplicative salience & `MemoryGuidedReviewer` deduplication, `FlowPresenceTracker`, and `TorchPicker` (`Vault -> Picker` auto-wiring).
- **Five Zero-Coupling Host Bridges (`rasen_fuukin/bridges/`)**:
  - Dual-frame (`NDJSON` + `Content-Length`) `Stdio MCP` server (`rasen mcp`), bidirectional `Reiji-Maigo` foresight sync & resolution writeback (`reiji.py`), zero-L0-pollution `Shinobu` companion whisper/alert bridge (`shinobu.py`), `StarPanel` desktop tab (`star_panel.py`), and silent Win32 break-seal tray controller (`win_tray.py`).
- **Eight Toggleable Built-In Plugins (`rasen_fuukin/plugins/`)**:
  - `builtin_probes`, `pm_bench` (6-dimension virtual-week prospective benchmark), `companion`, `roi_ledger` (7-decimal USD anti-`ProactivityTax` ledger), `epoch_vault` (bidirectional `SHA-256` cold vault), `thermal_radar` (`250s` KV cooling & `200K` cliff probe), `hybrid_matcher` (`PPR` + bilingual alias projection + `RRF`), and `bootstrap_importer` (`.agents/tasks/`, `.agents/checkpoints/`, and JSONL importer).
- **Proactive Autonomy Security Suite & 9-Matrix Multi-OS CI (`rasen_fuukin/security/`, `.github/workflows/ci.yml`)**:
  - `OriginTrustGuard`, `RunawayCircuitBreaker`, `AuditChainLedger`, `SecretVault` (`DPAPI`/`0600`), `IntentionSealStore`, `ActionProposalGate` (`L0/L1/L2`), and `RasenLoopbackServer`, verified across bare-kernel (`RASEN_FUUKIN_DISABLE_PLUGINS=1`) and full-plugin (`=0`) modes on Ubuntu, Windows, and macOS (Python `3.10`–`3.12`).
