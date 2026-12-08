# Rasen-Fuukin (螺旋风琴) Protocol & Integration Specification (`v0.7.0`)

<p align="center">
  <strong>English</strong> · <a href="PROTOCOL_ZH.md">简体中文</a> · <a href="README.md">README</a> · <a href="AGENTS.md">Architecture Map</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="LICENSE">License</a>
</p>

> **Contract Baseline**: `rasen-fuukin` **`v0.7.0`** (`ENGINE_VERSION = "0.7.0"`) · **Author**: [`zanex-dev`](https://github.com/zanex-dev) · **Repo**: [`zanex-dev/rasen-fuukin`](https://github.com/zanex-dev/rasen-fuukin) · **Runtime**: Python `>=3.15` (`dependencies = []`, optional Win32 `ctypes`) · **CLI**: `rasen` (`rasen_fuukin.cli:main`)
> **License Boundary**: Public protocol specifications (`*PROTOCOL*.md`) are licensed under [MIT](https://spdx.org/licenses/MIT.html); retain the copyright and permission notice when copying or redistributing this specification, its templates, or substantial portions thereof. Except for this whitelist and third-party materials with their own notices, all other files remain under the **`PolyForm-Noncommercial-1.0.0`** Noncommercial Source-Available license ([`LICENSE`](LICENSE)); uses outside its Permitted Purpose require prior written authorization from zanex-dev.
> **MIT Notice**: Copyright (c) 2026 zanex-dev. Retain the copyright and permission notice when redistributing.

| Field | Contract Value (Source-Verified) |
|---|---|
| **Environment Switches** | `RASEN_FUUKIN_HOME` (default `~/.rasen_fuukin`), `RASEN_FUUKIN_DISABLE_PLUGINS` (`1`/`true`/`yes`/`on`), `RASEN_FUUKIN_DISABLED_PLUGINS` (split by `[,;\s]+`), `RASEN_FUUKIN_EPOCH_VAULT_DIR` (default `<HOME>/epoch_vault`) |

This specification defines the public architecture boundary, operational envelope, immutable data/event contracts, plugin/bridge mount points, Gen-2 `Filter / Denoiser` extension slots, and minimal runnable integration recipes for **`rasen-fuukin` `v0.7.0`**.

---

## 1. Responsibility Boundaries & One-Way Dependency Direction

### 1.1 What `rasen-fuukin` Owns (Prospective Cognition Right Wing)

`rasen-fuukin` is a zero-dependency **prospective-intention & attention-economics microkernel** responsible for:

1. **Declarative Trigger-Pin Storage (`cylinder/`)**: Persisting typed future commitments (`TypedIntention` + `TriggerPin`) in a single-connection SQLite WAL store (`RasenSQLiteHub`) with Unicode/CJK-bigram `FTS5`, repeatable cooldown tracking, and fire counters.
2. **Isolated Read-Only Pre-Staging (`fuzetsu/`)**: Executing timeout-bounded, allowlist-sanitized, read-only world probes (`FuzetsuSandbox`) to collect grounded deltas (`StagedBriefing`) before deciding whether to interrupt the user.
3. **Attention-Economics Gating & Tail Whisper Surfacing (`gate/`, `presence/`, `fuzetsu/`)**: Scoring net Value of Information (`VoICalibrationGate`) against OS-idle flow state (`FlowPresenceTracker`), deduplicating already-resolved commitments via Memory-Guided Review (`MemoryGuidedReviewer`), and staging deferred nudges in `ThoughtReservoir` for zero-`L0`-pollution tail surfacing.
4. **Dual-Mode Compilation (`compiler/`)**: Compiling turns into structured pins and completion signals via deterministic heuristics (`TorchPicker`) or an opt-in narrow LLM runner under a byte-locked `L0` system prompt (`PICKER_L0_SHA256`).
5. **Five-Layer Proactive Autonomy Armor (`security/`)**: `OriginTrustGuard`, `RunawayCircuitBreaker`, external-anchor `AuditChainLedger`, `SecretVault` (`DPAPI` / POSIX `0600`), row-level `HMAC-SHA256` `IntentionSealStore`, `L0/L1/L2` `ActionProposalGate`, and exclusive loopback `RasenLoopbackServer`.

### 1.2 Explicit Non-Responsibilities

- **Not a Retrospective Long-Term Memory Store**: Bitemporal episodic/semantic history belongs to external memory backends (e.g., `reiji-maigo`), connected strictly through the optional `CardBridgeProtocol`.
- **Not a Host Prompt Orchestrator or Unsupervised Executor**: `rasen-fuukin` never owns the host chat loop, never mutates `messages[0]` (`L0` system prefix), and never executes destructive shell actions without passing `L0/L1/L2` approval gates.
- **Not a High-Frequency Synchronous Polling Engine or Dense Vector Stack**: Core evaluation runs deterministically on local zero-token logic; heavy semantic/denoising layers belong in external plugins (see Section 2).

### 1.3 Strict One-Way Dependency Direction

```text
+-----------------------------------------------------------------------+
|  External Ecosystem (Host Apps / Companion Runtimes / Gen-2 Plugins)  |
|   - MCP Clients (Stdio JSON-RPC)   - Companion Host (shinobu.plugins) |
|   - Desktop Panel (acerola_orion.plugins)  - Memory Backends (Reiji)  |
|   - Custom Plugins (entry_points: "rasen_fuukin.plugins")             |
|   - Gen-2 Filter / Denoiser Wrappers (Slots A / B / C)                |
+-----------------------------------+-----------------------------------+
                                    |
        One-Way Injection Only (entry_points / Providers / Hooks / MCP)
                                    v
+-----------------------------------------------------------------------+
|            rasen-fuukin Bare Microkernel (dependencies = [])          |
|  core/  storage/  cylinder/  fuzetsu/  gate/  compiler/  presence/    |
|  security/  daemon/  engine.py  cli.py  (optional built-in plugins/)  |
+-----------------------------------------------------------------------+
```

- **Zero Non-Stdlib Top-Level Imports**: Every `.py` module inside `rasen_fuukin/` imports strictly from the Python `>= 3.15` standard library and `rasen_fuukin.*` (enforced by static clean-room AST tests).
- **Duck-Typed / Lazy Bridges**: All integrations in `rasen_fuukin/bridges/` lazily probe or duck-type external packages and degrade cleanly to no-ops when absent.

---

## 2. Operational Scope, Known Long-Tail Limitations & Gen-2 `Filter / Denoiser` Slots

### 2.1 Asynchronous Companion Scope (Core Non-Goal) & Recommended Cadence

> **Core Positioning**: Gen-1 `rasen-fuukin` (`v0.7.0`) is designed strictly as a **low-frequency, flow-aware asynchronous whisper companion**. It is **NOT** designed for high-frequency per-turn active push inside long synchronous coding sessions, nor for blocking synchronous probe execution on the interactive critical path.

This boundary is enforced directly by hard constraints in the source code:

| Hard Constraint | Source Constant / Mechanism | Behavioral Effect |
|---|---|---|
| Flow-Aware Interruption Cost | `USER_STATE_COSTS = {"idle": 0.10, "normal": 0.25, "deep_flow": 0.55, "dnd": 9.99}` | Heavy penalty during `deep_flow`; `dnd` physically blocks `break_seal`. |
| 24h Rolling Interruption Budget | `DEFAULT_MAX_DAILY_BUDGET = 5` (`DEFAULT_BUDGET_WINDOW_HOURS = 24.0`) | Caps `break_seal` alerts per 24h; excess demotes to `whisper_pool` or `hold_silent`. |
| Stampede Circuit Breaker | `RunawayCircuitBreaker(max_burst=4, window_sec=60.0, cooldown_sec=300.0)` | Trips a 300s cooldown if >=4 `break_seal` bursts occur within 60s. |
| Throttled Companion Sensor | `RasenShinobuPlugin(sensor_interval_sec=15.0)` | Throttles heartbeat ticks to at most once every 15s. |
| Bounded Async Turn Ingest | `RasenShinobuPlugin(async_ingest=True, ingest_queue_maxsize=256)` | Keeps turn compilation off the interactive response path with bounded backpressure. |
| 250s KV Warmth Radar | `ThermalRadar` (`HOT_GRACE_SEC=5.0`, `COOLING_START_SEC=190.0`, `CACHE_SAFE_TTL_SEC=250.0`, `CLIFF_WARN_TOKENS=180_000`, `CLIFF_HARD_TOKENS=200_000`) | Defers transcript tail-sync until the cooling window (`190s–250s`) or cold state (`>=250s`) to protect active prompt KV caches. |

**Recommended Call Granularity**:

| Operation / Entry | Recommended Cadence | Mode & Path | Anti-Pattern to Avoid |
|---|---|---|---|
| `whisper_for_context` / `before_turn` | Once per live user turn | Synchronous, zero-token, tail-only append (`top_k=2..3`, `min_score=0.12`) | Never prepend reminders to `messages[0]` or run probes here. |
| `ingest_turn` / `done` | Once after each completed turn | Asynchronous background worker (`async_ingest=True`, `maxsize=256`) | Never feed unmarked assistant replies with `auto_compile=True`. |
| `idle_tick` / `rasen daemon` | Every `15s–60s` (or idle checkpoints) | Background daemon / throttled sensor (`user_state="auto"`) | Never call in a tight loop or synchronously inside every chat RPC. |
| `sync_foresight_cards` | Session start or periodic daemon tick (`sync_cards=True`) | Low-frequency incremental projection | Never re-sync full memory decks on every keystroke or message. |
| `ThermalRadar.sync_if_opportune` | Background idle check | Only syncs in `COOLING_WINDOW` / `COLD` (`>=190s` idle) | Never force-sync hot transcripts (`<5s` idle) mid-generation. |

### 2.2 Known Long-Tail Limitations (Candid Unfixed Backlog in `v0.7.0`)

Integrators must account for the following verified Gen-1 behaviors:

1. **Unmarked Text in `bridges/shinobu.py::_on_done` Compiles as User Input**: Any text passed via generic `content` or `turns[]` without an explicit `role="assistant"` (or outside dedicated assistant keys `assistant_message` / `response` / `reply` / `text`) is treated as `user_verified` with `auto_compile=True`. Hosts forwarding assistant outputs **must** set `role="assistant"` or use the assistant fields to prevent self-compilation echo loops.
2. **`ProbeStateCache` Falls Back to Process-Local Memory Without Shared `hub`**: Instantiating `ProbeStateCache()` without passing `RasenSQLiteHub` degrades snapshot storage to an in-memory dict, so multi-process deployments (e.g., CLI + Daemon) will not share probe delta deduplication. (`RasenEngine` automatically binds `hub=self.db_hub` to the SQLite `probe_snapshots` table when loading `builtin_probes`.)
3. **`ReijiCardBridge` Sibling-Directory Auto-Probe Heuristic**: When `RasenEngine` receives an explicit isolated `home` (or `kernel`) and `REIJI_MAIGO_HOME` is unset, it probes `home.parent / "reiji_maigo"`. Custom directory layouts **must** set `REIJI_MAIGO_HOME` explicitly or pass an explicit `card_bridge` instance.
4. **`state_delta` Pass-Through When `state_map` Omits a Registered Sandbox Target**: In `IntentionCylinder.evaluate_due_pins`, if a `state_delta` pin's `target` is absent from `state_map` (or `state_map is None`) while `target` is registered in `FuzetsuSandbox`, the cylinder admits the pin (`matched = True`) and delegates delta determination to the probe itself. Custom probes **must** be strictly read-only and idempotent (maintaining their own delta baseline).
5. **Non-Cooperative Blocked Probe Threads**: Python cannot forcibly kill a daemon worker thread blocked inside uninterruptible external I/O. On timeout or `sandbox.close()`, `FuzetsuSandbox` immediately returns `timeout` / `cancelled`, sets the cancellation event, and updates the per-target circuit breaker, but the OS thread remains alive until the underlying I/O returns. Long-running probes should register with `cooperative=True` and poll `cancel_event.is_set()`.
6. **Platform-Tiered Native Fallbacks**: `RasenWinTray` provides native silent balloons only on Win32 and degrades to `HeadlessTraySink` elsewhere; `SecretVault` uses Win32 `DPAPI` on Windows and POSIX `0600` file permissions on Unix; `ThermalRadar` uses Win32 `CreateFileW` shared-handle tail reads on Windows and standard read-only open elsewhere.

### 2.3 Reserved Gen-2 `Filter / Denoiser` Extension Slots (V1 Zero-Code-Change, Identity Pass-Through)

Gen-1 (`v0.7.0`) requires **zero core code changes** to host future Gen-2 filtering or denoising layers. When no custom filter plugin is mounted, all three slots act as an **identity pass-through**:

```text
User / Host Turn
   |
   v
[ Slot A: Pre-Compile / Ingest Denoiser ]  <-- wrap `compiler_runner` Provider
   |                                           (not the post-compile `rasen.turn.ingested` Hook)
   v
TorchPicker (L0 SHA-256 locked) -> OriginTrustGuard -> IntentionCylinder (HMAC Sealed)
   |
   v  (idle_tick: due TriggerPin)
FuzetsuSandbox.stage (read_only=True, timeout + byte budget)
   |
   v
[ Slot B: Post-Stage / Pre-VoI Denoiser ]  <-- mount `stager` Provider wrapping
   |                                           `FuzetsuSandbox.stage(intent, now_iso) -> StagedBriefing`
   v
VoICalibrationGate + MGR [ Slot C1: `card_bridge` Provider ]
   |
   +--> break_seal (budget & circuit-breaker guarded)
   +--> hold_silent / self_cancel
   +--> whisper_pool (ThoughtReservoir)
          |
          v  (next live turn)
[ Slot C2: Outbound Whisper & Dedup Denoiser ] <-- mount `matcher` Provider +
          |                                        host `before_turn` post-budget trim
          v
Tail Whisper Message (role="user", name="rasen_whisper", messages[0] untouched)
```

| Slot | Lifecycle Position | V1 Mechanism to Reuse | Default (No Filter Mounted) |
|---|---|---|---|
| **Slot A** | Turn ingest / pre-compilation | Filter before calling `ingest_turn`, or wrap `compiler_runner` Provider (`complete_json(system_prompt, user_payload)`) for the runner path. `rasen.turn.ingested` only observes the completed report and cannot block compilation. | Raw sanitized text enters `TorchPicker` (`heuristic` or direct `runner`). |
| **Slot B** | Post-staging / pre-VoI gate | Register a `stager` Provider implementing `stage(intent: TypedIntention, now_iso: str) -> StagedBriefing` around `engine.sandbox.stage`. May attenuate `estimated_voi`, scrub `delta_summary`, or suppress false deltas (`has_delta=False`). | Direct `FuzetsuSandbox.stage(intent, now_iso)`. |
| **Slot C** | Whisper recall & card dedup | Register `matcher` Provider (`(str, str) -> float` or `.sparse_similarity` / `.similarity`) and/or `card_bridge` Provider (`CardBridgeProtocol`), plus host `before_turn` budget truncation. | `sparse_similarity` / `bigram_cosine_similarity` + optional `ReijiCardBridge`. |

**Three Mandatory Security Invariants for Any Gen-2 Filter**:

1. **L0 Prefix & Prompt Lock Invariant**: Filters must never mutate the host's `messages[0]` system prefix and must forward `TorchPicker`'s `system_prompt` verbatim so `PICKER_L0_SHA256` (`fb31d5e2ceee`) remains invariant.
2. **Read-Only & Irreversible Trust-Clamp Invariant**: Filters must never bypass `FuzetsuSandbox`'s `read_only=True` or byte-budget sanitization, and must never raise urgency above `UNTRUSTED_MAX_URGENCY` (`0.35`) or strip the `untrusted_origin` tag placed by `OriginTrustGuard`.
3. **Seal & Audit-Chain Integrity Invariant**: Filters must never mutate SQLite rows directly outside `RasenEngine` transactions; bypassing `IntentionSealStore` row HMAC seals or `AuditChainLedger` external anchor updates triggers fail-closed `tamper_blocked` / `anchor_mismatch`.

---

## 3. Core Data Contracts, Events, State Machine & L0 / SemVer Guarantees

### 3.1 Immutable Contracts (`rasen_fuukin.core.contracts`)

**Locked Enumerations**:

- `LOCKED_DOMAINS = ("proj", "infra", "research", "companion", "life")`
- `PIN_KINDS = ("time_window", "state_delta", "event_cue")`
- `INTENTION_STATUSES = ("formed", "watching", "staged", "enacted", "self_cancelled", "expired")`
- `GATE_OUTCOMES = ("break_seal", "whisper_pool", "hold_silent", "self_cancel")`
- `PROVIDER_KINDS = ("matcher", "card_bridge", "stager", "compiler_runner")`

**Five Immutable Dataclasses (`@dataclass(frozen=True, slots=True)`, each supporting `to_dict()` / `from_dict()`)**:

| Type | Fields & Validation Constraints |
|---|---|
| `TriggerPin` | `kind: str` (`PIN_KINDS`), `target: str` (non-empty), `predicate: dict[str, Any]` (deep-copied), `not_before: str \| None = None`, `expires_at: str \| None = None` |
| `TypedIntention` | `intent_id: str`, `domain: str` (`LOCKED_DOMAINS`), `title: str`, `scope: str`, `pin: TriggerPin`, `cancel_cues: tuple[str, ...] = ()`, `tags: tuple[str, ...] = ()`, `salience: float = 0.5` (`[0, 1]`), `urgency: float = 0.5` (`[0, 1]`), `status: str = "watching"` (`INTENTION_STATUSES`), `source_card_id: str \| None = None`, `evidence_note: str = ""`, `created_at: str = ""`, `updated_at: str = ""` |
| `StagedBriefing` | `intent_id: str`, `has_delta: bool`, `delta_summary: str`, `raw_facts: dict[str, Any]` (deep-copied), `estimated_voi: float` (finite), `staged_at: str` |
| `WhisperThought` | `thought_id: str`, `intent_id: str`, `domain: str` (`LOCKED_DOMAINS`), `summary: str`, `staged_payload: dict[str, Any]` (deep-copied), `tags: tuple[str, ...]`, `salience: float` (`[0, 1]`), `status: str = "pending"`, `created_at: str = ""` |
| `GateDecision` | `outcome: str` (`GATE_OUTCOMES`), `net_voi: float` (finite), `interruption_cost: float` (`>= 0.0`), `threshold: float` (finite), `reason: str` |

### 3.2 Lifecycle State Machine & VoI Gate Mechanics

```text
               commit_intention()
  (new) ---------------------------------> [ formed / watching ]
                                                |      ^
                    due pin + VoI gate          |      | rearm_repeatable_staged()
               (whisper_pool / break_seal)      v      | (repeatable=True & cooldown >= 3600s)
                                            [ staged ] +
                                                |
         resolve_intention(evidence_note!=empty)|  or all pending whispers consumed
         ("whisper_surfaced" auto-enactment)    v
                                           [ enacted ]  (terminal; writeback to CardBridge)

  Any active state (formed / watching / staged):
    - MGR hit / cancel cue / invalid_pin  ---> [ self_cancelled ] (terminal)
    - expires_at elapsed                  ---> [ expired ]        (terminal)
  * Terminal rows ignore overwrite in commit_intention() unless allow_reopen=True.
```

**VoI Decision Rules (`rasen_fuukin.gate.policy`)**:

- `net_voi = round(briefing.estimated_voi - USER_STATE_COSTS[user_state], 6)`
- Domain threshold starts at `DEFAULT_THRESHOLD = 0.30` and self-calibrates via `FEEDBACK_DELTAS = {"accepted": -0.04, "ignored": +0.05, "dismissed": +0.10}`, clamped to `[0.10, 0.90]`.
- Evaluation order:
  1. `not briefing.has_delta` -> `hold_silent` (`no_delta_hold_silent`).
  2. `MemoryGuidedReviewer.review(...)` returns `should_cancel=True` -> `self_cancel`.
  3. `net_voi >= threshold(domain)` AND `intent.urgency >= 0.50` (`DEFAULT_BREAK_SEAL_URGENCY_FLOOR`) AND `user_state != "dnd"` AND 24h budget remaining `> 0` (`DEFAULT_MAX_DAILY_BUDGET = 5`) AND `RunawayCircuitBreaker.allow_break_seal(...)` -> `break_seal`.
  4. Else if `briefing.estimated_voi >= 0.20` (`DEFAULT_WHISPER_VOI_FLOOR`) -> `whisper_pool`; otherwise -> `hold_silent`.

### 3.3 Emitted & Observed Event Catalog

| Event Name | Direction | Emitter / Listener | Payload Shape |
|---|---|---|---|
| `rasen.intention.committed` | Emitted | `RasenEngine.commit_intention` | `TypedIntention` |
| `rasen.intention.resolved` | Emitted | `RasenEngine.resolve_intention` / `act_on_whisper` / `whisper_for_context` | `TypedIntention` |
| `rasen.turn.ingested` | Emitted | `RasenEngine.ingest_turn` | `dict` (post-ingest sanitized & compile report; cannot serve as a pre-compile blocker) |
| `rasen.foresight.synced` | Emitted | `RasenEngine.sync_foresight_cards` | `{"now_iso": str, "synced_ids": list[str]}` |
| `rasen.idle.tick` | Emitted / Observed | `RasenEngine.idle_tick` (emitted); `RasenShinobuPlugin` (observed on host bus) | `dict` (`now_iso`, `user_state`, `due_count`, `break_seal`, `whisper_pool`, `hold_silent`, `self_cancel`, `circuit_breaker_tripped`, `tamper_blocked`, `remaining_budget`, ...) |
| `rasen.action.proposed` | Emitted | `RasenEngine.propose_action` | `dict` (L0/L1/L2 proposal record) |
| `rasen.action.decided` | Emitted | `RasenEngine.decide_action` | `dict` (approval/rejection decision record) |
| `rasen.gate.feedback` | Emitted | `RasenEngine.record_feedback` / `act_on_whisper` | `dict` (`domain`, `feedback`, updated threshold) |
| `rasen.break_seal` | Host-Bridge Emitted | `RasenShinobuPlugin._dispatch_break_seals` | `dict` (per-item break-seal payload; also invokes `on_break_seal` callback) |
| `rasen.sandbox.attach` | Observed (Declarative; caller must emit) | `BuiltinProbesPlugin` + external probe bridges (e.g., `JizaiRasenPlugin`). Note: `RasenEngine` attaches built-in probes directly without emitting this event. | `FuzetsuSandbox` or `{"sandbox": FuzetsuSandbox}` |
| `roi.record` | Observed (Declarative; caller/plugin may emit) | `RoiLedgerPlugin` (Note: `RasenEngine` invokes `self.roi.record_event(...)` directly; hook allows decoupled callers to log telemetry) | `dict` (compute cost / saved flagship token entry) |
| `before_turn`, `done`, `schedule_created`, `memory_search`, `rasen.session.start` | Observed (Host Bus) | `RasenShinobuPlugin.register_hooks` | Host turn/schedule/search event payload or dataclass `Event` |
| `render_status_lines` | Observed (Host Bus) | `StarPanelBridgePlugin.register_hooks` | Returns formatted status summary lines |

### 3.4 Storage Schema, Sandbox Limits, L0 Freeze & SemVer Guarantees

- **Storage Migration Contract (`storage/`)**: Single WAL connection (`RasenSQLiteHub`) guarded by `threading.RLock` and nested `SAVEPOINT` transactions; `CURRENT_SCHEMA_VERSION = 3` (full-Unicode NFKD + CJK-bigram `FTS5` + `probe_snapshots`). Before applying migrations, a consistent `<db>.pre_mig.bak` snapshot is written and automatically restored on failure (`SchemaMigrationError`).
- **Fuzetsu Sandbox Contract (`fuzetsu/sandbox.py`)**: Only accepts `read_only=True` probes (`ValueError` otherwise). Default hard limits: `default_timeout_sec=3.0`, `max_inflight=16`, `max_inflight_per_target=2`, `max_fact_depth=6`, `max_fact_items=1024`, `max_fact_bytes=65536`, `timeout_circuit_threshold=3` consecutive timeouts tripping a `timeout_circuit_cooldown_sec=30.0` open circuit (`closed -> open -> half_open -> closed`). Normalized probe states: `("ok", "timeout", "error", "busy", "circuit_open", "invalid_result", "default_ready", "cancelled", "closed")`.
- **L0 Freeze Contract**:
  - `TorchPicker`: `PICKER_L0_SYSTEM_PROMPT` is frozen at byte digest `PICKER_L0_SHA256 = "fb31d5e2ceee"`.
  - Host Turns: `RasenShinobuPlugin.inject_trailing_whispers` deep-copies the sequence and appends `{"role": "user", "name": "rasen_whisper", ...}` strictly at the tail without mutating `messages[0]`.
- **SemVer Policy (`0.7.x`)**: Within `0.7.x`, the 5 `LOCKED_DOMAINS`, 5 immutable contract dataclasses, `PROVIDER_KINDS`, `HookBus` fault-isolation contract, `MCP_PROTOCOL_VERSION = "2024-11-05"`, and forward SQLite migrations from prior schema versions remain backward-compatible.

---

## 4. Integration Mount Points & Fault-Degradation Matrix

### 4.1 Discovery Entry Points & Built-In Plugins

- **Internal Plugin Discovery**: `entry_points(group="rasen_fuukin.plugins")` via `RasenKernel.load_plugins()`.
- **8 Built-In Optional Plugins** (disabled wholesale by `RASEN_FUUKIN_DISABLE_PLUGINS=1` or selectively by `RASEN_FUUKIN_DISABLED_PLUGINS`):
  - `builtin_probes` (`fs_snapshot`, `sqlite_ro`, `loopback_json` read-only world probes)
  - `pm_bench` (PM-Bench v2.0 12-dimension benchmark & `--fail-below` CI gate)
  - `companion` (non-destructive MCP client config installer)
  - `roi_ledger` (7-decimal USD Anti-`ProactivityTax` ledger)
  - `epoch_vault` (append-only `SHA-256` cold archive with CAS hot-DB cleanup)
  - `thermal_radar` (Win32 shared tail reader, 250s KV cooling window & 180K/200K context cliff radar)
  - `hybrid_matcher` (stdlib `PPR` co-occurrence diffusion + bilingual alias projection + `RRF`)
  - `bootstrap_importer` (`SHA-256` idempotent importer for task packs, checkpoints, and JSONL logs)
- **Outbound Host Entry Points** (`pyproject.toml`):
  - `shinobu.plugins`: `rasen_fuukin = "rasen_fuukin.bridges.shinobu:create_plugin"`
  - `acerola_orion.plugins`: `rasen_fuukin = "rasen_fuukin.bridges.star_panel:create_plugin"`

### 4.2 Microkernel Three Slots & Four Provider Kinds

`RasenKernel.register_plugin(plugin)` invokes three optional slots in strict order:
1. `register_cli(kernel)` -> `kernel.register_cli(name, handler, ...)`
2. `register_hooks(kernel)` -> `kernel.register_hooks(event, handler, priority=100)`
3. `register_providers(kernel)` -> `kernel.register_providers(kind=..., name=..., provider=...)` or keyword args `matcher=`, `card_bridge=`, `stager=`, `compiler_runner=`

- **Atomic Rollback**: Before invoking slots, `RasenKernel` snapshots CLI commands, provider buckets, default provider map, and `HookBus` entries. If any slot raises, all partial registrations are rolled back atomically and recorded as `PluginRecord(status="failed", error=...)`.
- **Ordered Fault-Isolated Event Dispatch**: `HookBus.emit` runs handlers sorted by `(priority, order)` and isolates per-handler exceptions into `HookEmitResult.errors`.
- **Compiler Runner Precedence (`RasenEngine`)**: Explicit `picker` > explicit `compiler_runner` > `SecretVault("flash_endpoint")` (`HttpOpenAICompatRunner`) > `kernel.get_provider("compiler_runner")` > bare-kernel `TorchPicker(runner=None)` (`mode="heuristic"`).

### 4.3 Five Zero-Coupling Bridges, Stdio MCP & CLI Surface

- **Stdio MCP (`bridges/mcp_stdio.py`)**:
  - `MCP_PROTOCOL_VERSION = "2024-11-05"`, `SERVER_NAME = "rasen-fuukin"`, `SERVER_VERSION = "0.7.0"`.
  - Dual framing: `auto` / `ndjson` / `content-length`; hard limits `MAX_MESSAGE_BYTES = 16 MiB`, `MAX_HEADER_LINE_BYTES = 64 KiB`, `MAX_HEADER_COUNT = 64`; halts immediately on fatal framing desync.
  - **Default 5 Tools**: `rasen_commit_intent`, `rasen_whisper_surface`, `rasen_idle_tick`, `rasen_resolve_intent`, `rasen_pulse` (**includes state-mutating tools; not read-only**).
  - **`--include-v2` (7 Tools)**: Adds `rasen_ingest_turn`, `rasen_verify_audit`.
- **Reiji Card Bridge (`bridges/reiji.py`)**: Projects active foresight cards into `foresight:<card_id>` `time_window` intentions, feeds `MemoryGuidedReviewer` (`MGR`) deduplication, and writes `enacted` resolutions back via `append_turn("rasen:resolved", "assistant", ..., origin_trust="assistant", sanitize=True)`.
- **Shinobu Companion Bridge (`bridges/shinobu.py`)**: Declares `superseded_builtin_tools = ("schedule_reminder", "list_reminders")`, registers a 15s-throttled proactive bubble sensor, appends tail whispers (`name="rasen_whisper"`) on `before_turn` without touching `messages[0]` (defaults to `consume=True`, which marks whispers `surfaced` and may auto-enact intentions before host budget arbitration; pass `"consume": False` in budgeted/joint hosts and resolve on explicit feedback), runs bounded async ingest (`maxsize=256`) on `done` (locking assistant text to `auto_compile=False`), and dispatches `rasen.break_seal`.
- **Desktop Panel & Tray (`bridges/star_panel.py`, `bridges/win_tray.py`)**: `StarPanelBridgePlugin` provides async Tk deck actions, `render_status_lines`, and host `rasen` CLI; `RasenTrayController` wraps Win32 silent break-seal balloons with `HeadlessTraySink` fallback.
- **CLI (`rasen`, 20 subcommands)**: `status`, `pin`, `ingest`, `tick`, `whisper`, `feedback`, `audit`, `bench`, `companion`, `mcp` (with `--include-v2`), `presence`, `vault`, `approvals`, `serve`, `roi`, `epoch`, `radar`, `daemon`, `import`, `migrate`.

### 4.4 Bare-Kernel & Fault-Degradation Matrix

| Component / Failure Condition | Exact Degradation Behavior (Zero Crash) |
|---|---|
| `RASEN_FUUKIN_DISABLE_PLUGINS=1` / no `matcher` Provider | `RasenEngine` uses `sparse_similarity`; standalone `ThoughtReservoir` defaults to `bigram_cosine_similarity`. |
| No `stager` Provider / unregistered probe target | Falls back to `FuzetsuSandbox.stage`; unregistered target yields `StagedBriefing(has_delta=True, raw_facts={"probe_status": "default_ready", ...}, estimated_voi=0.5*(salience+urgency))`. **Note**: `default_ready` indicates no probe supplied live evidence; JRP-backed joint flows must verify actual probe output rather than treating `default_ready` whispers as live measurements. |
| `card_bridge=None` or `reiji_maigo` not installed | `sync_foresight_cards()` returns `[]`; MGR deduplication is skipped; `record_intention_resolved()` returns `False`. |
| `compiler_runner=None` | `TorchPicker` runs deterministic regex/bilingual rules with `CompileReport.mode == "heuristic"`. |
| Mounted `compiler_runner` raises or returns invalid JSON | `TorchPicker` catches the error and falls back to heuristics with `CompileReport.mode == "fallback"`. |
| Plugin throws during `register_cli`/`register_hooks`/`register_providers` | Full atomic rollback of CLI, Providers, and `HookBus`; recorded as `PluginRecord(status="failed")`; other plugins keep loading. |
| Hook handler raises inside `HookBus.emit` | Exception captured in `HookEmitResult.errors`; remaining handlers continue in `(priority, order)` sequence. |
| Probe timeout / error / invalid payload / byte-limit breach / busy | `FuzetsuSandbox` returns `has_delta=False, estimated_voi=0.0` with diagnostic `probe_status`; 3 consecutive timeouts open a 30s per-target circuit breaker. |
| Tampered SQLite row seal or truncated audit chain | Fail-closed: `idle_tick` blocks execution (`tamper_blocked`) without re-sealing; `verify_audit()` reports `anchor_mismatch`. |
| Non-Windows OS or headless environment | `RasenWinTray` degrades to `HeadlessTraySink`; `SecretVault` uses POSIX `0600` file storage. |

---

## 5. Minimal Runnable Assembly Examples & Quick Troubleshooting

### 5.1 Bare-Kernel Standalone Example (Temporary Directory, Zero Plugins)

Runs cleanly with `python -B` using an isolated temporary directory and `RASEN_FUUKIN_DISABLE_PLUGINS=1`:

```python
import tempfile
from pathlib import Path

from rasen_fuukin import RasenEngine, TriggerPin, TypedIntention

with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "rasen_bare"
    with RasenEngine(
        home=home,
        env={"RASEN_FUUKIN_DISABLE_PLUGINS": "1"},
    ) as engine:
        assert engine.kernel.plugins_disabled is True

        intent = TypedIntention(
            intent_id="demo-ci-audit",
            domain="proj",
            title="Audit release checklist before tagging",
            scope="Verify dual-mode tests and clean-room scan pass",
            pin=TriggerPin(
                kind="time_window",
                target="clock",
                predicate={"start": "2026-12-07T09:00:00Z", "end": "2026-12-07T18:00:00Z"},
            ),
            tags=("release", "checklist"),
            salience=0.80,
            urgency=0.70,
        )
        engine.commit_intention(intent, origin_trust="user_verified")

        # Deep-flow cost (0.55) pushes net_voi (0.75 - 0.55 = 0.20) below threshold (0.30),
        # so the VoI gate routes to whisper_pool instead of breaking flow.
        tick = engine.idle_tick(now_iso="2026-12-07T10:00:00Z", user_state="deep_flow")
        assert len(tick["break_seal"]) == 0
        assert len(tick["whisper_pool"]) == 1

        # Surface the whisper at the tail of a relevant turn (auto-enacts one-shot intention).
        whispers = engine.whisper_for_context(
            "Let us check the release checklist before tagging",
            now_iso="2026-12-07T10:05:00Z",
        )
        assert len(whispers) == 1
        assert whispers[0]["intent_id"] == "demo-ci-audit"
        assert engine.cylinder.get("demo-ci-audit").status == "enacted"
        assert engine.verify_audit()["ok"] is True
        assert engine.verify_seals()["ok"] is True
        print("5.1 bare-kernel OK:", whispers[0]["summary"])
```

### 5.2 Custom Read-Only Probe + Gen-2 Slot B `stager` Provider & Hook Plugin

Demonstrates mounting a custom plugin onto `RasenKernel` (Slot B `stager` wrapper + `rasen.idle.tick` observer) alongside a custom `read_only=True` probe on `RasenEngine`:

```python
import tempfile
from dataclasses import replace
from pathlib import Path

from rasen_fuukin import RasenEngine, RasenKernel, StagedBriefing, TriggerPin, TypedIntention


class DenoisingStagerPlugin:
    """Example external plugin wiring Slot B (stager wrapper) and an idle_tick hook."""

    name = "demo_denoiser"

    def __init__(self) -> None:
        self.engine_ref: RasenEngine | None = None
        self.tick_reports: list[dict] = []

    def stage(self, intent: TypedIntention, now_iso: str) -> StagedBriefing:
        assert self.engine_ref is not None
        raw = self.engine_ref.sandbox.stage(intent, now_iso)
        if not raw.has_delta:
            return raw
        facts = dict(raw.raw_facts)
        facts["denoiser_slot"] = "slot_b_passthrough"
        return replace(raw, raw_facts=facts)

    def register_hooks(self, kernel: RasenKernel) -> None:
        kernel.register_hooks("rasen.idle.tick", self._on_tick, priority=50)

    def register_providers(self, kernel: RasenKernel) -> None:
        kernel.register_providers(stager=self, name=self.name, default=True, replace=True)

    def _on_tick(self, report: dict) -> None:
        self.tick_reports.append(report)


def read_only_ci_probe(intent: TypedIntention) -> dict:
    return {
        "has_delta": True,
        "summary": f"CI green for {intent.pin.predicate.get('repo', 'main')}",
        "facts": {"ci_status": "passed", "repo": intent.pin.predicate.get("repo", "main")},
        "voi": 0.90,
    }


with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "rasen_custom"
    kernel = RasenKernel(home=home, disable_plugins=True)
    plugin = DenoisingStagerPlugin()
    rec = kernel.register_plugin(plugin)
    assert rec.status == "loaded"

    with RasenEngine(home=home, kernel=kernel, load_plugins=False) as engine:
        plugin.engine_ref = engine
        engine.register_probe("ci_status", read_only_ci_probe, read_only=True)

        engine.commit_intention(
            TypedIntention(
                intent_id="demo-ci-green",
                domain="infra",
                title="Promote build once CI turns green",
                scope="Check ci_status probe delta",
                pin=TriggerPin(
                    kind="state_delta",
                    target="ci_status",
                    predicate={"repo": "rasen-fuukin"},
                ),
                salience=0.85,
                urgency=0.85,
            )
        )

        # idle cost (0.10) => net_voi = 0.90 - 0.10 = 0.80 >= 0.30 => break_seal
        report = engine.idle_tick(now_iso="2026-12-07T11:00:00Z", user_state="idle")
        assert len(report["break_seal"]) == 1
        briefing_facts = report["break_seal"][0]["briefing"]["raw_facts"]
        assert briefing_facts["ci_status"] == "passed"
        assert briefing_facts["denoiser_slot"] == "slot_b_passthrough"
        assert len(plugin.tick_reports) == 1
        print("5.2 custom probe + Slot B stager OK:", report["break_seal"][0]["briefing"]["delta_summary"])
```

### 5.3 Quick Troubleshooting & Integration Pitfall Reference

| Symptom / Failure Mode | Root Cause | Fix / Action |
|---|---|---|
| Assistant replies keep spawning duplicate pins (echo loop) | Host `done` payload passed assistant output via generic `content`/`turns[]` without `role="assistant"`. | Pass assistant text in `assistant_message` / `response` / `reply` or set `role="assistant"` so `auto_compile=False` is enforced. |
| Due pin never triggers `break_seal` | `user_state` is `deep_flow` (`cost=0.55`) or `dnd` (`cost=9.99`), `urgency < 0.50`, 24h budget (`5`) exhausted, or `RunawayCircuitBreaker` is cooling down (`300s`). | Inspect `tick["whisper_pool"]`, `tick["remaining_budget"]`, and `tick["circuit_breaker_tripped"]`; adjust urgency/feedback if genuinely critical. |
| `resolve_intention(..., status="enacted")` raises `ValueError` | `enacted` requires a non-empty `evidence_note` for audit provenance. | Supply a concrete `evidence_note` string (e.g., commit SHA, test verdict, or confirmation note). |
| `ReijiCardBridge` silently unavailable in isolated workspace | Custom `home` without `REIJI_MAIGO_HOME` probes only `home.parent / "reiji_maigo"`. | Export `REIJI_MAIGO_HOME` or pass an explicit `card_bridge` instance into `RasenEngine(...)`. |
| Built-in probes report the same delta across separate processes | `ProbeStateCache()` was constructed without a shared `RasenSQLiteHub`. | Pass `hub=engine.db_hub` (or rely on `RasenEngine`'s built-in probe wiring to SQLite `probe_snapshots`). |
| `state_delta` pin evaluates on every tick without `state_map` | Target is registered in `FuzetsuSandbox`, so missing `state_map` keys pass through to the probe by design. | Ensure the probe is strictly read-only, idempotent, and tracks its own last-seen digest before emitting `has_delta=True`. |
| Sandbox returns `probe_status="invalid_result"` or `"circuit_open"` | Probe payload violated type/depth (`<=6`)/items (`<=1024`)/bytes (`<=64 KiB`)/finite-float rules, or timed out 3 consecutive times (`30s` cooldown). | Check `engine.sandbox.status()`, enforce JSON-safe flat payloads, and set `cooperative=True` for long-running probes. |
| `tamper_blocked` in `idle_tick` or `anchor_mismatch` in `verify_audit()` | External process edited `rasen.db` directly or truncated/deleted `<db>.audit_anchor`. | Never mutate SQLite tables outside `RasenEngine` transactions; restore from a verified `vault export` safe bundle or `epoch_vault`. |
| MCP client cannot see `rasen_ingest_turn` or disconnects on framing error | Default `rasen mcp` exposes 5 core tools; frames exceeding `16 MiB` or stray logs on `stdout` trigger fatal framing desync. | Launch with `rasen mcp --include-v2` for all 7 tools; keep diagnostics strictly on `stderr`. |
| `PermissionError` cleaning up temp dir on Windows | `RasenEngine` SQLite WAL handles still open when exiting `TemporaryDirectory`. | Always manage `RasenEngine` with `with RasenEngine(...) as engine:` (or call `engine.close()` before cleanup). |
