# Rasen-Fuukin（螺旋风琴）协议与集成规范（`v0.7.0`）

<p align="center">
  <a href="PROTOCOL.md">English</a> · <strong>简体中文</strong> · <a href="README_ZH.md">中文自述</a> · <a href="AGENTS.md">架构与模块导览</a> · <a href="CHANGELOG_ZH.md">更新日志</a> · <a href="LICENSE">许可证</a>
</p>

> **契约基线**：`rasen-fuukin` **`v0.7.0`**（`ENGINE_VERSION = "0.7.0"`） · **作者**：[`琢玹 (zanex-dev)`](https://github.com/zanex-dev) · **源仓**：[`zanex-dev/rasen-fuukin`](https://github.com/zanex-dev/rasen-fuukin) · **运行环境**：Python `>=3.15`（`dependencies = []`，Windows 下可选原生 `ctypes`） · **CLI**：`rasen`（`rasen_fuukin.cli:main`）
> **双许可边界**：本仓公开协议规范文档（`*PROTOCOL*.md`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。除上述白名单及自带声明的第三方材料外，其余全部文件均受 **`PolyForm-Noncommercial-1.0.0`** 非商业源码可见许可（[`LICENSE`](LICENSE)）约束；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。
> **MIT 署名**：Copyright (c) 2026 zanex-dev。再分发时须保留版权与许可声明。

| 字段 | 契约基线（源码实证） |
|---|---|
| **环境变量开关** | `RASEN_FUUKIN_HOME`（默认 `~/.rasen_fuukin`）、`RASEN_FUUKIN_DISABLE_PLUGINS`（`1`/`true`/`yes`/`on`）、`RASEN_FUUKIN_DISABLED_PLUGINS`（按 `[,;\s]+` 分隔）、`RASEN_FUUKIN_EPOCH_VAULT_DIR`（默认 `<HOME>/epoch_vault`） |

本文档定义 **`rasen-fuukin` `v0.7.0`** 的公开职责边界、适用边界与长尾限制、不可变数据/事件契约、微内核与宿主桥接挂载点、二代 `Filter / Denoiser` 预留插槽，以及可直接运行的最小拼装范例。

---

## 1. 职责边界与单向依赖方向

### 1.1 `rasen-fuukin` 负责什么（前瞻认知右翼）

`rasen-fuukin` 是一个零外部依赖的**前瞻意图调度与注意力经济学微内核**，负责：

1. **声明式触发栓滚筒仓（`cylinder/`）**：基于单连接共享 SQLite WAL（`RasenSQLiteHub`）持久化不可变 `TypedIntention` 与 `TriggerPin`，内置全 Unicode/CJK 双字 `FTS5` 检索、周期冷却门控与触发计数。
2. **只读隔离预演沙箱（`fuzetsu/`）**：在超时熔断、流式字节预算与白名单清洗边界内运行只读现世探针（`FuzetsuSandbox`），先采集事实增量（`StagedBriefing`），再决定是否打断用户。
3. **注意力经济学 VoI 闸门与零 `L0` 污染耳语池（`gate/`, `presence/`, `fuzetsu/`）**：结合零隐私物理忙闲心流态（`FlowPresenceTracker`）计算净信息价值（`VoICalibrationGate`），通过记忆引导复审（`MemoryGuidedReviewer`）消除已办重复提醒，并将非紧急提醒暂存 `ThoughtReservoir`，仅在对话尾部按语境自然浮现。
4. **双模意图编译器（`compiler/`）**：通过确定性规则启发式（`TorchPicker`）或可选窄语义 LLM Runner（锁定字节级 `L0` 系统提示 `PICKER_L0_SHA256`）将对话提炼为触发栓与核销信号。
5. **五层主动自治安全装甲（`security/`）**：`OriginTrustGuard`、`RunawayCircuitBreaker`、外部锚点哈希链账本 `AuditChainLedger`、`SecretVault`（Win32 `DPAPI` / POSIX `0600`）、行级 `HMAC-SHA256` `IntentionSealStore`、`L0/L1/L2` `ActionProposalGate` 与独占回环网关 `RasenLoopbackServer`。

### 1.2 明确不负责什么（Non-Responsibilities）

- **不做回溯型长期记忆库**：双时态历史记忆与长期知识卡片归外部记忆后端（如 `reiji-maigo`），仅通过可选 `CardBridgeProtocol` 单向软适配。
- **不接管宿主对话循环或无审批执行命令**：绝不改写宿主 `messages[0]`（`L0` 系统前缀），绝不绕过 `L0/L1/L2` 审批铁闸执行破坏性外部命令。
- **不做高频同步任务轮询队列或重型稠密向量栈**：核心触发评估 100% 走本地零 Token 确定性逻辑；复杂语义降噪归外置插件槽位（见第 2 节）。

### 1.3 严格单向依赖方向

```text
+-----------------------------------------------------------------------+
|  外部生态与宿主层（Host Apps / 伴侣运行时 / 二代降噪插件）               |
|   - MCP 客户端 (Stdio JSON-RPC)     - 伴侣宿主 (shinobu.plugins)        |
|   - 桌面星盘 (acerola_orion.plugins) - 外部记忆桥 (ReijiCardBridge)     |
|   - 自定义插件 (entry_points: "rasen_fuukin.plugins")                  |
|   - 二代 Filter / Denoiser 包装器 (Slot A / B / C)                     |
+-----------------------------------+-----------------------------------+
                                    |
        严格单向注入（entry_points / Provider 插槽 / HookBus / MCP）
                                    v
+-----------------------------------------------------------------------+
|             rasen-fuukin 零依赖微内核底座（dependencies = []）           |
|  core/  storage/  cylinder/  fuzetsu/  gate/  compiler/  presence/    |
|  security/  daemon/  engine.py  cli.py  （含 8 个可选内置 plugins/）    |
+-----------------------------------------------------------------------+
```

- **顶层零第三方导入**：`rasen_fuukin/**/*.py` 顶层仅允许导入 Python `>= 3.15` 标准库与自身子模块（由静态洁净室 AST 单测强门禁守护）。
- **零耦合懒加载桥接**：`rasen_fuukin/bridges/` 对外部包一律延迟导入或鸭子类型适配，宿主或兄弟包不存在时静默降级、零崩溃。

---

## 2. 适用边界、已知长尾清单与二代 `Filter / Denoiser` 预留接入位

### 2.1 异步助手定位（核心 Non-Goal）与推荐调用粒度

> **核心定位声明**：初代 `rasen-fuukin`（`v0.7.0`）定位于**低频、心流感知的异步耳语外挂（Low-Frequency Flow-Aware Asynchronous Whisper Companion）**。**严禁**将其用于在超长同步工作窗口内高频每轮主动推流，或直接在交互主链路上同步阻塞跑探针。

上述边界由源码中的多项硬约束直接写死：

| 硬约束项 | 源码常量 / 机制 | 实际行为约束 |
|---|---|---|
| 心流态打断成本 | `USER_STATE_COSTS = {"idle": 0.10, "normal": 0.25, "deep_flow": 0.55, "dnd": 9.99}` | `deep_flow` 显著抬高打断成本；`dnd` 物理禁止 `break_seal`。 |
| 24h 滑动硬预算 | `DEFAULT_MAX_DAILY_BUDGET = 5`（`DEFAULT_BUDGET_WINDOW_HOURS = 24.0`） | 每 24 小时最多 5 次破封破冰，超限自动降级为 `whisper_pool` 或 `hold_silent`。 |
| 防惊群爆发熔断器 | `RunawayCircuitBreaker(max_burst=4, window_sec=60.0, cooldown_sec=300.0)` | 60 秒内爆发达到 4 次 `break_seal` 即熔断冷却 300 秒。 |
| 伴侣心跳传感器节流 | `RasenShinobuPlugin(sensor_interval_sec=15.0)` | 传感器巡检硬节流，默认至少间隔 15 秒才执行一次 `idle_tick`。 |
| 有界异步摄入队列 | `RasenShinobuPlugin(async_ingest=True, ingest_queue_maxsize=256)` | 对话结束后的编译与自消落入后台有界队列，不阻塞同步回复。 |
| 250s KV 余温雷达 | `ThermalRadar`（`HOT_GRACE_SEC=5.0`、`COOLING_START_SEC=190.0`、`CACHE_SAFE_TTL_SEC=250.0`、`CLIFF_WARN_TOKENS=180_000`、`CLIFF_HARD_TOKENS=200_000`） | 仅在冷却窗口（`190s–250s`）或冷态（`>=250s`）借余温顺手尾读同步，热会话期避免击穿 Prompt KV 缓存。 |

**推荐调用粒度对照表**：

| 入口 / 动作 | 推荐频率 | 执行路径与模式 | 禁止的反模式 |
|---|---|---|---|
| `whisper_for_context` / `before_turn` | 每轮活跃对话触发 1 次 | 同步轻量只读匹配，尾部追加 `name="rasen_whisper"`（`top_k=2..3`, `min_score=0.12`） | 严禁拼到 `messages[0]`，严禁在此路径同步跑探针。 |
| `ingest_turn` / `done` | 每轮对话结束后 1 次 | 后台异步入队（`async_ingest=True`, `maxsize=256`） | 严禁把未标记角色的助手回复按 `auto_compile=True` 喂入。 |
| `idle_tick` / `rasen daemon` | 每 `15s–60s` 或系统空闲检查点 | 后台守护进程或节流传感器（`user_state="auto"`） | 严禁在同步对话 RPC 中高频无节流连调。 |
| `sync_foresight_cards` | 会话启动或低频巡检周期（`sync_cards=True`） | 增量投影外部记忆前瞻卡片 | 严禁每条消息全量反复同步。 |
| `ThermalRadar.sync_if_opportune` | 后台低频探测 | 仅在 `COOLING_WINDOW` / `COLD`（空闲 `>=190s`）执行增量尾读 | 严禁在 `<5s` 热态强行同步打断当前会话缓存。 |

### 2.2 已知长尾问题与暂未修复清单（`v0.7.0` 坦诚记录）

接入方在生产集成时必须显式规避以下已核实的初代长尾行为：

1. **`bridges/shinobu.py::_on_done` 缺失角色标记时默认触发自编译**：对未显式标记 `role="assistant"`（且未放在 `assistant_message`/`response`/`reply`/`text` 专用键中）的通用 `content` 或 `turns[]` 条目，一律视作 `user_verified` 并触发 `auto_compile=True`。宿主转发助手回复**必须**带明确 `role="assistant"` 或使用助手专用键，严防自编译回声循环。
2. **`ProbeStateCache` 缺共享 `hub` 退化为单进程内存字典**：若外部代码直接调用 `ProbeStateCache()` 而未传入 `RasenSQLiteHub`，状态缓存退化为单进程内存字典，多进程（例如 CLI 与 Daemon 并行）探针增量去重不共享。（`RasenEngine` 加载 `builtin_probes` 时默认已通过 `hub=self.db_hub` 绑定 SQLite `probe_snapshots` 表。）
3. **`ReijiCardBridge` 自定义目录布局自动探测边界**：当 `RasenEngine` 收到显式隔离 `home`（或 `kernel`）且未设置 `REIJI_MAIGO_HOME` 环境变量时，仅自动探测 `home.parent / "reiji_maigo"`。采用非兄弟目录布局的宿主须显式设置 `REIJI_MAIGO_HOME` 或直接传入 `card_bridge` 实例。
4. **`state_delta` 缺目标键但已注册探针时的默认放行**：`IntentionCylinder.evaluate_due_pins` 在 `state_map` 为 `None` 或缺少 `pin.target` 键、但该 `target` 已在 `FuzetsuSandbox` 中注册时，默认判定 `matched = True` 放行进入沙箱交由探针自判。自定义探针**必须**自守严格只读与幂等性（内部维护基线摘要，避免无变化时重复报 `has_delta=True`）。
5. **非协作阻塞探针的线程回收边界**：Python 线程无法强杀阻塞在外部 I/O 的 daemon worker。超时或 `sandbox.close()` 时，`FuzetsuSandbox` 会立即返回 `timeout`/`cancelled`、置位取消事件并推进单 target 熔断器，但未响应 `cancel_event` 的外部阻塞调用仍会占用线程直至底层 I/O 返回。建议长耗时自定义探针以 `cooperative=True` 注册并轮询 `cancel_event.is_set()`。
6. **跨平台原生能力分级降级**：`RasenWinTray` 仅在 Win32 提供原生无声气球通知，其他平台自动降级为 `HeadlessTraySink`；`SecretVault` 在 Windows 使用 Win32 `DPAPI`，在 POSIX 退化为 `0600` 权限文件存储；`ThermalRadar` 在 Win32 使用 `CreateFileW` 共享句柄尾读，其他平台走标准只读打开。

### 2.3 二代 `Filter / Denoiser` 预留接入位（V1 零代码改动、默认恒等透传）

初代（`v0.7.0`）**不改动任何业务源码**，全部通过既有 4 类 Provider 插槽与 Hook 预留二代降噪/过滤接入位；未挂载过滤器时严格执行**恒等透传（Identity Pass-Through）**：

```text
用户 / 宿主对话轮次
   |
   v
[ Slot A：摄入 / 编译前降噪 ]  <-- 包装 `compiler_runner` Provider
   |                               （不是编译后 `rasen.turn.ingested` Hook）
   v
TorchPicker（L0 SHA-256 冻结）-> OriginTrustGuard -> IntentionCylinder（HMAC 封签）
   |
   v  （idle_tick：触发栓到期）
FuzetsuSandbox.stage（read_only=True，超时熔断 + 流式字节预算）
   |
   v
[ Slot B：预演后 / VoI 门控前降噪 ]  <-- 挂载 `stager` Provider 包装
   |                                     `FuzetsuSandbox.stage(intent, now_iso) -> StagedBriefing`
   v
VoICalibrationGate + MGR [ Slot C1：`card_bridge` Provider ]
   |
   +--> break_seal（受 24h 预算与防惊群熔断器保护）
   +--> hold_silent / self_cancel
   +--> whisper_pool（ThoughtReservoir）
          |
          v  （后续对话轮次）
[ Slot C2：耳语出站与卡片消重降噪 ] <-- 挂载 `matcher` Provider +
          |                             宿主 `before_turn` 后置预算裁剪
          v
尾部耳语消息（role="user", name="rasen_whisper"，零触碰 messages[0]）
```

| 预留槽位 | 介入阶段 | 复用的 V1 原生契约 | 未挂载时的默认行为（恒等透传） |
|---|---|---|---|
| **Slot A** | 对话摄入 / 编译前降噪 | 在调用 `ingest_turn` 前过滤，或在 Runner 路径包装 `compiler_runner` Provider（`complete_json(system_prompt, user_payload)`）。`rasen.turn.ingested` 仅观察已完成报告，不能阻断编译。 | 脱敏后文本直接进入 `TorchPicker`（规则 `heuristic` 或直连 `runner`）。 |
| **Slot B** | 预演后 / VoI 门控前降噪 | 挂载 `stager` Provider（`stage(intent: TypedIntention, now_iso: str) -> StagedBriefing`）装饰 `engine.sandbox.stage`，可衰减 `estimated_voi`、重写 `delta_summary` 或抑制伪增量（置 `has_delta=False`）。 | 直通 `FuzetsuSandbox.stage(intent, now_iso)`。 |
| **Slot C** | 耳语出站与记忆消重降噪 | 挂载 `matcher` Provider（callable `(str, str) -> float` 或含 `.sparse_similarity`/`.similarity` 方法）及 `card_bridge` Provider（`CardBridgeProtocol`），叠加宿主 `before_turn` 后置条数/预算裁剪。 | `sparse_similarity` / `bigram_cosine_similarity` + 可选 `ReijiCardBridge`。 |

**二代过滤器必须恪守的三条安全不变量**：

1. **L0 前缀与编译提示词锁定不变量**：严禁修改宿主 `messages[0]` 系统前缀，且向 `TorchPicker` 传递的 `system_prompt` 必须保持字节级原样，使 `PICKER_L0_SHA256`（`fb31d5e2ceee`）不可变。
2. **只读与不可逆信任钳制不变量**：严禁绕过 `FuzetsuSandbox` 的 `read_only=True` 与白名单字节预算上限，严禁抬升 `OriginTrustGuard` 对 `untrusted_external` 锁定的紧急度上限（`UNTRUSTED_MAX_URGENCY = 0.35`）或剥离 `untrusted_origin` 标签。
3. **封签与审计链完整性不变量**：严禁绕过 `RasenEngine` 事务直改 SQLite 表跳过 `IntentionSealStore` 行级 `HMAC-SHA256` 封签或 `AuditChainLedger` 外部锚点更新，否则触发 fail-closed `tamper_blocked` / `anchor_mismatch`。

---

## 3. 核心数据、事件、状态机与 L0 冻结 / SemVer 契约

### 3.1 不可变核心契约（`rasen_fuukin.core.contracts`）

**五大锁定枚举常量**：

- `LOCKED_DOMAINS = ("proj", "infra", "research", "companion", "life")`
- `PIN_KINDS = ("time_window", "state_delta", "event_cue")`
- `INTENTION_STATUSES = ("formed", "watching", "staged", "enacted", "self_cancelled", "expired")`
- `GATE_OUTCOMES = ("break_seal", "whisper_pool", "hold_silent", "self_cancel")`
- `PROVIDER_KINDS = ("matcher", "card_bridge", "stager", "compiler_runner")`

**五大不可变 Dataclass（均 `frozen=True, slots=True`，提供深拷贝 `to_dict()` / `from_dict()` 与有限浮点校验）**：

| 数据类型 | 字段与校验契约 |
|---|---|
| `TriggerPin` | `kind: str`（`PIN_KINDS`）、`target: str`（非空）、`predicate: dict[str, Any]`（深拷贝）、`not_before: str \| None = None`、`expires_at: str \| None = None` |
| `TypedIntention` | `intent_id: str`、`domain: str`（`LOCKED_DOMAINS`）、`title: str`、`scope: str`、`pin: TriggerPin`、`cancel_cues: tuple[str, ...] = ()`、`tags: tuple[str, ...] = ()`、`salience: float = 0.5`（`[0, 1]`）、`urgency: float = 0.5`（`[0, 1]`）、`status: str = "watching"`（`INTENTION_STATUSES`）、`source_card_id: str \| None = None`、`evidence_note: str = ""`、`created_at: str = ""`、`updated_at: str = ""` |
| `StagedBriefing` | `intent_id: str`、`has_delta: bool`、`delta_summary: str`、`raw_facts: dict[str, Any]`（深拷贝）、`estimated_voi: float`（有限数）、`staged_at: str` |
| `WhisperThought` | `thought_id: str`、`intent_id: str`、`domain: str`（`LOCKED_DOMAINS`）、`summary: str`、`staged_payload: dict[str, Any]`（深拷贝）、`tags: tuple[str, ...]`、`salience: float`（`[0, 1]`）、`status: str = "pending"`、`created_at: str = ""` |
| `GateDecision` | `outcome: str`（`GATE_OUTCOMES`）、`net_voi: float`（有限数）、`interruption_cost: float`（`>= 0.0`）、`threshold: float`（有限数）、`reason: str` |

### 3.2 生命周期状态机与 VoI 门控公式

```text
                commit_intention()
  （新建）---------------------------------> [ formed / watching ]
                                                |      ^
                    触发栓到期 + VoI 决策         |      | rearm_repeatable_staged()
               (whisper_pool / break_seal)      v      | （repeatable=True 且冷却 >= 3600s）
                                            [ staged ] +
                                                |
         resolve_intention(非空 evidence_note)   |  或待浮现耳语全部消费完
         （自动结单标记 "whisper_surfaced"）      v
                                           [ enacted ]  （终态；触发 CardBridge 结单回写）

  任意活跃态（formed / watching / staged）：
    - MGR 命中已解决卡片 / 取消线索 / invalid_pin ---> [ self_cancelled ]（终态）
    - 超过 expires_at                             ---> [ expired ]       （终态）
  * 终态记录在 commit_intention() 中默认跳过覆写，除非显式传 allow_reopen=True。
```

**VoI 决策规则（`rasen_fuukin.gate.policy`）**：

- `net_voi = round(briefing.estimated_voi - USER_STATE_COSTS[user_state], 6)`
- 各域阈值初值 `DEFAULT_THRESHOLD = 0.30`，依据 `FEEDBACK_DELTAS = {"accepted": -0.04, "ignored": +0.05, "dismissed": +0.10}` 自校准并夹紧在 `[0.10, 0.90]`。
- 四路判定顺序：
  1. `not briefing.has_delta` -> `hold_silent`（`no_delta_hold_silent`）。
  2. `MemoryGuidedReviewer.review(...)` 命中取消条件 -> `self_cancel`。
  3. 同时满足 `net_voi >= threshold(domain)`、`intent.urgency >= 0.50`（`DEFAULT_BREAK_SEAL_URGENCY_FLOOR`）、`user_state != "dnd"`、24h 剩余预算 `> 0`（`DEFAULT_MAX_DAILY_BUDGET = 5`）且通过 `RunawayCircuitBreaker.allow_break_seal(...)` -> `break_seal`。
  4. 其余情况若 `briefing.estimated_voi >= 0.20`（`DEFAULT_WHISPER_VOI_FLOOR`）-> `whisper_pool`，否则 -> `hold_silent`。

### 3.3 实发与监听事件总表

| 事件名 | 方向 | 触发源 / 监听方 | 载荷形态 |
|---|---|---|---|
| `rasen.intention.committed` | 实发 | `RasenEngine.commit_intention` | `TypedIntention` |
| `rasen.intention.resolved` | 实发 | `RasenEngine.resolve_intention` / `act_on_whisper` / `whisper_for_context` | `TypedIntention` |
| `rasen.turn.ingested` | 实发 | `RasenEngine.ingest_turn` | `dict`（脱敏摄入、自消与编译后报告；不可充当编译前拦截点） |
| `rasen.foresight.synced` | 实发 | `RasenEngine.sync_foresight_cards` | `{"now_iso": str, "synced_ids": list[str]}` |
| `rasen.idle.tick` | 实发 / 监听 | `RasenEngine.idle_tick`（内核实发）；`RasenShinobuPlugin`（宿主总线监听） | `dict`（含 `now_iso`, `user_state`, `due_count`, `break_seal`, `whisper_pool`, `hold_silent`, `self_cancel`, `circuit_breaker_tripped`, `tamper_blocked`, `remaining_budget` 等） |
| `rasen.action.proposed` | 实发 | `RasenEngine.propose_action` | `dict`（L0/L1/L2 动作提案） |
| `rasen.action.decided` | 实发 | `RasenEngine.decide_action` | `dict`（审批/拒绝裁决结果） |
| `rasen.gate.feedback` | 实发 | `RasenEngine.record_feedback` / `act_on_whisper` | `dict`（域、反馈类别与校准后阈值） |
| `rasen.break_seal` | 宿主桥实发 | `RasenShinobuPlugin._dispatch_break_seals` | `dict`（逐条破封项；同步触发 `on_break_seal` 回调） |
| `rasen.sandbox.attach` | 监听（声明式插槽；需宿主显式 `emit`） | `BuiltinProbesPlugin` 及外部探针桥（如 `JizaiRasenPlugin`）；注：`RasenEngine` 默认直接挂载内置探针而不自动发射此事件 | `FuzetsuSandbox` 或 `{"sandbox": FuzetsuSandbox}` |
| `roi.record` | 监听（声明式插槽；调用方/插件可 `emit`） | `RoiLedgerPlugin`（注：`RasenEngine` 直接调用 `self.roi.record_event(...)`；此钩子供解耦调用方记账） | `dict`（小模型算力消耗与节省旗舰 Token 记账项） |
| `before_turn`, `done`, `schedule_created`, `memory_search`, `rasen.session.start` | 宿主总线监听 | `RasenShinobuPlugin.register_hooks` | 宿主事件字典或 dataclass `Event` |
| `render_status_lines` | 宿主总线监听 | `StarPanelBridgePlugin.register_hooks` | 返回格式化星盘状态摘要行列表 |

### 3.4 存储迁移、沙箱物理限制、L0 冻结与 SemVer 契约

- **存储迁移契约（`storage/`）**：单一 WAL 连接中枢 `RasenSQLiteHub`（`threading.RLock` + 可重入 `SAVEPOINT`）；当前 `CURRENT_SCHEMA_VERSION = 3`（全 Unicode NFKD + CJK 双字 `FTS5` 与 `probe_snapshots`）。升级前自动生成一致性 `<db>.pre_mig.bak` 备份快照，异常时无损回滚并抛出 `SchemaMigrationError`。
- **封绝沙箱契约（`fuzetsu/sandbox.py`）**：严格只允许 `read_only=True` 探针（传 `False` 抛 `ValueError`）。默认物理硬限：`default_timeout_sec=3.0`、`max_inflight=16`、`max_inflight_per_target=2`、`max_fact_depth=6`、`max_fact_items=1024`、`max_fact_bytes=65536`；连续超时 `timeout_circuit_threshold=3` 次触发 `timeout_circuit_cooldown_sec=30.0` 熔断（`closed -> open -> half_open -> closed`）。结果状态枚举：`("ok", "timeout", "error", "busy", "circuit_open", "invalid_result", "default_ready", "cancelled", "closed")`。
- **L0 冻结契约**：
  - `TorchPicker`：`PICKER_L0_SYSTEM_PROMPT` 字节级冻结，指纹为 `PICKER_L0_SHA256 = "fb31d5e2ceee"`。
  - 宿主对话：`RasenShinobuPlugin.inject_trailing_whispers` 深拷贝消息列表后，仅在末尾追加 `{"role": "user", "name": "rasen_whisper", ...}`，零触碰 `messages[0]`。
- **SemVer 兼容性（`0.7.x`）**：`0.7.x` 序列内保持 5 锁定域、5 个核心不可变 dataclass、`PROVIDER_KINDS`、`HookBus` 异常隔离语义、`MCP_PROTOCOL_VERSION = "2024-11-05"` 及存量数据库向前迁移的完全向后兼容。

---

## 4. 嵌合挂载点与异常降级矩阵

### 4.1 `entry_points` 发现组与八大内置插件

- **内部插件发现组**：`entry_points(group="rasen_fuukin.plugins")`，由 `RasenKernel.load_plugins()` 扫描装配。
- **8 个官方可选内置插件**（可用 `RASEN_FUUKIN_DISABLE_PLUGINS=1` 全局关闭，或用 `RASEN_FUUKIN_DISABLED_PLUGINS` 按名精准剔除）：
  - `builtin_probes`（`fs_snapshot`、`sqlite_ro`、`loopback_json` 只读现世探针）
  - `pm_bench`（PM-Bench v2.0 12 维基准靶场与 `--fail-below` CI 门禁）
  - `companion`（非破坏性 MCP 客户端配置装配器）
  - `roi_ledger`（7 位小数反主动税 USD 算力账本）
  - `epoch_vault`（双向 `SHA-256` 只增不删纪元冷库 + CAS 热库清理）
  - `thermal_radar`（Win32 共享尾读、250s KV 余温冷却与 180K/200K 上下文悬崖雷达）
  - `hybrid_matcher`（纯标准库 `PPR` 共现图扩散 + 中英口语别名投影 + `RRF`）
  - `bootstrap_importer`（`SHA-256` 幂等存量任务包、交接草稿与 JSONL 导入器）
- **对外宿主挂载点**（`pyproject.toml`）：
  - `shinobu.plugins`：`rasen_fuukin = "rasen_fuukin.bridges.shinobu:create_plugin"`
  - `acerola_orion.plugins`：`rasen_fuukin = "rasen_fuukin.bridges.star_panel:create_plugin"`

### 4.2 微内核三插槽与四类 Provider

`RasenKernel.register_plugin(plugin)` 按固定顺序探测并调用三个可选插槽：
1. `register_cli(kernel)` -> `kernel.register_cli(name, handler, ...)`
2. `register_hooks(kernel)` -> `kernel.register_hooks(event, handler, priority=100)`
3. `register_providers(kernel)` -> `kernel.register_providers(kind=..., name=..., provider=...)` 或关键字 `matcher=` / `card_bridge=` / `stager=` / `compiler_runner=`

- **失败原子回滚**：注册前先对 CLI 映射、Provider 桶、默认 Provider 映射及 `HookBus` 条目拍快照；任一插槽抛异常即全量原子回滚，并记录 `PluginRecord(status="failed", error=...)`，绝不污染内核或中断后续插件。
- **优先级隔离总线**：`HookBus.emit` 按 `(priority, order)` 升序调用，单监听器的异常隔离记录在 `HookEmitResult.errors`。
- **编译器 Runner 优先级（`RasenEngine`）**：显式 `picker` > 显式 `compiler_runner` > `SecretVault("flash_endpoint")` 自动通电 `HttpOpenAICompatRunner` > `kernel.get_provider("compiler_runner")` > 裸核 `TorchPicker(runner=None)`（`mode="heuristic"`）。

### 4.3 五大零耦合外部桥、Stdio MCP 与 CLI

- **Stdio MCP（`bridges/mcp_stdio.py`）**：
  - `MCP_PROTOCOL_VERSION = "2024-11-05"`、`SERVER_NAME = "rasen-fuukin"`、`SERVER_VERSION = "0.7.0"`。
  - 双帧兼容：`auto` / `ndjson` / `content-length`；硬限 `MAX_MESSAGE_BYTES = 16 MiB`、`MAX_HEADER_LINE_BYTES = 64 KiB`、`MAX_HEADER_COUNT = 64`；致命帧失步立即停机。
  - **默认暴露 5 工具**：`rasen_commit_intent`、`rasen_whisper_surface`、`rasen_idle_tick`、`rasen_resolve_intent`、`rasen_pulse`（**包含写状态工具，非纯只读服务**）。
  - **`--include-v2`（暴露 7 工具）**：追加 `rasen_ingest_turn`、`rasen_verify_audit`。
- **零时迷子记忆桥（`bridges/reiji.py`）**：将外部前瞻卡片双向投影为 `foresight:<card_id>` `time_window` 意图，接入 MGR 消重，并在意图 `enacted` 结单时回写 `append_turn("rasen:resolved", "assistant", ..., origin_trust="assistant", sanitize=True)`。
- **伴侣宿主桥（`bridges/shinobu.py`）**：声明 `superseded_builtin_tools = ("schedule_reminder", "list_reminders")` 屏蔽旧提醒工具；注册 15s 节流主动气泡传感器；`before_turn` 仅尾部追加 `name="rasen_whisper"` 绝不触碰 `messages[0]`（默认 `consume=True`，会在宿主预算裁决前将耳语标记 `surfaced` 并可能推进意图 `enacted` 结单；合体/预算仲裁宿主须传 `"consume": False` 并按显式反馈结单）；`done` 走有界异步入队（`maxsize=256`，助手文本锁死 `auto_compile=False`）；破封项外发 `rasen.break_seal`。
- **桌面星盘与系统托盘（`bridges/star_panel.py`, `bridges/win_tray.py`）**：`StarPanelBridgePlugin` 提供异步 Tk 操控台、`render_status_lines` 摘要行与宿主 `rasen` 子命令；`RasenTrayController` 封装 Win32 无声破封气球与跨平台 `HeadlessTraySink` 降级。
- **CLI（`rasen`，共 20 组顶级子命令）**：`status`、`pin`、`ingest`、`tick`、`whisper`、`feedback`、`audit`、`bench`、`companion`、`mcp`（含 `--include-v2`）、`presence`、`vault`、`approvals`、`serve`、`roi`、`epoch`、`radar`、`daemon`、`import`、`migrate`。

### 4.4 裸核与异常降级矩阵

| 场景 / 异常条件 | 实测降级行为（零崩溃） |
|---|---|
| `RASEN_FUUKIN_DISABLE_PLUGINS=1` 或未挂载 `matcher` | `RasenEngine` 退回 `sparse_similarity`；裸构造 `ThoughtReservoir` 默认退回 `bigram_cosine_similarity`。 |
| 未挂载 `stager` 或目标未注册探针 | 走 `FuzetsuSandbox.stage`；未注册目标直接产出 `StagedBriefing(has_delta=True, raw_facts={"probe_status": "default_ready", ...}, estimated_voi=0.5*(salience+urgency))`。**注意**：`default_ready` 仅表示无探针提供实测证据；依赖 JRP 实测的联合链路必须核验真实探针值，严禁把 `default_ready` 耳语误判为探针实测通过。 |
| `card_bridge=None` 或未安装 `reiji_maigo` | `sync_foresight_cards()` 返回 `[]`；跳过 MGR 外部卡片消重；`record_intention_resolved()` 静默返回 `False`。 |
| `compiler_runner=None` | `TorchPicker` 走纯规则双语启发式，输出 `CompileReport.mode == "heuristic"`。 |
| 已挂载 `compiler_runner` 但调用超时/抛错/输出非 JSON | `TorchPicker` 自动捕获并降级回规则启发式，标记 `CompileReport.mode == "fallback"`。 |
| 插件注册任一插槽抛异常 | CLI、Provider 与 `HookBus` 原子快照回滚，登记 `PluginRecord(status="failed")`，其余插件照常加载。 |
| `HookBus.emit` 中单个监听器抛异常 | 异常被捕获写入 `HookEmitResult.errors`，后续监听器与主链路继续执行。 |
| 探针超时 / 报错 / 返回非法载荷 / 超字节预算 / 并发满载 | `FuzetsuSandbox` 返回 `has_delta=False, estimated_voi=0.0` 与诊断 `probe_status`；单 target 连续超时 3 次熔断 30 秒。 |
| 数据库行级封签遭篡改或审计链被截断 | 严格 fail-closed：`idle_tick` 拦截执行并记入 `tamper_blocked`（绝不洗白封签）；`verify_audit()` 报告 `anchor_mismatch`。 |
| 非 Windows 平台或无桌面环境 | `RasenWinTray` 自动降级 `HeadlessTraySink`；`SecretVault` 降级 POSIX `0600` 文件存储。 |

---

## 5. 最小可跑拼装范例与快速排障速查

### 5.1 纯裸核临时目录单用（零插件、可独立实跑）

以下脚本使用临时隔离目录与 `RASEN_FUUKIN_DISABLE_PLUGINS=1`，可直接用 `python -B` 独立执行：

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

        # 深度心流成本 0.55 使 net_voi (0.75 - 0.55 = 0.20) 低于默认阈值 0.30，
        # 因此 VoI 闸门自动沉入 whisper_pool，不粗暴打断用户心流。
        tick = engine.idle_tick(now_iso="2026-12-07T10:00:00Z", user_state="deep_flow")
        assert len(tick["break_seal"]) == 0
        assert len(tick["whisper_pool"]) == 1

        # 后续对话聊到相关话题时在尾部浮现耳语，并自动结单为 enacted。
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

### 5.2 外部自定义只读探针 + 二代 Slot B `stager` Provider 与 Hook 挂载

演示向 `RasenKernel` 注册自定义插件（Slot B `stager` 包装器 + `rasen.idle.tick` 监听器），并在 `RasenEngine` 上挂载自定义 `read_only=True` 探针：

```python
import tempfile
from dataclasses import replace
from pathlib import Path

from rasen_fuukin import RasenEngine, RasenKernel, StagedBriefing, TriggerPin, TypedIntention


class DenoisingStagerPlugin:
    """外部自定义插件范例：挂载 Slot B（stager 包装器）与 idle_tick Hook。"""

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

        # idle 成本 0.10 => net_voi = 0.90 - 0.10 = 0.80 >= 0.30 => 触发 break_seal
        report = engine.idle_tick(now_iso="2026-12-07T11:00:00Z", user_state="idle")
        assert len(report["break_seal"]) == 1
        briefing_facts = report["break_seal"][0]["briefing"]["raw_facts"]
        assert briefing_facts["ci_status"] == "passed"
        assert briefing_facts["denoiser_slot"] == "slot_b_passthrough"
        assert len(plugin.tick_reports) == 1
        print("5.2 custom probe + Slot B stager OK:", report["break_seal"][0]["briefing"]["delta_summary"])
```

### 5.3 快速排障与集成避坑速查

| 现象 / 异常 | 根因定位 | 排查与修复方案 |
|---|---|---|
| 助手回复反复触发新意图（自编译死循环） | 宿主 `done` 事件将助手文本放进通用 `content`/`turns[]` 且未标 `role="assistant"`。 | 将助手回复放入 `assistant_message`/`response`/`reply` 或显式设置 `role="assistant"`，锁定 `auto_compile=False`。 |
| 触发栓已到期却没有 `break_seal` 破封 | 当前 `user_state` 为 `deep_flow`（`0.55`）或 `dnd`（`9.99`）、`urgency < 0.50`、24h 5 次预算已耗尽，或 `RunawayCircuitBreaker` 处于 300s 冷却期。 | 检查 `tick["whisper_pool"]`、`tick["remaining_budget"]` 与 `tick["circuit_breaker_tripped"]`；确认非 `dnd` 后按需调高 `urgency` 或记录正向反馈。 |
| `resolve_intention(..., status="enacted")` 报 `ValueError` | `enacted` 结单强制要求提供非空 `evidence_note` 留痕。 | 传入具体完成凭据字符串（如提交哈希、测试结论或用户确认说明）。 |
| 隔离目录下 `ReijiCardBridge` 自动探测失败 | 显式传入自定义 `home` 且未设 `REIJI_MAIGO_HOME` 时，仅探测 `home.parent / "reiji_maigo"`。 | 显式配置环境变量 `REIJI_MAIGO_HOME`，或直接向 `RasenEngine(card_bridge=...)` 传入桥接实例。 |
| 多进程运行内置探针时重复报相同增量 | 自定义实例化 `ProbeStateCache()` 未传入共享 `RasenSQLiteHub`，退化为单进程内存字典。 | 传入 `ProbeStateCache(hub=engine.db_hub)` 或复用 `RasenEngine` 默认挂载的 SQLite `probe_snapshots` 表。 |
| 未传 `state_map` 时 `state_delta` 意图每轮都被执行 | 目标已注册在 `FuzetsuSandbox`，滚筒仓按设计放行交由探针自判。 | 自定义探针必须保持严格只读与幂等，自行比对快照摘要后仅在真实变化时返回 `has_delta=True`。 |
| 沙箱返回 `probe_status="invalid_result"` 或 `"circuit_open"` | 返回结构违反深度（`<=6`）/项数（`<=1024`）/字节（`<=64 KiB`）/有限浮点规则，或连续超时 3 次触发 30s 熔断。 | 调用 `engine.sandbox.status()` 排查；确保返回纯 JSON 扁平字典，长耗时探针启用 `cooperative=True`。 |
| 出现 `tamper_blocked` 或 `verify_audit()` 报 `anchor_mismatch` | 外部工具绕过 `RasenEngine` 直接修改了 `rasen.db`，或篡改/删除了 `<db>.audit_anchor`。 | 严禁直改底层数据库表；使用经签名验证的 `vault export` 归档包或 `epoch_vault` 恢复。 |
| MCP 客户端看不到 `rasen_ingest_turn` 或帧解析断连 | 默认 `rasen mcp` 仅暴露 5 个核心工具；单帧超 `16 MiB` 或向 `stdout` 混写日志会导致致命帧失步。 | 改用 `rasen mcp --include-v2` 暴露全部 7 工具；所有诊断日志严格输出至 `stderr`。 |
| Windows 下清理临时目录报 `PermissionError` | `RasenEngine` 的 SQLite WAL 连接尚未关闭就退出 `TemporaryDirectory`。 | 始终使用 `with RasenEngine(...) as engine:` 上下文管理（或先调用 `engine.close()`）。 |
