<h1 align="center">Rasen-Fuukin（螺旋风琴）</h1>

<p align="center">
  <strong>v0.5.1</strong> — Proactive Intention Cylinder, Break-Seal VOI Gate &amp; Whisper Reservoir Microkernel
</p>

<p align="center">
  <a href="https://github.com/zanex-dev/rasen-fuukin/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/zanex-dev/rasen-fuukin/actions/workflows/ci.yml/badge.svg" /></a>
  <img alt="Version 0.5.1" src="https://img.shields.io/badge/Version-0.5.1-38bdf8?style=flat-square" />
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-38bdf8?style=flat-square&logo=python&logoColor=white" />
  <img alt="Dependencies: Zero" src="https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-10b981?style=flat-square" />
  <img alt="Architecture: 5-Core 5-Bridge 8-Plugin" src="https://img.shields.io/badge/Architecture-5--Core%20%C3%97%205--Bridge%20%C3%97%208--Plugin-0f172a?style=flat-square" />
  <img alt="Clean-Room Verified" src="https://img.shields.io/badge/Clean--Room-Verified-f43f5e?style=flat-square" />
  <a href="./LICENSE"><img alt="License: PolyForm Noncommercial 1.0.0" src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-6366f1?style=flat-square" /></a>
</p>

<p align="center">
  <a href="#中文说明">中文说明</a> · <a href="#english-documentation">English Documentation</a>
</p>

---

<a id="中文说明"></a>

## 中文说明

### 1. 转生自在式设计理念（Philosophy）

**螺旋风琴（Rasen-Fuukin）** 是一个纯 Python 标准库打造的**主动记忆与前瞻意图调度微内核**，设计灵感致敬「存在转生自在式」的时空流转意象与机械八音盒的**螺旋音筒（Pinned Cylinder）**原理：

- **告别被动失忆**：传统对话 Agent 只在被追问时才被动检索历史（Passive RAG），用户说过「下周提醒我复核部署配置」或「等 CI 变绿再通知我」，一旦切窗便石沉大海。
- **拒绝暴力弹窗**：传统定时脚本（Cron / Webhook）只管到点硬打断，无视用户当前是否处于深度专注状态，也缺乏上下文收敛能力，很快沦为通知噪音。
- **螺旋风琴范式**：将未来意图铸造成刻录在旋转音筒上的**音钉（TriggerPin）**。引擎在后台静默巡检，经由只读封绝探针感知现实变化，再通过**乘法显著性**与**破封闸门（Break-Seal VoI Gate）**权衡净信息价值与每日打扰预算——
  - 价值极高且时机成熟时，**破封直达（`break_seal`）**；
  - 有价值但无需立刻打断时，沉入**耳语蓄水池（`whisper_pool`）**，等用户下次聊到相关话题时在对话尾部自然浮现（零污染 L0 系统前缀），并在全部低语消费完毕后自动闭环核销或周期复挂；
  - 时机未到则**按兵不动（`hold_silent`）**；
  - 检测到目标已被解决或取消线索成立，则优雅**自消核销（`self_cancel`）**。

> **视觉色系**：延续深空夜蓝（`#0f172a`）× 湛蓝 Azur（`#38bdf8`）× 绯红火粉（`#f43f5e`）× 翡翠核销绿（`#10b981`），呈现克制、精密且具仪式感的主动调度星盘。

---

### 2. v0.5.1 真闭环全栈架构（5 Cores × 5 Bridges × 8 Plugins）

```mermaid
flowchart LR
    subgraph Bridges_In["外接感知与双向五桥 (5 Bridges)"]
        B1["双向记忆卡片桥 (Reiji Bridge)"]
        B2["伴侣宿主桥 (Shinobu Bridge)"]
        B3["MCP 协议桥 (Stdio MCP)"]
        B4["桌面星盘桥 (StarPanel)"]
        B5["无声破封托盘 (Win32 Tray)"]
    end

    subgraph Microkernel["螺旋风琴微内核与共享存储 (5 Cores + SQLiteHub)"]
        C1["微内核底座 & RasenSQLiteHub (WAL + v2 迁移)"]
        C2["螺旋音筒 (Intention Cylinder & 周期复挂)"]
        C3["封绝只读沙箱 (Fuzetsu Sandbox)"]
        C4["破封 VoI 闸门 & ROI 自动记账"]
        C5["耳语蓄水池 (Whisper Reservoir + PPR 混合召回)"]
    end

    B1 <-->|"同步前瞻卡 / 结单回写"| C2
    B2 <-->|"尾部耳语注入 / 破封外推"| C5
    B3 <--> C1
    B4 <--> C1
    C4 -->|"break_seal"| B5
    C4 -->|"break_seal"| B2

    C1 --- C2
    C2 -->|"到期/事件/状态触发"| C3
    C3 -->|"只读事实增量简报"| C4
    C4 -->|"whisper_pool"| C5
    C5 -->|"消费结单 / 周期复挂"| C2
    C4 -->|"self_cancel / hold_silent"| C2
```

#### v0.5.0 核心新特性（True Wiring & Hardening）

- **共享 SQLite WAL 中枢与安全迁移（`storage/`）**：`RasenSQLiteHub` 以单连接 + `threading.RLock` + 可重入 `SAVEPOINT` 事务消除并发 `SQLITE_BUSY`；`ensure_migrated()` 在存量库升级前自动生成 `.pre_mig.bak` 快照，任意步骤异常自动原样回滚（当前 `PRAGMA user_version = 2`，幂等维护 `fire_count` / `last_fired_at`）。
- **`Vault → Picker` 自动通电**：在本地 DPAPI/`0600` 保险箱存入 `flash_endpoint`（及可选 `flash_api_key` / `flash_model`）后，`RasenEngine` 启动自动装配 `HttpOpenAICompatRunner` 注入「拾火者」编译器 `TorchPicker`，免手动胶水代码。
- **`RoiLedger` 7 位小数全自动记账**：`ingest_turn` 在 Runner 模式下自动估算 L0 缓存 / 输入 / 输出 Token 计入小模型成本；`idle_tick` 每条 `break_seal` / `whisper_pool` / `self_cancel` 自动记录 `saved_flagship_tokens` 收益，实时防范「主动税」。
- **`staged` 僵尸根治与周期栓复挂**：`whisper_for_context(consume=True)` 消费完某母意图全部待浮现低语后，一次性栓自动 `mark_enacted(..., "whisper_surfaced")`、重签行级 `HMAC-SHA256` 封签并反向回调 `card_bridge.record_intention_resolved`；周期栓（`predicate={"repeatable": True}`）自动复挂回 `watching`；破封周期栓可通过 `rearm_repeatable_staged(now_iso)` 与 `idle_tick` 按冷却时间自动复挂。
- **八大官方可选内置插件（支持 `RASEN_FUUKIN_DISABLE_PLUGINS=1` 一键切回裸核）**：
  1. `builtin_probes`：只读现世探针（Git / 文件 / 进程 / 回环健康检查）
  2. `pm_bench`：`PM-Bench` 6 维虚拟周前瞻对抗靶场
  3. `companion`：非破坏性 MCP 客户端伴侣装配器
  4. `roi_ledger`：7 位小数反主动税算力经济学账本
  5. `epoch_vault`：只增不删双向 `SHA-256` 校验纪元冷库
  6. `thermal_radar`：Win32 共享尾读 + 250s KV 余温冷却 / 180K–200K 上下文悬崖雷达
  7. `hybrid_matcher`：纯标准库 `PPR` 共现图扩散 + 中英口语别名投影 + `RRF` 混合匹配器（支持「声音克隆 ↔ tts/indextts」零字面重合召回，完全无关严格返回 `0.0`）
  8. `bootstrap_importer`：`SHA-256` 指纹幂等去重的存量任务包（`.agents/tasks/`）、交接草稿（`.agents/checkpoints/`）与会话 JSONL 冷启动导入器（物理跳过媒体文件、`.user_uploaded` 与软链/重解析点）
- **真双向伴侣与记忆桥接**：
  - `bridges/shinobu.py`：提供 `inject_trailing_whispers(messages, ...)` 在对话序列尾部追加耳语提示块（100% 零污染 L0 系统前缀），并在 `before_turn` / `idle_tick` 中实现无自环尾部浮出与 `rasen.break_seal` 破封外推。
  - `bridges/reiji.py`：新增 `record_intention_resolved(intent, now_iso=...)`，在意图 `enacted` 结单时反向回写外部记忆流水。

---

### 3. 乘法显著性公式与破封决策模型

为彻底避免线性加权打分中「基础权重高但语境无关/用户极忙却仍弹窗」的噪音缺陷，螺旋风琴采用**乘法显著性（Multiplicative Salience）**与**净信息价值（Net VOI）**耦合机制：

$$S_{\text{eff}} = S_{\text{base}} \times U_{\text{urgency}} \times R_{\text{context}} \times D_{\text{focus}}$$

$$\text{NetVOI} = V_{\text{briefing}} \cdot S_{\text{eff}} - C_{\text{interrupt}}(\text{user\_state}) - \tau_{\text{domain}}$$

| 裁决结果 | 触发条件 | 引擎行为 |
|---|---|---|
| **`break_seal`**（破封直达） | 净收益越过域阈值且当日仍有剩余打扰预算（过熔断阀） | 意图进入 `staged`，扣减预算、记 ROI 收益，外推破封简报至托盘/宿主 |
| **`whisper_pool`**（入池低语） | 具备信息价值但打扰成本偏高或预算/熔断收紧 | 意图进入 `staged`，记 ROI 收益，存入耳语池静待语境浮现并自动消费结单/复挂 |
| **`hold_silent`**（按兵不动） | 增量不足或时机未成熟 | 保持监听态，不消耗打扰预算 |
| **`self_cancel`**（自消核销） | 探针确认目标已完成或取消线索触发 | 自动流转至 `self_cancelled`，记 ROI 收益，免除无效打扰 |

---

### 4. 快速上手（Quick Start）

#### 环境安装（零第三方依赖，Python 3.10+）

```powershell
pip install -e . --no-deps
```

#### 命令行速查（20 个内置子命令）

```powershell
# 查看工业级脉搏面板（含版本、Schema 版本、ROI 账本、纪元冷库、热雷达）
rasen status

# 一键幂等导入当前工作区 .agents/tasks 与 .agents/checkpoints 存量待办
rasen import
rasen import tasks ./.agents/tasks --domain proj
rasen import transcript ./transcript.jsonl

# 检查或执行幂等 SQLite user_version 迁移
rasen migrate --status
rasen migrate

# 配置本地保险箱实现 Vault -> TorchPicker 自动通电
rasen vault set-secret flash_endpoint "http://127.0.0.1:8000/v1/chat/completions"
rasen vault set-secret flash_model "flash"

# 录入意图、静默脉冲巡检、耳语浮现、反主动税账本与 6 维靶场验收
rasen ingest "下周提醒我复核声音克隆服务部署配置"
rasen tick --user-state normal
rasen whisper "今天聊聊 indextts 部署"
rasen roi status
rasen bench run
```

#### Python API 调用示例

```python
from rasen_fuukin import RasenEngine

with RasenEngine(home="./.rasen_home", max_daily_budget=5) as engine:
    # 1. 捕获前瞻意图（若保险箱配了 flash_endpoint 则自动通电 Runner 并自动记 ROI 成本）
    engine.ingest_turn("等 indextts 回归测试变绿后提醒我核对声音克隆配置")

    # 2. 后台静默脉冲巡检（自动记录 break_seal / whisper_pool / self_cancel 的 ROI 收益）
    report = engine.idle_tick(user_state="normal")

    # 3. 语境耳语浮现（8 大插件启用时自动由 HybridRasenMatcher 支持中英跨表述召回）
    #    consume=True 消费完母意图全部待浮现低语后，自动结单或按 repeatable 复挂
    whispers = engine.whisper_for_context("帮我看看语音合成进度", top_k=3)

    # 4. 周期破封栓按冷却复挂 & 核验防篡改哈希链/行级封签
    rearmed = engine.rearm_repeatable_staged()
    print(engine.render_pulse_banner())
```

---

### 5. 洁净室与双模安全保障（Clean-Room & Dual-Mode）

- **100% Python 标准库**：`pyproject.toml` 中 `dependencies = []`，仅依赖 Python 3.10+ 标准库。
- **裸核 / 全插件双模切换**：设置 `RASEN_FUUKIN_DISABLE_PLUGINS=1` 时零外部与内置插件加载，核心五核 + 安全装甲照常全量运行；支持 `RASEN_FUUKIN_DISABLED_PLUGINS` 精细化单插件禁用。
- **防篡改纵深防御**：SHA-256 哈希链审计账本 + 行级 `HMAC-SHA256` 封签 + `DPAPI/0600` 密钥保险箱 + `L0/L1/L2` 动作审批铁闸 + 独占回环反重放网关 + 软链/二进制媒体物理免疫。

---

<a id="english-documentation"></a>

## English Documentation

### 1. Overview & Philosophy

**Rasen-Fuukin (v0.5.1)** is a zero-dependency, Python-stdlib microkernel for **proactive intention scheduling, low-interruption memory surfacing, and anti-proactivity-tax economics**. Modeled after a mechanical **pinned cylinder** music organ:

- **Beyond Passive RAG**: Captures commitments, conditional follow-ups, and unfinished workspace tasks as typed `TriggerPin` entries rather than forgetting them across sessions.
- **Beyond Noisy Cron**: Evaluates read-only deltas inside a timeout-guarded `FuzetsuSandbox` and gates every notification through multiplicative salience, Net VOI, user flow presence, and a hard daily interruption budget (`break_seal`, `whisper_pool`, `hold_silent`, `self_cancel`).

---

### 2. What's New in v0.5.1 (True Wiring & Hardening)

- **Shared SQLite WAL Hub & Safe Migrations (`rasen_fuukin.storage`)**: `RasenSQLiteHub` serializes access through a single connection with `threading.RLock` and nested `SAVEPOINT` transactions; `ensure_migrated()` creates a `.pre_mig.bak` snapshot before upgrading existing databases to `user_version = 2` and restores automatically on error.
- **Automatic `Vault → TorchPicker` Wiring**: Storing `flash_endpoint` (plus optional `flash_api_key` and `flash_model`) in `SecretVault` automatically wires `HttpOpenAICompatRunner` into `TorchPicker` on engine startup.
- **Automatic 7-Decimal ROI Accounting**: `ingest_turn()` logs estimated Runner token costs, and `idle_tick()` automatically logs `saved_flagship_tokens` for every `break_seal`, `whisper_pool`, and `self_cancel` event.
- **Complete `staged` Lifecycle & Repeatable Re-Arming**: Consuming the last pending whisper of a `staged` intention automatically marks one-shot intentions `enacted` (`evidence_note="whisper_surfaced"`, HMAC resealed, and written back via `card_bridge.record_intention_resolved`), or re-arms `repeatable` intentions back to `watching`. Repeatable break-seal pins re-arm cleanly via `rearm_repeatable_staged(now_iso)` after cooldown.
- **8 Built-in Optional Plugins** (all toggleable via `RASEN_FUUKIN_DISABLE_PLUGINS=1`): `builtin_probes`, `pm_bench`, `companion`, `roi_ledger`, `epoch_vault`, `thermal_radar`, `hybrid_matcher` (stdlib PPR co-occurrence diffusion + bilingual alias projection + RRF), and `bootstrap_importer` (SHA-256 deduplicated importer for `.agents/tasks/`, `.agents/checkpoints/`, and `transcript.jsonl`).
- **Bidirectional Host Bridges**: `bridges/shinobu.py` appends trailing whisper hints without touching L0 system prompts and emits `rasen.break_seal` notifications; `bridges/reiji.py` writes enacted resolutions back to external memory streams.

---

### 3. Quick Start

```powershell
pip install -e . --no-deps
rasen status
rasen import
rasen migrate --status
rasen bench run
```

```python
from rasen_fuukin import RasenEngine

with RasenEngine(home="./.rasen_home", max_daily_budget=5) as engine:
    engine.ingest_turn("Follow up on the benchmark report tomorrow morning.")
    tick_report = engine.idle_tick(user_state="normal")
    hits = engine.whisper_for_context("benchmark report", top_k=3)
    print(engine.render_pulse_banner())
```

---

### 4. Clean-Room & Security Guarantees

- **100% Python Standard Library**: Zero third-party runtime dependencies (`dependencies = []`), Python 3.10+.
- **Dual-Mode Verifiable**: Full test suite passes identically under both `RASEN_FUUKIN_DISABLE_PLUGINS=1` (bare microkernel) and `RASEN_FUUKIN_DISABLE_PLUGINS=0` (all 8 plugins enabled).
- **Tamper-Evident Local-First Security**: SHA-256 hash-chained audit ledger, per-row HMAC-SHA256 intention seals, DPAPI/`0600` secret vault, L0/L1/L2 action approval gate, exclusive loopback anti-replay server, and symlink/binary-media immunity.

---

### 5. `zanex-dev` 生态联动 / Ecosystem

- **[Reiji-Maigo（零时迷子）](https://github.com/zanex-dev/reiji-maigo)** — 双层工作记忆、双时态记忆卡与无头三蜂微内核 / Dual-layer working memory, bitemporal `MemoryCard` & headless 3-bee microkernel
- **[Acerola-Orion（猎户座）](https://github.com/zanex-dev/acerola-orion)** — 本地星盘遥测、Token 账本、保险箱与守护微内核 / Local star-panel telemetry, token ledger, vault & guard microkernel
- **[Shinobu（忍野忍白帽底座）](https://github.com/zanex-dev/shinobu)** — 零依赖情感记忆与伴侣微内核 / Zero-dependency companion & host bridge microkernel
- **[Agent-Blindfold](https://github.com/zanex-dev/agent-blindfold)** — 面向 Coding Agent 的媒体隐私物理护盾 / Physical media-privacy shield for coding agents

---

## 📜 开源协议与商业授权 / License & Commercial Authorization

本项目采用 **[PolyForm Noncommercial License 1.0.0](./LICENSE)**（[官方协议原文](https://polyformproject.org/licenses/noncommercial/1.0.0)）发布：

- **非商业用途免费**：个人学习、独立开发者工作流、学术研究、教育机构、公共科研组织与非营利公益组织可免费使用与二次开发。
- **商业用途须事先书面授权**：任何商业部署、企业内部生产使用、付费产品集成或商业 SaaS 托管，均须事先获得作者书面授权。

Released under the **[PolyForm Noncommercial License 1.0.0](./LICENSE)** ([official text](https://polyformproject.org/licenses/noncommercial/1.0.0)):

- **Free for Noncommercial Use**: Personal study, individual developer workflows, academic research, educational institutions, public research organizations, and non-profit charities.
- **Commercial Use Requires Prior Written Authorization**: Any commercial deployment, enterprise internal production use, paid product integration, or commercial SaaS hosting requires prior written authorization from the author.

> Copyright (c) 2026 zanex — Commercial use requires prior written authorization from the author.
