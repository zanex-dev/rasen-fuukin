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
  <a href="README.md"><strong>English</strong></a> · <a href="README_ZH.md"><strong>简体中文</strong></a> · <a href="PROTOCOL_ZH.md">协议与集成规范</a> (<a href="PROTOCOL.md">Protocol EN</a>) · <a href="AGENTS.md">架构与模块导览</a> · <a href="CHANGELOG_ZH.md">更新日志</a>
</p>

**Rasen-Fuukin（螺旋风琴）** 让你的 AI 助手**记住你随口交代的待办和条件**——平时安安静静守在后台，只在真正满足条件、而且合适的时候轻声提醒你，**不刷屏、不打断专注，也不靠定时轮询白烧 Token**。

- **记条件，不只是定死闹钟**：你说“等测试变绿提醒我核对配置”，换了聊天窗口也不会忘；如果你自己提前做完了，它会自动核销，不会冒出过时的僵尸提醒。
- **会看时机、不打断心流**：你正在深度专注时它不会硬弹窗，而是先把提醒悄悄存起来，等你下次聊到相关话题时顺嘴提一句，同时不破坏对话缓存、不多烧旗舰模型费用。
- **零外部依赖、后台只读更放心**：纯 Python 自带标准库运行，默认不连外网、不强制调大模型，后台检查文件或状态时严格只读，绝不会背着你偷改文件或乱跑命令。
- **快速上手**：直接跳到下方 [60 秒快速上手](#quick-start) 装起来试用，一键接入 Antigravity、Claude Code、Cursor 等 AI 编程工具。

> **⚠️ 初代原型说明与使用边界**：
> 1. **初代原型机（Gen-1 · `v0.7.0`）**：目前条件记录、后台巡检与低打扰提醒全链路已经跑通，但它仍是**第一代实验性原型**，后续会结合真实日常使用反馈**大刀阔斧地迭代重构**，并非最终定型版。
> 2. **适用节奏与多窗并发边界**：它定位为异步个人助手的日常节奏，**不适合超长上下文大水漫灌式的工作流**；更重要的是，目前**解决不了同一工作区同时开多个窗口并并行跑执行窗导致的超高过程噪声问题**——现有的“打扰时机判断”和“历史去重”只能在下游少弹窗，没法在源头洗掉多窗并发产生的大量杂音。上游降噪同样留给后续独立的**前置降噪过滤器（V2 Filter）**模块处理。
> 3. 技术边界与预留插槽定义见 [协议与集成规范（`PROTOCOL_ZH.md`）](PROTOCOL_ZH.md) 第 2 节。

> 💡 **阅读提示**：分割线以上尽量用大白话讲清它能干嘛、怎么上手；分割线以下是偏深入的原理、架构与安全细节。如果看到任何没看懂的术语或机制，直接把本页或协议文件发给你的 AI 助手，让它用白话给你讲清楚就行。如果你是来接入、审计或二次开发的 **AI 编程助手 / 架构师**，请直接阅读 [AGENTS.md](AGENTS.md) 与 [PROTOCOL_ZH.md](PROTOCOL_ZH.md)。

---

> **技术定位（`v0.7.0`）**：纯 Python 3.15+ 零依赖前瞻意图调度与注意力经济学微内核 —— 螺旋音筒触发栓、封绝只读预演沙箱、乘法显著性破封 VoI 闸门、100% 锁定 L0 前缀耳语蓄水池与 7 位小数反主动税算力账本。

## 🔒 零信任安全自证（3 秒源码验毒）

主动守护型 Agent 是最危险的本地攻击面之一：一旦不可信网页或外部工具输出伪造了一条高优待办锚点，或者后台守护循环在无人看管时越权读写敏感路径，所谓的“主动助手”就会瞬间沦为本地后门。`rasen-fuukin` 从第一行代码起即锁死物理隔离与密码学自证：

1. **100% 零第三方依赖（`dependencies = []`）**：微内核、单连接共享 SQLite WAL + 全 Unicode/CJK 双字 `FTS5` 滚筒仓、`PPR` 共现图引擎、加密保险箱与双帧 `Stdio MCP` 服务全部构建于 Python `>= 3.15` 标准库（及 Windows 原生 `ctypes`），彻底杜绝第三方 `pip` 供应链投毒。
2. **默认零外联与独占回环守卫（`Stdio` / `127.0.0.1`）**：
   - `rasen mcp` 仅走本地标准输入输出流（`stdin/stdout`，硬限 `16 MiB` 最大帧长，诊断日志严格走 `stderr`），零网络端口监听；
   - `rasen serve` 强制绑定 `127.0.0.1` / `::1`（Windows 下启用 `SO_EXCLUSIVEADDRUSE` 防端口抢占），硬拦截重复 `Host` / `Origin` / `Sec-Fetch-Site` / `Content-Length` 走私请求头，内置有界反重放守卫，并强制以服务端权威时钟校验提案 TTL；
   - 仅当用户主动在本地 `SecretVault` 配置 `flash_endpoint` 或显式挂载外部 `compiler_runner` 插件时，「拾火者」才会发起受控单轮编译请求。
3. **五层主动自治安全装甲（`rasen_fuukin/security/` & `fuzetsu/`）**：
   - **L1 来源信任分级与入库脱敏（`guard.py`）**：零延迟擦除 Bearer 令牌、私钥块与 API Key；严格执行 `ORIGIN_TRUST_LEVELS`（`user_verified` / `assistant` / `untrusted_external`），对不可信外部来源硬锁紧急度上限（`UNTRUSTED_MAX_URGENCY`）并打隔离标签，阻断提示词注入伪造高危提醒；
   - **L2 封绝只读预演与软链物理免疫（`fuzetsu/sandbox.py`, `plugins/probes.py`）**：后台预演探针运行于带超时熔断的只读沙箱内，物理跳过二进制媒体文件、软链接（Symlink）与 Windows NTFS Junction 重解析点；
   - **L3 外部锚点防截断哈希链账本（`audit_chain.py`）**：所有状态跃迁写入 `SHA-256` 链式审计账本，并同步落盘权限为 `0600` 的外部 `HMAC-SHA256` 锚点伴生文件（`<db>.audit_anchor`），彻底封死数据库尾部截断与自重签篡改；
   - **L4 行级 HMAC 意图封签与系统保险箱（`vault.py`）**：凭据采用 Win32 `DPAPI` / POSIX `0600` 加密存储；每条 `TypedIntention` 独立加盖行级 `HMAC-SHA256` 封签，便携归档强制执行流式字节上限与 `ZIP_STORED` 防解压炸弹校验；
   - **L5 `L0/L1/L2` 动作审批铁闸与防惊群熔断（`action_gate.py`, `guard.py`）**：确定性拦截 `<(...)` 进程替换、拆分危险参数、系统根目录破坏命令及 `NaN/Inf` 非有限数超时绕过，配合 `RunawayCircuitBreaker` 严守每日打扰与执行预算。
4. **3 秒源码自审命令**：

```powershell
# PowerShell — 一键核查全仓网络、子进程与安全边界调用：
Get-ChildItem .\rasen_fuukin -Recurse -Filter *.py | Select-String -Pattern "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True"
```

```bash
# Linux / macOS
grep -rnE "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True" ./rasen_fuukin
```

---

## ✨ 为什么叫「螺旋风琴」？—— 终结被动失忆与暴力定时噪音

如果说 **[零时迷子（Reiji-Maigo）](https://github.com/zanex-dev/reiji-maigo)** 掌管的是**向后看的回溯与双时态记忆**，那么 **螺旋风琴（Rasen-Fuukin）** 掌管的就是认知科学的另一翼——**向前看的前瞻记忆（Prospective Memory：记得在未来恰当的时机兑现承诺）**。

设计灵感源自机械八音盒中的**螺旋音筒（Pinned Cylinder）**：每一枚刻在音筒上的黄铜**音钉（`TriggerPin`）**平时静默无声，唯有当时间、现世状态或语境旋转到精确咬合点时才会拨响簧片：

- **死穴一：传统对话与被动 RAG 的“切窗即忘”** —— 回溯型记忆只有在人主动追问时才去翻旧账。你在对话里随口交代的「等回归测试变绿提醒我核对配置」或工作区里未勾完的 `.agents/tasks/`，只要关掉窗口便石沉大海。
- **死穴二：传统 Cron 定时脚本的“心流粉碎机”与“主动税（Proactivity Tax）”** —— 死板闹钟不管你是否正在高强度写代码，到点就硬弹窗；若为了感知上下文而在每轮对话顶部动态塞入待办列表，又会**当场击穿 `L0` Prompt KV 缓存**，后台轮询烧掉的旗舰模型 Token 比它省下的注意力还要昂贵。

**螺旋风琴给出了第三条路径**：将未来承诺铸造成声明式 `TriggerPin` 存入单文件 SQLite WAL 滚筒仓，先在**封绝只读沙箱（`FuzetsuSandbox`）**中零副作用采集事实增量，再经由**乘法显著性**与**破封信息价值闸门（Break-Seal VoI Gate）**按心流状态分流：

| 评估维度 | 被动对话 / 传统回溯 RAG | 传统 Cron 定时 / 心跳轮询脚本 | **Rasen-Fuukin（螺旋风琴）** |
|---|---|---|---|
| **运行时依赖** | 常绑定外部向量库与重型服务 | 外部守护脚本 + Webhook 胶水层 | **`dependencies = []`（100% Python 标准库）** |
| **存储与并发模型** | 易失上下文或异构多库 | 散落状态文件，易竞态写坏 | **单连接 `RasenSQLiteHub` WAL + Savepoint + `v3` Unicode FTS5** |
| **L0 前缀 KV 缓存** | — | ❌ 顶部动态塞提醒导致每轮碎缓存 | **✅ `100%` 锁定 L0 前缀（耳语严格经对话尾部按需浮现）** |
| **触发语义表达力** | ❌ 完全依赖人类自己想起来追问 | ⚠️ 仅支持死板的绝对时间点 | **✅ 时间窗 `time_window` + 状态增量 `state_delta` + 事件 `event_cue` + 自消线索** |
| **心流保护与降噪** | 永远沉默 | ❌ 无视深度专注，沦为弹窗噪音 | **✅ 物理忙闲感知 + 四路 VoI 门控 + 每日硬打扰预算** |
| **生命周期卫生** | 历史待办永久堆积成死信 | 没处理就无限重复轰炸 | **✅ 自动 `self_cancel` 核销、`MGR` 记忆去重与冷却周期复挂** |
| **算力成本透明度** | 无计量 | 后台轮询产生高额负向“主动税” | **✅ `7` 位小数反主动税账本（精确核算净 USD 收益）** |

### 🧪 作者坦诚说明：零强制大模型轮询与初代微内核定位

1. **核心巡检 100% 零 Token 确定性运行**：
   - 判断触发栓是否到期、探针状态是否发生增量变化、以及潜意识耳语是否命中当前聊天话题，默认**完全不调大模型、也不用任何稠密向量黑盒**——纯靠确定性的全 Unicode / CJK 双字 `FTS5` 索引 + 15 行标准库 `Personalized PageRank` 共现图扩散 + 中英口语同义别名投影 + `RRF` 融合完成。
   - 仅当你需要从自由口语中自动提炼复杂意图，并在本地保险箱配置了 `flash_endpoint`（或挂载外部 `compiler_runner` 插件）时，「拾火者」`TorchPicker` 才会在 `SHA-256` 锁死前缀（`PICKER_L0_SHA256`）下执行受控单轮编译。
2. **克制留槽，拒绝过度包装**：
   - 微内核严格通过 `matcher`、`stager`、`compiler_runner`、`card_bridge` 四大标准插槽与 `entry_points("rasen_fuukin.plugins")` 向外扩展。当前 `v0.7.0` 是将这套注意力经济学与前瞻调度跑通的第一代实战微内核底座，所有阈值与探针均面向真实日常研发负载持续演进。
3. **多窗并发高噪声边界（预留 V2 独立 `Filter / Denoiser`）**：
   - 初代面向异步个人助手节奏设计。在**同一工作区多窗口并行开执行窗**的高并发场景下，大量交错的中间状态与对话流会带来很高的上游触发噪声——现阶段仅靠下游 VoI 耳语门控与 MGR 去重只能节流打扰，无法从源头根治。因此上游降噪不硬塞入微内核，已按 [`PROTOCOL_ZH.md`](PROTOCOL_ZH.md) 预留为后续独立的 **V2 `Filter / Denoiser`** 扩展位。

---

## 🧭 全栈架构与乘法破封决策模型

### 1. 五大核心子系统 × 五大零耦合宿主桥 × 八大可选插件

1. **微内核与共享存储中枢（`core/`, `storage/`）**：故障隔离 `RasenKernel`（`HookBus` + 插件异常原子回滚）底层挂载单一共享 `RasenSQLiteHub`——7 大有状态模块复用同一条 WAL 连接，通过 `threading.RLock` 与可重入 `SAVEPOINT` 彻底消除并发 `SQLITE_BUSY`；存量库升级自动生成 `.pre_mig.bak` 快照并在异常时无损回滚（当前 `CURRENT_SCHEMA_VERSION = 3`）。
2. **螺旋音筒仓（`cylinder/`）**：在五大锁定域（`proj` / `infra` / `research` / `companion` / `life`）下管理不可变 `TypedIntention` 与 `TriggerPin`，内置 `fire_count`、`last_fired_at`、周期冷却门控以及支持 NFKD 重音折叠与全语种（中/英/日假名/韩文/西里尔文）分词的 `FTS5` 检索。
3. **封绝只读预演沙箱与耳语蓄水池（`fuzetsu/`）**：`FuzetsuSandbox` 在只读超时边界内对比 `ProbeStateCache` 增量快照并生成事实简报 `StagedBriefing`；`ThoughtReservoir` 承接暂不打断用户的潜意识低语，待后续对话语境自然吻合时浮现——全部低语消费完毕后，一次性意图自动核销结单（`whisper_surfaced`）并重签 HMAC、回写外部记忆桥，周期意图自动按冷却复挂回 `watching`。
4. **破封 VoI 闸门与物理心流感知（`gate/`, `presence/`）**：`FlowPresenceTracker` 基于系统空闲时长推断忙闲心流态（零键盘记录、零窗口标题窥探），配合 `MemoryGuidedReviewer`（`MGR`）自动过滤外部记忆卡中已解决的重复提醒。
5. **拾火者双模编译器（`compiler/`）**：内置纯规则模式与 `Vault → TorchPicker` 自动通电模式，自带助手复读防自环过滤与 `cancel_cues` 取消线索自动推导。

```mermaid
flowchart TB
    subgraph Bridges["五大零顶层耦合宿主桥接层 (rasen_fuukin/bridges)"]
        MCP["原生双帧 Stdio MCP (rasen mcp)"]
        ReijiB["零时迷子双向记忆卡片桥 (reiji.py)"]
        ShinobuB["伴侣宿主桥 (shinobu.py 尾部耳语与破封外推)"]
        PanelB["桌面星盘页签桥 (star_panel.py)"]
        TrayB["Win32 无声破封托盘 (win_tray.py)"]
    end

    subgraph Security["五层主动自治安全装甲 (rasen_fuukin/security)"]
        Guard["来源信任守卫 & 入库脱敏净水闸"]
        Audit["SHA-256 哈希链账本 + 外部 .audit_anchor 锚点"]
        Vault["DPAPI/0600 密钥箱 & 行级 HMAC 封签"]
        ActGate["L0/L1/L2 动作审批铁闸 & 独占回环反重放"]
    end

    subgraph Core["五核微内核与共享 RasenSQLiteHub (WAL + Savepoints)"]
        Picker["拾火者编译器 & 自消线索扫描器"]
        Cyl["螺旋音筒仓 (TriggerPin + Unicode v3 FTS5)"]
        Fuzetsu["封绝只读沙箱 (增量探针预演)"]
        Gate["破封 VoI 闸门 + 物理心流 + MGR 记忆去重"]
        Res["耳语蓄水池 (尾部零污染浮现 & 自动结单/复挂)"]
    end

    subgraph Plugins["八大可独立开关内置插件 (RASEN_FUUKIN_DISABLE_PLUGINS=0)"]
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
    Gate -->|"break_seal 破封"| TrayB
    Gate -->|"break_seal 破封"| ShinobuB
    Gate -->|"whisper_pool 入池"| Res
    Gate -->|"self_cancel / hold_silent"| Cyl
    Res -->|"消费完毕 -> 结单或周期复挂"| Cyl

    Cyl --- Vault
    Gate --- Audit
    Core -.-> P1
    Core -.-> P2
```

### 2. 乘法显著性与破封净信息价值（Net VoI）模型

线性加权打分最大的缺陷在于“基础重要度高，就会在用户极度专注或完全无关的话题里强行弹窗”。螺旋风琴采用**乘法显著性（Multiplicative Salience）**耦合**打扰成本扣减**：

$$S_{\text{eff}} = S_{\text{base}} \times U_{\text{urgency}} \times R_{\text{context}} \times D_{\text{focus}}$$

$$\text{NetVOI} = V_{\text{briefing}} \cdot S_{\text{eff}} - C_{\text{interrupt}}(\text{user\_state}) - \tau_{\text{domain}}$$

| 闸门裁决 | 触发条件 | 微内核动作 |
|---|---|---|
| **`break_seal`**（破封直达） | `NetVOI > 0`、通过 `MGR` 去重且当日打扰预算与熔断器放行 | 意图转入 `staged`，扣减预算并记入 7 位小数 ROI 收益，向托盘或宿主推送破封简报 |
| **`whisper_pool`**（入池低语） | 简报有增量价值，但用户处于 `deep_flow` 深度心流或打扰成本偏高 | 沉入耳语蓄水池，待下次聊到相关语境时在对话尾部自然浮现（零污染 L0 前缀），消费完自动结单或复挂 |
| **`hold_silent`**（按兵不动） | 现世增量不足或触发条件未成熟 | 保持 `watching` 静默监听，零打扰预算消耗 |
| **`self_cancel`**（自消核销） | 探针或新对话确认目标已完成 / 命中 `cancel_cues` | 自动流转至 `self_cancelled` 并记入免打扰收益，根绝过时僵尸提醒 |

---

<a id="quick-start"></a>

## 🚀 60 秒快速上手

### 1. 零依赖安装与脉搏自检

仅需 **Python 3.15+**，无需安装任何第三方依赖包：

```bash
git clone https://github.com/zanex-dev/rasen-fuukin.git
cd rasen-fuukin
pip install -e . --no-deps
```

查看工业级脉搏面板（含版本、SQLite Schema 版本、意图状态计数、7 位小数 ROI 账本、纪元冷库与 250s 余温雷达；默认数据目录为 `~/.rasen_fuukin`，可通过 `RASEN_FUUKIN_HOME` 覆盖）：

```bash
rasen status
rasen presence
rasen migrate --status
```

### 2. 原生 `rasen mcp` 接入主流 AI 编程宿主（Antigravity · Claude Code · Cursor）

`rasen mcp` 在 `stdio` 上自动自适应 `NDJSON` 与 `Content-Length` 双帧格式，默认暴露 5 个尾部前瞻工具（`rasen_commit_intent`、`rasen_whisper_surface`、`rasen_idle_tick`、`rasen_resolve_intent`、`rasen_pulse`；追加 `--include-v2` 可同时暴露 `rasen_ingest_turn` 与 `rasen_verify_audit`），全程 **100% 不触碰 L0 系统提示词前缀**。

一键输出当前 Python 解释器绑定的标准配置片段：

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

### 3. 存量任务冷启动导入、落钉巡检与 `PM-Bench` 靶场验收

```bash
# 幂等去重导入工作区未完成的 .agents/tasks、.agents/checkpoints 或会话 transcript.jsonl
rasen import
rasen import tasks ./.agents/tasks --domain proj

# 手动刻录触发锚点、执行封绝 + VoI 脉冲巡检、测试跨表述耳语浮现
rasen pin --domain infra --title "复核语音合成服务配置" --scope "回归全绿后检查上游网关参数" --tag tts
rasen tick --user-state auto
rasen whisper "今天看看声音克隆部署进度"

# 运行零成本确定性 6 维虚拟周对抗基准靶场（满分 100/100）
rasen bench run --markdown
```

### 4. Python `RasenEngine` 嵌入式调用

```python
from rasen_fuukin import RasenEngine

with RasenEngine(home="./.rasen_home", max_daily_budget=5) as engine:
    # 1. 录入自然语言承诺（若保险箱已配 flash_endpoint 则自动通电 TorchPicker 并记成本）
    engine.ingest_turn("等 indextts 回归测试变绿后提醒我核对声音克隆配置")

    # 2. 后台静默脉冲巡检（自动采集物理忙闲态并记录 7 位小数 ROI 节省收益）
    tick_report = engine.idle_tick(user_state="auto")

    # 3. 语境耳语尾部浮现（HybridRasenMatcher 支持「声音克隆 ↔ tts」零字面重合召回）
    whispers = engine.whisper_for_context("帮我看看语音合成进度", top_k=3)

    # 4. 周期栓冷却复挂与密码学账本/封签自检
    engine.rearm_repeatable_staged()
    assert engine.verify_audit()["ok"] and engine.verify_seals()["ok"]
    print(engine.render_pulse_banner())
```

---

## 🛠️ CLI（20 命令）、八大插件与环境变量速查

### 核心微内核命令

| 命令 | 核心用途 | 常用子命令 / 参数示例 |
|---|---|---|
| `rasen status` | 工业级脉搏面板、意图状态分布、Schema 与预算总览 | `rasen status --json` |
| `rasen pin` | 提交或更新结构化 `TriggerPin` 前瞻意图 | `--domain` `--title` `--scope` `--kind` `--not-before` |
| `rasen ingest` | 轮次脱敏、自消扫描、`TorchPicker` 编译与审计入账 | `--origin-trust` `--domain` `--no-compile` |
| `rasen tick` | 驱动一次 `Fuzetsu` 只读预演与 `VoI` 破封闸门裁决 | `--user-state auto` `--sync-cards` |
| `rasen whisper` | 按当前对话上下文浮现 `ThoughtReservoir` 高相关耳语 | `rasen whisper "<语境>" --top-k 3 --no-consume` |
| `rasen feedback` | 记录用户反馈以自适应校准各域破封阈值 | `--domain proj --kind helpful` |
| `rasen presence` | 零隐私采样本机忙闲心流状态（`idle`/`normal`/`deep_flow`/`dnd`） | `rasen presence --json` |
| `rasen audit` | 校验 `SHA-256` 哈希链账本与外部 `.audit_anchor` 锚点 | `rasen audit verify` |
| `rasen vault` | 管理 `DPAPI`/`0600` 凭据保险箱、行级封签与安全便携包 | `set-secret` / `list-keys` / `verify-seals` / `export` / `import` |
| `rasen approvals` | 提交、查看、批准或驳回 `L0/L1/L2` 动作审批提案 | `list` / `propose` / `approve` / `reject` |
| `rasen serve` | 启动独占回环 `127.0.0.1` 事件/审批服务（可选挂载托盘） | `--port 8765 --tray` |
| `rasen mcp` | 启动双帧自适应（`NDJSON` + `Content-Length`）Stdio MCP 服务 | `--framing auto --include-v2` |
| `rasen daemon` | 单实例文件锁保护的零 Token 后台故障隔离调度器 | `run-once` / `start --interval 15` |
| `rasen migrate` | 检查或执行带 `.pre_mig.bak` 回滚保护的 SQLite 幂等迁移 | `rasen migrate --status` |

### 八大内置自举插件（支持单插件精细屏蔽与纯裸核模式）

| 插件名 | CLI / 挂载槽 | 核心能力 |
|---|---|---|
| `builtin_probes` | `stager` 探针槽 | 安全只读现世探针（Git、目录快照、进程、回环健康），具备软链物理免疫与 `ProbeStateCache` |
| `pm_bench` | `rasen bench` | 6 维虚拟周前瞻对抗靶场（`cue_wakeup`、`self_cancel_anti_zombie`、`deep_flow_whisper_deferral`、`mgr_card_dedup`、`budget_exhaustion_guard`、`feedback_calibration`） |
| `companion` | `rasen companion` | 跨进程锁 + 坏 JSON 自动备份的可逆 MCP 客户端配置装配器（`mcp-config` / `status` / `install` / `uninstall`） |
| `roi_ledger` | `rasen roi` | 7 位小数 USD 反主动税算力与注意力收益账本（`status` / `record` / `set-pricing`） |
| `epoch_vault` | `rasen epoch` | 只增不删双向 `SHA-256` 纪元冷库，支持 `CAS` 防竞态封存与无冲突还原（`scan` / `seal` / `verify` / `restore`） |
| `thermal_radar` | `rasen radar` | Win32 共享尾读探针，追踪 `250s` KV 缓存余温窗口与 `180K/200K` 上下文悬崖（`probe` / `sync`） |
| `hybrid_matcher` | `matcher` 匹配槽 | 纯标准库 `PPR` 共现图扩散 + 中英口语同义别名投影 + `RRF` 混合匹配器 |
| `bootstrap_importer` | `rasen import` | `SHA-256` 指纹幂等去重的存量 `.agents/tasks/`、`.agents/checkpoints/` 与会话 JSONL 导入器 |

### 环境变量与裸核开关

| 变量名 | 默认值 | 作用说明 |
|---|---|---|
| `RASEN_FUUKIN_HOME` | `~/.rasen_fuukin` | 运行时根目录（存放 `rasen.db`、外部审计锚点与加密保险箱） |
| `RASEN_FUUKIN_DISABLE_PLUGINS` | `0` | 设为 `1` / `true` 时一键退回**零插件纯净裸核模式** |
| `RASEN_FUUKIN_DISABLED_PLUGINS` | *(空)* | 逗号/分号分隔的单插件禁用列表（如 `roi_ledger,thermal_radar`） |
| `RASEN_FUUKIN_EPOCH_VAULT_DIR` | `<HOME>/epoch_vault` | 自定义纪元冷库存储路径 |

---

## 🔗 `zanex-dev` 六大零信任微内核矩阵

6 个微内核之间保持 **0 相互硬依赖**——既可单拎 `rasen-fuukin` 接入任意现有编码智能体，也可与全栈合体构成「左翼回溯记忆 × 右翼前瞻调度」的完整认知闭环：

- **[Reiji-Maigo（零时迷子）](https://github.com/zanex-dev/reiji-maigo)** — 左翼回溯认知：零依赖双层工作记忆、双时态 `MemoryCard` 状态机与无头三蜂微内核
- **[Rasen-Fuukin（螺旋风琴）](https://github.com/zanex-dev/rasen-fuukin)** — 右翼前瞻认知：螺旋音筒触发栓、封绝只读沙箱、VoI 破封闸门与耳语蓄水池微内核
- **[Shinobu（忍野忍）](https://github.com/zanex-dev/shinobu)** — 零依赖 AI 伴侣微内核运行时（本地桌面 + 7×24 云边协同 + 4 锁 Telegram）
- **[Acerola-Orion（雅赛劳拉莉昂）](https://github.com/zanex-dev/acerola-orion)** — 7 位小数配额星盘、250s 缓存余温雷达、隐私账本与不可删版本冷库
- **[Agent-Blindfold（刃下心）](https://github.com/zanex-dev/agent-blindfold)** — 面向 Coding Agent 的本地媒体隐私与防封号 `PreToolUse` 物理防火墙
- **[Kiss-Shot（铁血）](https://github.com/zanex-dev/kiss-shot)** — 不可信云 GPU 端到端 `AES-256-GCM` 加密推理桥与瞬时密文信箱

---

## 许可证

除 MIT 白名单及自带声明的第三方材料外，全仓其余文件适用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`PolyForm-Noncommercial-1.0.0`，非商业源码可见许可）。非商业用途按其条款开放；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。

- **非商业用途免费**：个人学习、独立开发者工作流、学术研究、教育机构、公共科研组织与非营利公益组织可免费使用与二次开发。
- **商业授权范围**：上述授权要求仅适用于 PolyForm NC 覆盖材料中超出 Permitted Purpose 的使用，MIT 豁免材料除外。

公开协议规范（`*PROTOCOL*.md`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。Copyright (c) 2026 zanex-dev。

`Required Notice: Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev) | Source: https://github.com/zanex-dev/rasen-fuukin. Licensed under PolyForm Noncommercial License 1.0.0. For PolyForm Noncommercial License 1.0.0 materials only, uses outside its Permitted Purpose require prior written authorization from zanex-dev. MIT materials in Dual-License Scope are excluded.`

**外部贡献**：欢迎通过 Issue 交流与反馈；在未事先签署允许 `zanex-dev` 进行商业双许可的书面贡献者授权协议前，本仓库暂不合并外部代码 PR，也不直接采纳通过 Issue、Discussion 或其他渠道提交的外部可版权代码/文档补丁（无书面协议时仅可基于事实性问题反馈独立实现）。
