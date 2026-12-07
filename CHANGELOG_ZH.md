# 更新日志 (Changelog)

[English](./CHANGELOG.md) | **简体中文**

**`rasen-fuukin`（螺旋风琴）** 的所有重要版本演进与安全加固均记录于本文件。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

## [0.7.0] - 2026-12-07 — Python 3.15+ 基线升级、工业级封绝沙箱、PM-Bench v2.0 与 Wave 1–2 全栈加固

将 **`rasen-fuukin`（螺旋风琴）** 升级至现代 **Python `>= 3.15` 零第三方依赖（`dependencies = []`）** 基线，正式交付 **Upgrade A（工业级隔离 `FuzetsuSandbox`）** 与 **Upgrade B（`PM-Bench v2.0` 12 维真实引擎对抗靶场与 CLI 门禁）**，并完成 Wave 1–2 全量并发、审计锚点与防篡改收口加固（裸核与全插件双模 **`478` 项单测在 `-W error::ResourceWarning` 下全绿通过**）。

### 运行基线与工程工具链
- **Python 3.15+ 原生基线（`pyproject.toml`, `.github/workflows/ci.yml`）**：
  - 将 `requires-python` 升级至 `>=3.15`，移除历史旧版兼容胶水，保持零第三方依赖底座。

### 核心能力升级（Upgrade A & Upgrade B）
- **工业级封绝预演沙箱隔离与遥测（`rasen_fuukin/fuzetsu/sandbox.py`）**：
  - 引入全链 worker 线程隔离、流式字节预算白名单清洗、单 target 超时熔断器、协作式 `threading.Event` 取消、收敛后的时钟/取消生命周期管理与结构化 `status()` 遥测输出。
- **`PM-Bench v2.0` 12 维真实引擎对抗靶场与 CLI 分数门禁（`rasen_fuukin/plugins/pm_bench.py`, `cli.py`）**：
  - 在原有 6 维虚拟周基准之上新增 6 维真实引擎对抗维度（`rasen bench run --suite {v1,v2,all}`），支持 `--fail-below SCORE` 自动化门禁并优化 Markdown 成绩单渲染。

### 安全装甲、审计链与并发一致性加固（Wave 1–2 与收口收敛）
- **防篡改审计链、Windows 伴生锚点瞬态容错与封签防洗白（`security/audit_chain.py`, `security/vault.py`, `cylinder/store.py`）**：
  - 强化规范化审计哈希、提交后再更新外部伴生锚点、覆盖导入时完整保留审计锚点，并在 Windows 跨进程瞬态可见性抖动下安全容错同时保持真篡改严格 `fail-closed`。
  - 封堵篡改封签洗白路径、安全隔离损坏记录行、实现只读路径免写入可重入保险箱锁，并硬拦截跨源重定向凭据泄漏。
- **独占回环网关、动作审批铁闸与引擎生命周期（`security/loopback_server.py`, `security/action_gate.py`, `core/kernel.py`, `engine.py`, `compiler/picker.py`）**：
  - 加固 `L0` 可执行目标身份校验、消除回环服务关闭死锁、在并发预算打满时可靠非阻塞返回 `503`；补齐微内核插件注册原子回滚、关闭 `HTTPError` 响应流、修复引擎初始化句柄泄漏及 `TorchPicker` 中文相对时长与结单边界。
- **存储、桥接与零 `ResourceWarning`（`storage/`, `plugins/*`, `bridges/*`）**：
  - 新增 SQLite 持久化 `ProbeStateCache`、强化读前 I/O 字节上限、加锁限制并发探针与 `hybrid_matcher` `PPR` 缓存规模、将耳语评分移出写事务、保护 `EpochColdVault` 还原时的热库独白、限制 `Shinobu` 摄入队列容量、在 `Stdio MCP` 致命帧失步时果断停机，并将 `StarPanel` Tk 操作改为异步执行。

## [0.6.0] - 2026-11-29 — 三大微内核认知互通合体、Unicode v3 全语种分词与红队对抗安全加固

在严守**零第三方依赖（`dependencies = []`）**、**仓间零硬耦合**与 **100% 锁定 `L0` Prompt KV 缓存前缀**的前提下，正式打通 **螺旋风琴（`rasen-fuukin`）× 忍野忍（`shinobu-core`）× 零时迷子（`reiji-maigo`）** 的运行时隔离边界，并完成全语种 `v3` 分词升级、五层安全装甲对抗加固与双语独立旗舰文档重构（双模 **`378/378` 项单测全绿**）。

### 三大系统零耦合认知互通 (`Shinobu × Reiji-Maigo × Rasen-Fuukin`)
- **伴侣宿主 `before_turn` 尾部零污染耳语合流与破封外推（`rasen_fuukin/bridges/shinobu.py`）**：
  - 与 `Shinobu v1.3.0` 主循环深度咬合：在对话轮次开始前将命中的潜意识耳语严格追加于**消息序列尾部**（零污染冻结的 `L0` 系统前缀），内置助手回复防自环编译过滤，并向宿主推送节流保护的 `rasen.break_seal` 破封提醒。
- **与 `Reiji-Maigo v0.3.0` 双向记忆脊柱闭环（`rasen_fuukin/bridges/reiji.py`）**：
  - 自动探测并同步零时迷子活跃前瞻记忆卡，在直连与回退双分支统一过滤已撤销/已覆写/已过期卡片，经 `MemoryGuidedReviewer`（`MGR`）消除跨库重复提醒，并在意图兑现结单时通过 `record_intention_resolved()` 自动回写记忆流水。

### 零信任边界与安全加固 (Security & Zero-Trust Hardening)
- **外部防截断 HMAC 审计锚点（`rasen_fuukin/security/audit_chain.py`, `engine.py`）**：
  - 为文件库模式下的 `AuditChainLedger` 自动经 `SecretVault` 挂载 `0600` 权限的外部伴生锚点文件（`<db>.audit_anchor`）；任何针对 SQLite 审计表的尾部截断或删行篡改均会立即触发 `anchor_mismatch` 告警，严禁静默自重签放行。
- **独占回环网关反走私与服务端权威时钟（`rasen_fuukin/security/loopback_server.py`）**：
  - 全量检查原始请求头列表，硬拦截重复 `Host`、`Origin`、`Sec-Fetch-Site`（返回 `403`）及重复 `Content-Length`（返回 `400`）走私攻击；`POST /v1/approvals` 忽略客户端传入的 `now_epoch`，统一使用服务端权威时钟校验提案 TTL 过期。
- **动作审批铁闸与探针软链物理免疫（`rasen_fuukin/security/action_gate.py`, `plugins/probes.py`）**：
  - `ActionProposalGate` 补齐 `<` / `<(...)` / `>(...)` 进程替换与输入重定向降级拦截、扩展内联拆分参数 `rm` 与关键系统根目录 `L2` 阻断，并对 `ttl_sec` / `now_epoch` 实施 `math.isfinite()` 非有限数校验与时钟倒流拦截；
  - `fs_snapshot` 与 `sqlite_ro` 只读探针强制拒绝目标路径及任意祖先目录中的软链接（Symlink）与 Windows NTFS Junction 重解析点（`0x400`），目录遍历全程锁死 `followlinks=False`。

### 存储并发与状态机一致性 (Storage, Concurrency & State Integrity)
- **嵌套事务异常回滚与导入器加锁串行化（`rasen_fuukin/storage/sqlite_pool.py`, `plugins/bootstrap_importer.py`）**：
  - `RasenSQLiteHub` 在 `COMMIT` 或 `RELEASE SAVEPOINT` 抛异常时自动执行 `ROLLBACK` / `ROLLBACK TO SAVEPOINT`，彻底消除连接 `in_transaction` 悬空；
  - `RasenBootstrapImporter` 全面收口至 `db_hub.transaction()` 逐条执行，移除绕锁的裸 `executescript()` 并新增损坏时间戳容错回退。
- **纪元冷库 CAS 防竞态封存与热雷达跨进程游标锁（`plugins/epoch_vault.py`, `plugins/thermal_radar.py`）**：
  - `EpochColdVault` 封存清理热库时追加状态与更新时间 `CAS` 条件断言消除 `TOCTOU` 竞态，完整封存并无损还原 `fire_count` / `last_fired_at`，且 `restore` 遇到活跃意图时安全跳过而非覆盖；
  - `ThermalRadar` 游标持久化新增进程内线程锁 + 跨进程 `.thermal_cursors.json.lock` 文件锁 + 同目录唯一临时文件原子替换，且仅推进偏移量至最后一个完整 `\n` 换行符以防半行 UTF-8 截断。
- **结单证据保留、周期栓冷却硬门控与守护/托盘生命周期收敛（`engine.py`, `cylinder/store.py`, `daemon/runner.py`, `bridges/win_tray.py`, `compiler/picker.py`）**：
  - 修复 `resolve_intention` 对 `staged` 意图结单时完整保留 `evidence_note`；补齐 `watching` 态可重复触发栓的冷却硬门控；修复 `RasenDaemonRunner` 锁生命周期与外部传入桥接器误关闭问题；加固 Win32 托盘窗口类注册与超时清理防句柄泄漏；为 `TorchPicker` 相对时间推算加上溢出边界保护。

### 全语种检索、桥接协议与文档体系 (Unicode v3 Retrieval, Bridges & Docs)
- **Schema `v3` 全 Unicode 混合分词器（`cylinder/matcher.py`, `storage/migrations.py`）**：
  - `tokenize_mixed` 新增 NFKD 重音折叠与全语种字符集覆盖（拉丁、韩文、日文平片假名、西里尔文及 CJK 双字切分），配套幂等迁移 `_migrate_v3_rebuild_cylinder_fts`（`CURRENT_SCHEMA_VERSION = 3`）自动重建全文索引。
- **双帧 Stdio MCP 上限保护与零时迷子桥接韧性（`bridges/mcp_stdio.py`, `bridges/reiji.py`）**：
  - `RasenMCPServer` 新增 `16 MiB` 最大帧长硬限，并在 `auto` 模式下按已探测线帧格式（如 `Content-Length`）一致回传 `-32700` 解析错误；`ReijiCardBridge` 统一过滤失效/过期前瞻卡并加固异常兜底。
- **中英双语独立旗舰文档（`README.md`, `README_ZH.md`, `CHANGELOG.md`, `CHANGELOG_ZH.md`, `AGENTS.md`）**：
  - 重构为英文主文档 `README.md` + 独立完整中文文档 `README_ZH.md` + 双语更新日志体系，补齐「3 秒零信任源码自审」、横向架构对比矩阵、MCP 挂载配置与 6 大微内核生态导航。

## [0.5.1] - 2026-11-28 — 公开首发版（五核微内核、共享 SQLite WAL 中枢、双向五桥与八大插件）

> *“黄铜音钉静卧于旋转音筒之上，唯在时空咬合的刹那拨响——零击穿 L0 缓存、零暴力定时噪音、零第三方依赖。”*

### 新增特性 (Added)
- **零依赖五核前瞻调度微内核（`rasen_fuukin/core/`, `storage/`, `cylinder/`, `fuzetsu/`, `gate/`, `compiler/`, `presence/`）**：
  - 故障隔离插件微内核 `RasenKernel`（`HookBus`、四大 Provider 插槽、`entry_points("rasen_fuukin.plugins")`）与单连接共享 `RasenSQLiteHub` WAL 存储中枢（带 `.pre_mig.bak` 自动备份回滚迁移）。
  - 螺旋音筒 `IntentionCylinder`、封绝只读预演沙箱 `FuzetsuSandbox`、耳语蓄水池 `ThoughtReservoir`（支持消费后自动结单与周期栓冷却复挂）、乘法显著性破封闸门 `VoICalibrationGate` + `MGR` 记忆引导去重、零隐私物理心流感知 `FlowPresenceTracker` 以及 `Vault -> TorchPicker` 自动通电双模编译器。
- **五大零顶层耦合宿主桥接器（`rasen_fuukin/bridges/`）**：
  - 双帧自适应 `Stdio MCP` 服务（`rasen mcp`）、零时迷子双向记忆卡片同步与结单回写桥（`reiji.py`）、忍野忍尾部零污染耳语注入与破封外推桥（`shinobu.py`）、桌面星盘页签桥（`star_panel.py`）及原生 Win32 无声破封托盘控制器（`win_tray.py`）。
- **八大可独立开关官方内置插件（`rasen_fuukin/plugins/`）**：
  - `builtin_probes`、`pm_bench`（6 维虚拟周前瞻对抗靶场）、`companion`、`roi_ledger`（7 位小数反主动税账本）、`epoch_vault`（双向 `SHA-256` 纪元冷库）、`thermal_radar`（`250s` KV 余温与 `200K` 悬崖雷达）、`hybrid_matcher`（标准库 `PPR` + 双语口语别名投影 + `RRF`）与 `bootstrap_importer`（存量任务包/检查点/JSONL 幂等导入器）。
- **主动自治安全套件与 9 矩阵跨平台 CI（`rasen_fuukin/security/`, `.github/workflows/ci.yml`）**：
  - 内置 `OriginTrustGuard`、`RunawayCircuitBreaker`、`AuditChainLedger`、`SecretVault`（`DPAPI`/`0600`）、`IntentionSealStore`、`ActionProposalGate`（`L0/L1/L2`）与 `RasenLoopbackServer`，通过裸核（`RASEN_FUUKIN_DISABLE_PLUGINS=1`）与全插件双模及 Ubuntu / Windows / macOS × Python `3.10`–`3.12` 持续集成验证。
