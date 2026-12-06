# AGENTS.md — `rasen-fuukin`（螺旋风琴）微内核地图

`rasen-fuukin` 是一个零外部依赖（纯 Python 标准库）、采用 `PolyForm-Noncommercial-1.0.0` 许可的前瞻意图（Prospective Intention）、触发锚点（TriggerPin）与低语闸门（Whisper Gate）白帽微内核。

## 核心约束

- **零依赖底座**：`pyproject.toml` 中 `dependencies = []`，仅使用 Python 3.15+ 标准库。
- **纯净边界**：源码严禁包含本机绝对路径或任何外部私有扩展包名；外部扩展仅通过 `entry_points(group="rasen_fuukin.plugins")` 单向注入。
- **裸核可测**：支持环境变量开关：
  - `RASEN_FUUKIN_HOME`：运行时数据目录（默认 `~/.rasen_fuukin`）
  - `RASEN_FUUKIN_DISABLE_PLUGINS`：设为 `1/true/yes/on` 时跳过所有外部插件发现
  - `RASEN_FUUKIN_DISABLED_PLUGINS`：按逗号/分号/空白分隔跳过指定插件名

## 模块结构

- `rasen_fuukin/core/contracts.py`：核心枚举常量（`LOCKED_DOMAINS`、`PIN_KINDS`、`INTENTION_STATUSES`、`GATE_OUTCOMES`、`PROVIDER_KINDS`）与不可变数据契约（`TriggerPin`、`TypedIntention`、`StagedBriefing`、`WhisperThought`、`GateDecision`，均 `frozen=True, slots=True` 且带 `to_dict()` / `from_dict()`）。
- `rasen_fuukin/core/kernel.py`：容错优先级事件总线 `HookBus` 与四类 Provider 微内核 `RasenKernel`（`register_cli`、`register_hooks`、`register_providers` 支持 `matcher` / `card_bridge` / `stager` / `compiler_runner`），含插件注册原子回滚与异常隔离。
- `rasen_fuukin/storage/`：线程安全单文件 SQLite WAL 连接中枢与带 `.pre_mig.bak` 备份回滚保护的 `PRAGMA user_version` 幂等迁移闸门（`RasenSQLiteHub`、`ensure_migrated`、`CURRENT_SCHEMA_VERSION=3`、`SchemaMigrationError`）。
- `rasen_fuukin/cylinder/`：前瞻意图 SQLite 滚筒仓与稀疏/混合检索匹配器（`IntentionCylinder`、`prospective_score`、`sparse_similarity`，挂载共享 `RasenSQLiteHub` 与 `fire_count`/`last_fired_at` 追踪）。
- `rasen_fuukin/fuzetsu/`：封绝工业级隔离预演沙盒与潜意识低语池（`FuzetsuSandbox` 含全链 worker 线程隔离、流式字节预算白名单清洗、单 target 超时熔断器、协作式 `threading.Event` 取消与 `status()` 遥测；`ThoughtReservoir`）。
- `rasen_fuukin/gate/`：注意力经济学 VoI 闸门与记忆引导去重复审（`VoICalibrationGate`、`MemoryGuidedReviewer`）。
- `rasen_fuukin/compiler/`：「拾火者」双模前瞻意图编译器与窄语义 Runner（`TorchPicker`、`PICKER_L0_SHA256`、`CallableCompilerRunner`、`HttpOpenAICompatRunner`，支持 `Vault → Picker` 自动通电）。
- `rasen_fuukin/presence/`：零隐私物理心流/忙闲传感器（`FlowPresenceTracker`、`PresenceSnapshot`、`get_system_idle_seconds`）。
- `rasen_fuukin/security/`：主动自治安全装甲、防惊群熔断器、防篡改 SHA-256 哈希链账本、`DPAPI/0600` 凭据保险箱与行级 `HMAC-SHA256` 封签库、防炸弹归档、`L0/L1/L2` 动作审批铁闸与独占回环反重放网关（`OriginTrustGuard`、`RunawayCircuitBreaker`、`AuditChainLedger`、`SecretVault`、`IntentionSealStore`、`ActionProposalGate`、`RasenLoopbackServer`、`export_safe_bundle`、`import_safe_bundle`、`sanitize_text`）。
- `rasen_fuukin/plugins/`：八大官方可选内置插件——安全只读现世探针（`probes.py`，含 `ProbeStateCache` SQLite `probe_snapshots` 跨进程持久化与无 `state_map` 探针直通）、`PM-Bench v2.0` 虚拟周 + 真实引擎 12 维对抗靶场（`pm_bench.py`，`v1` 6 维虚拟周 + `v2` 6 维真实引擎对抗 + CLI `--suite {v1,v2,all}` / `--fail-below SCORE` 门禁）、非破坏性 MCP 伴侣装配器（`companion.py`）、7 位小数反主动税算力经济学账本（`roi_ledger.py`）、双向 `SHA-256` 只增不删纪元冷库（`epoch_vault.py`）、Win32 共享尾读与 250s KV 余温冷却/200K 悬崖雷达（`thermal_radar.py`）、纯标准库 `PPR` 共现图扩散 + 口语同义别名 `RRF` 混合匹配器（`ppr.py` / `hybrid_matcher.py`）、以及 `SHA-256` 幂等去重存量任务包/交接草稿/会话 JSONL 冷启动导入器（`bootstrap_importer.py`）。
- `rasen_fuukin/daemon/`：防双开单实例互斥锁与零 Token 后台故障隔离调度器（`SingleInstanceLock`、`RasenDaemonRunner`、`DaemonAlreadyRunningError`）。
- `rasen_fuukin/bridges/`：零顶层耦合双向五桥集成——`reiji.py`（双向卡片同步与 `record_intention_resolved` 结单回写）、`shinobu.py`（L0 零污染尾部耳语注入、dataclass `Event` 解包、纯助手防误编译、`rasen.break_seal` 破封外推与 `RasenShinobuPlugin.register_sensors` 节流主动气泡传感器）、`mcp_stdio.py`（`v0.6.0`，默认 5 工具，`rasen mcp --include-v2` 暴露完整 7 工具）、`star_panel.py`（Tk 星盘秒级雷达仅读缓存、刷新按 ID 保留选中项、耳语反馈、拾火与钉入、手动 Tick、L1 审批及深色只读详情窗）、`win_tray.py`（原生 Win32 无声破封托盘与无头降级 `RasenTrayController`）。
- `rasen_fuukin/engine.py` 与 `rasen_fuukin/cli.py`：统一引擎门面 `RasenEngine`（`v0.6.0`，含 `compiler_runner` 插件与 `Vault→Picker` 自动通电、启动与前瞻卡同步 `PPR` 共现图预热、`RoiLedger` 全自动记账、`staged` 消费结单与 `rearm_repeatable_staged` 周期复挂、`render_pulse_banner()` 工业级脉搏面板）与 `rasen` 命令行工具（`status`/`pin`/`ingest`/`tick`/`whisper`/`feedback`/`audit`/`bench`/`companion`/`mcp` 含 `--include-v2`/`presence`/`vault`/`approvals`/`serve`/`roi`/`epoch`/`radar`/`daemon`/`import`/`migrate`）。

## 验证命令

```powershell
$env:RASEN_FUUKIN_DISABLE_PLUGINS="1"
python -m unittest discover -s tests -v
$env:RASEN_FUUKIN_DISABLE_PLUGINS="0"
python -m unittest discover -s tests -v
Remove-Item Env:RASEN_FUUKIN_DISABLE_PLUGINS -ErrorAction SilentlyContinue
python -m rasen_fuukin.cli bench run
python -m rasen_fuukin.cli bench run --suite all
```
