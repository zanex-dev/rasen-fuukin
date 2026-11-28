"""Official built-in optional plugins for rasen-fuukin."""

from __future__ import annotations

from typing import Any, Callable

from rasen_fuukin.core.kernel import PluginRecord, RasenKernel
from rasen_fuukin.plugins.bootstrap_importer import (
    BINARY_MEDIA_EXTENSIONS,
    BootstrapImporterPlugin,
    RasenBootstrapImporter,
    compute_import_fingerprint,
    create_plugin as create_bootstrap_importer_plugin,
)
from rasen_fuukin.plugins.companion import (
    CompanionInstaller,
    CompanionPlugin,
    create_plugin as create_companion_plugin,
    render_mcp_server_config,
)
from rasen_fuukin.plugins.epoch_vault import (
    DEFAULT_OLDER_THAN_DAYS,
    ELIGIBLE_TERMINAL_STATUSES,
    ENV_EPOCH_VAULT_DIR,
    PROTECTED_ACTIVE_STATUSES,
    VAULT_SCHEMA_VERSION,
    EpochColdVault,
    EpochVaultPlugin,
    EpochVerificationError,
    create_plugin as create_epoch_vault_plugin,
    resolve_epoch_vault_dir,
)
from rasen_fuukin.plugins.hybrid_matcher import (
    DEFAULT_ALIASES,
    HybridMatcherPlugin,
    HybridRasenMatcher,
    create_plugin as create_hybrid_matcher_plugin,
)
from rasen_fuukin.plugins.pm_bench import (
    BENCHMARK_DIMENSIONS,
    PMBenchPlugin,
    RasenBenchHarness,
    create_plugin as create_pm_bench_plugin,
    render_markdown_report,
)
from rasen_fuukin.plugins.ppr import personalized_pagerank
from rasen_fuukin.plugins.probes import (
    ALLOWED_LOOPBACK_HOSTS,
    BUILTIN_PROBE_TARGETS,
    BuiltinProbesPlugin,
    ProbeStateCache,
    attach_builtin_probes,
    create_plugin as create_builtin_probes_plugin,
    validate_loopback_url,
)
from rasen_fuukin.plugins.roi_ledger import (
    DEFAULT_PRICING,
    NANO_PER_USD,
    TAX_ALERT_MIN_ENTRIES,
    TOKENS_PER_MILLION,
    USD_QUANT,
    RoiLedger,
    RoiLedgerPlugin,
    create_plugin as create_roi_ledger_plugin,
)
from rasen_fuukin.plugins.thermal_radar import (
    CACHE_SAFE_TTL_SEC,
    CLIFF_HARD_TOKENS,
    CLIFF_WARN_TOKENS,
    COOLING_START_SEC,
    HOT_GRACE_SEC,
    TAIL_READ_BYTES,
    THERMAL_STATE_COLD,
    THERMAL_STATE_COOLING_WINDOW,
    THERMAL_STATE_HOT,
    THERMAL_STATE_WARM,
    ThermalRadar,
    ThermalRadarPlugin,
    classify_thermal_state,
    create_plugin as create_thermal_radar_plugin,
    estimate_context_tokens,
    has_reparse_or_symlink,
    read_tail_text,
)

BUILTIN_PLUGIN_FACTORIES: dict[str, Callable[[], Any]] = {
    "builtin_probes": create_builtin_probes_plugin,
    "pm_bench": create_pm_bench_plugin,
    "companion": create_companion_plugin,
    "roi_ledger": create_roi_ledger_plugin,
    "epoch_vault": create_epoch_vault_plugin,
    "thermal_radar": create_thermal_radar_plugin,
    "hybrid_matcher": create_hybrid_matcher_plugin,
    "bootstrap_importer": create_bootstrap_importer_plugin,
}


def register_builtin_plugins(kernel: RasenKernel) -> list[PluginRecord]:
    """Register all official built-in plugins onto ``kernel``.

    Respects both ``kernel.plugins_disabled`` (global kill-switch) and
    ``kernel.disabled_plugins`` (per-plugin opt-out list).
    """
    if not isinstance(kernel, RasenKernel):
        raise TypeError("kernel must be a RasenKernel instance")
    if kernel.plugins_disabled:
        return []

    records: list[PluginRecord] = []
    for plugin_name, factory in BUILTIN_PLUGIN_FACTORIES.items():
        if plugin_name.lower() in kernel.disabled_plugins:
            record = kernel.register_plugin(
                {"name": plugin_name},
                name=plugin_name,
                source="builtin",
            )
            records.append(record)
            continue
        plugin_instance = factory()
        record = kernel.register_plugin(
            plugin_instance,
            name=plugin_name,
            source="builtin",
        )
        records.append(record)
    return records


__all__ = [
    "ALLOWED_LOOPBACK_HOSTS",
    "BENCHMARK_DIMENSIONS",
    "BINARY_MEDIA_EXTENSIONS",
    "BUILTIN_PLUGIN_FACTORIES",
    "BUILTIN_PROBE_TARGETS",
    "BootstrapImporterPlugin",
    "BuiltinProbesPlugin",
    "CACHE_SAFE_TTL_SEC",
    "CLIFF_HARD_TOKENS",
    "CLIFF_WARN_TOKENS",
    "COOLING_START_SEC",
    "CompanionInstaller",
    "CompanionPlugin",
    "DEFAULT_ALIASES",
    "DEFAULT_OLDER_THAN_DAYS",
    "DEFAULT_PRICING",
    "ELIGIBLE_TERMINAL_STATUSES",
    "ENV_EPOCH_VAULT_DIR",
    "EpochColdVault",
    "EpochVaultPlugin",
    "EpochVerificationError",
    "HOT_GRACE_SEC",
    "HybridMatcherPlugin",
    "HybridRasenMatcher",
    "NANO_PER_USD",
    "PMBenchPlugin",
    "PROTECTED_ACTIVE_STATUSES",
    "ProbeStateCache",
    "RasenBenchHarness",
    "RasenBootstrapImporter",
    "RoiLedger",
    "RoiLedgerPlugin",
    "TAIL_READ_BYTES",
    "TAX_ALERT_MIN_ENTRIES",
    "THERMAL_STATE_COLD",
    "THERMAL_STATE_COOLING_WINDOW",
    "THERMAL_STATE_HOT",
    "THERMAL_STATE_WARM",
    "TOKENS_PER_MILLION",
    "ThermalRadar",
    "ThermalRadarPlugin",
    "USD_QUANT",
    "VAULT_SCHEMA_VERSION",
    "attach_builtin_probes",
    "classify_thermal_state",
    "compute_import_fingerprint",
    "estimate_context_tokens",
    "has_reparse_or_symlink",
    "personalized_pagerank",
    "read_tail_text",
    "register_builtin_plugins",
    "render_markdown_report",
    "render_mcp_server_config",
    "resolve_epoch_vault_dir",
    "validate_loopback_url",
]
