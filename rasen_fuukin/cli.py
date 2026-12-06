"""Command-line interface for rasen-fuukin."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import sys
import time
from typing import Any
import uuid

from rasen_fuukin.bridges.mcp_stdio import VALID_FRAMINGS, run_mcp_stdio
from rasen_fuukin.bridges.win_tray import RasenTrayController
from rasen_fuukin.core.contracts import LOCKED_DOMAINS, PIN_KINDS, TriggerPin, TypedIntention
from rasen_fuukin.daemon import DaemonAlreadyRunningError
from rasen_fuukin.engine import ENGINE_VERSION, RasenEngine
from rasen_fuukin.gate.policy import FEEDBACK_KINDS, USER_STATES
from rasen_fuukin.plugins import (
    BENCHMARK_DIMENSIONS,
    DEFAULT_OLDER_THAN_DAYS,
    BootstrapImporterPlugin,
    CompanionInstaller,
    EpochColdVault,
    EpochVerificationError,
    RasenBenchHarness,
    RasenBootstrapImporter,
    render_markdown_report,
    render_mcp_server_config,
)
from rasen_fuukin.security import DEFAULT_MAX_BUNDLE_BYTES, ORIGIN_TRUST_LEVELS
from rasen_fuukin.storage import SchemaMigrationError


def _parse_json_object(raw: str, flag_name: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{flag_name} must be valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"{flag_name} must decode to a JSON object")
    return parsed


def _emit(payload: dict[str, Any], *, as_json: bool, human_lines: Sequence[str] | None = None) -> None:
    if as_json or not human_lines:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("\n".join(human_lines))


def build_parser() -> argparse.ArgumentParser:
    """Construct the root argparse parser for the ``rasen`` CLI."""
    parser = argparse.ArgumentParser(
        prog="rasen",
        description="Rasen-Fuukin — zero-dependency prospective intention microkernel CLI.",
    )
    parser.add_argument("--home", default=None, help="Override rasen-fuukin home directory.")
    parser.add_argument("--db", default=None, help="Override SQLite database path.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    parser.add_argument(
        "--disable-plugins",
        action="store_true",
        help="Disable external plugin discovery for this invocation.",
    )

    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument("--home", default=argparse.SUPPRESS, help="Override rasen-fuukin home directory.")
    sub_common.add_argument("--db", default=argparse.SUPPRESS, help="Override SQLite database path.")
    sub_common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit structured JSON output.")
    sub_common.add_argument(
        "--disable-plugins",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable external plugin discovery for this invocation.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. status
    p_status = subparsers.add_parser("status", parents=[sub_common], help="Show engine status, counts, and attention budget.")
    p_status.add_argument("--now", default=None, help="ISO-8601 timestamp override.")

    # 2. pin
    p_pin = subparsers.add_parser("pin", parents=[sub_common], help="Commit or update a prospective intention.")
    p_pin.add_argument("--id", dest="intent_id", default=None, help="Optional stable intention ID.")
    p_pin.add_argument("--domain", required=True, choices=LOCKED_DOMAINS)
    p_pin.add_argument("--title", required=True)
    p_pin.add_argument("--scope", required=True)
    p_pin.add_argument("--kind", dest="pin_kind", default="time_window", choices=PIN_KINDS)
    p_pin.add_argument("--target", dest="pin_target", default="clock")
    p_pin.add_argument("--predicate", default="{}", help="JSON object for trigger predicate.")
    p_pin.add_argument("--not-before", default=None)
    p_pin.add_argument("--expires-at", default=None)
    p_pin.add_argument("--cancel-cue", dest="cancel_cues", action="append", default=[])
    p_pin.add_argument("--tag", dest="tags", action="append", default=[])
    p_pin.add_argument("--salience", type=float, default=0.6)
    p_pin.add_argument("--urgency", type=float, default=0.5)
    p_pin.add_argument("--source-card-id", default=None)

    # 3. tick
    p_tick = subparsers.add_parser("tick", parents=[sub_common], help="Run one idle-time Fuzetsu + VoI evaluation tick.")
    p_tick.add_argument("--now", default=None, help="ISO-8601 timestamp override.")
    p_tick.add_argument("--user-state", default="normal", choices=(*USER_STATES, "auto"))
    p_tick.add_argument("--event", dest="events", action="append", default=[])
    p_tick.add_argument("--state", dest="state_json", default=None, help="JSON object for state_map.")
    p_tick.add_argument("--sync-cards", action="store_true", help="Sync foresight cards before ticking.")

    # 4. whisper
    p_whisper = subparsers.add_parser("whisper", parents=[sub_common], help="Surface matching whispers for a context string.")
    p_whisper.add_argument("context", help="Current conversational context text.")
    p_whisper.add_argument("--domain", default=None, choices=LOCKED_DOMAINS)
    p_whisper.add_argument("--top-k", type=int, default=3)
    p_whisper.add_argument("--min-score", type=float, default=0.12)
    p_whisper.add_argument("--no-consume", action="store_true", help="Do not mark surfaced whispers consumed.")

    # 5. feedback
    p_fb = subparsers.add_parser("feedback", parents=[sub_common], help="Record user feedback to self-calibrate domain threshold.")
    p_fb.add_argument("--domain", required=True, choices=LOCKED_DOMAINS)
    p_fb.add_argument("--kind", dest="feedback", required=True, choices=FEEDBACK_KINDS)
    p_fb.add_argument("--now", default=None, help="ISO-8601 timestamp override.")

    # 6. mcp
    p_mcp = subparsers.add_parser("mcp", parents=[sub_common], help="Start the Stdio MCP JSON-RPC server.")
    p_mcp.add_argument(
        "--framing",
        default="auto",
        choices=sorted(VALID_FRAMINGS),
        help="Wire framing mode (auto detects NDJSON vs Content-Length).",
    )
    p_mcp.add_argument(
        "--include-v2",
        action="store_true",
        default=False,
        help="Expose v0.2.0 MCP tools (rasen_ingest_turn, rasen_verify_audit) in addition to default tools.",
    )

    # 7. ingest
    p_ingest = subparsers.add_parser(
        "ingest",
        parents=[sub_common],
        help="Ingest a natural-language turn (sanitize + self-cancel + TorchPicker compile + audit).",
    )
    p_ingest.add_argument("content", help="Conversational turn text.")
    p_ingest.add_argument("--now", default=None, help="ISO-8601 timestamp override.")
    p_ingest.add_argument(
        "--origin-trust",
        default="user_verified",
        choices=ORIGIN_TRUST_LEVELS,
        help="Trust level of the input origin.",
    )
    p_ingest.add_argument("--domain", default=None, choices=LOCKED_DOMAINS)
    p_ingest.add_argument(
        "--no-compile",
        action="store_true",
        help="Skip TorchPicker compilation and only run sanitization + self-cancellation.",
    )

    # 8. audit
    p_audit = subparsers.add_parser("audit", parents=[sub_common], help="Verify the SHA-256 tamper-evident audit hash chain.")
    p_audit.add_argument(
        "audit_action",
        nargs="?",
        default="verify",
        choices=("verify",),
        help="Audit action (default: verify).",
    )

    # 9. bench
    p_bench = subparsers.add_parser("bench", parents=[sub_common], help="Run or list PM-Bench suites.")
    bench_sub = p_bench.add_subparsers(dest="bench_action", required=True)
    p_bench_run = bench_sub.add_parser("run", parents=[sub_common], help="Run a PM-Bench suite.")
    p_bench_run.add_argument("--suite", choices=("v1", "v2", "all"), default="v1")
    p_bench_run.add_argument("--fail-below", type=float, default=None, metavar="SCORE")
    p_bench_run.add_argument(
        "--markdown",
        action="store_true",
        help="Emit Markdown report even when combined with standard formatting.",
    )
    p_bench_list = bench_sub.add_parser("list-cases", parents=[sub_common], help="List PM-Bench benchmark dimensions.")
    p_bench_list.add_argument("--suite", choices=("v1", "v2", "all"), default="v1")

    # 10. companion
    p_comp = subparsers.add_parser("companion", parents=[sub_common], help="Manage non-destructive MCP companion configuration.")
    comp_sub = p_comp.add_subparsers(dest="companion_action", required=True)

    p_comp_cfg = comp_sub.add_parser("mcp-config", parents=[sub_common], help="Render MCP server JSON snippet.")
    p_comp_cfg.add_argument("--python", dest="python_executable", default=None)
    p_comp_cfg.add_argument("--server-name", default="rasen-fuukin")
    p_comp_cfg.add_argument("--framing", default="auto", choices=sorted(VALID_FRAMINGS))

    p_comp_status = comp_sub.add_parser("status", parents=[sub_common], help="Inspect installation status in an MCP config file.")
    p_comp_status.add_argument("--config", required=True, help="Target MCP client JSON config path.")
    p_comp_status.add_argument("--server-name", default="rasen-fuukin")

    p_comp_install = comp_sub.add_parser("install", parents=[sub_common], help="Install rasen-fuukin into an MCP client JSON config.")
    p_comp_install.add_argument("--config", required=True, help="Target MCP client JSON config path.")
    p_comp_install.add_argument("--python", dest="python_executable", default=None)
    p_comp_install.add_argument("--server-name", default="rasen-fuukin")
    p_comp_install.add_argument("--framing", default="auto", choices=sorted(VALID_FRAMINGS))

    p_comp_uninstall = comp_sub.add_parser("uninstall", parents=[sub_common], help="Remove rasen-fuukin from an MCP client JSON config.")
    p_comp_uninstall.add_argument("--config", required=True, help="Target MCP client JSON config path.")
    p_comp_uninstall.add_argument("--server-name", default="rasen-fuukin")

    # 11. presence
    subparsers.add_parser("presence", parents=[sub_common], help="Sample physical idle/flow presence state (zero-privacy).")

    # 12. vault
    p_vault = subparsers.add_parser("vault", parents=[sub_common], help="Manage DPAPI/0600 secrets, intention HMAC seals, and safe bundles.")
    vault_sub = p_vault.add_subparsers(dest="vault_action", required=True)

    p_v_set = vault_sub.add_parser("set-secret", parents=[sub_common], help="Store a secret in the local vault.")
    p_v_set.add_argument("key", help="Secret key name.")
    p_v_set.add_argument("value", help="Secret string value.")

    p_v_get = vault_sub.add_parser("get-secret", parents=[sub_common], help="Read a secret from the local vault.")
    p_v_get.add_argument("key", help="Secret key name.")

    vault_sub.add_parser("list-keys", parents=[sub_common], help="List secret key names stored in the local vault.")
    vault_sub.add_parser("verify-seals", parents=[sub_common], help="Verify row-level HMAC-SHA256 seals for all intentions.")

    p_v_exp = vault_sub.add_parser("export", parents=[sub_common], help="Export SQLite database into a signed ZIP_STORED safe bundle.")
    p_v_exp.add_argument("bundle_path", help="Destination bundle archive path.")

    p_v_imp = vault_sub.add_parser("import", parents=[sub_common], help="Verify and import a signed ZIP_STORED safe bundle.")
    p_v_imp.add_argument("bundle_path", help="Source bundle archive path.")
    p_v_imp.add_argument("--dest", dest="dest_db_path", default=None, help="Optional destination SQLite path.")
    p_v_imp.add_argument("--overwrite", action="store_true", help="Allow overwriting a modified local database.")
    p_v_imp.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BUNDLE_BYTES, help="Anti-bomb streaming byte limit.")

    # 13. approvals
    p_appr = subparsers.add_parser("approvals", parents=[sub_common], help="Manage L0/L1/L2 proactive action approval proposals.")
    appr_sub = p_appr.add_subparsers(dest="approvals_action", required=True)

    p_ap_list = appr_sub.add_parser("list", parents=[sub_common], help="List action proposals.")
    p_ap_list.add_argument("--status", default="pending", help="Filter status (pending/approved/rejected/rejected_l2/auto_approved/expired/all).")

    p_ap_prop = appr_sub.add_parser("propose", parents=[sub_common], help="Propose a command through the L0/L1/L2 action gate.")
    p_ap_prop.add_argument("--intent-id", default="manual", help="Associated intention ID.")
    p_ap_prop.add_argument("--command", dest="action_command", required=True, help="Command string to classify and record.")
    p_ap_prop.add_argument("--summary", default="", help="Optional human-readable summary.")

    p_ap_ok = appr_sub.add_parser("approve", parents=[sub_common], help="Approve a pending L1 action proposal.")
    p_ap_ok.add_argument("proposal_id", help="Proposal ID to approve.")
    p_ap_ok.add_argument("--actor", default="user", help="Approving actor name.")

    p_ap_no = appr_sub.add_parser("reject", parents=[sub_common], help="Reject a pending L1 action proposal.")
    p_ap_no.add_argument("proposal_id", help="Proposal ID to reject.")
    p_ap_no.add_argument("--actor", default="user", help="Rejecting actor name.")

    # 14. serve
    p_serve = subparsers.add_parser("serve", parents=[sub_common], help="Start exclusive loopback event/approval HTTP server (optional tray).")
    p_serve.add_argument("--host", default="127.0.0.1", help="Loopback bind host (127.0.0.1 or ::1 only).")
    p_serve.add_argument("--port", type=int, default=8765, help="Loopback bind port (0 for ephemeral).")
    p_serve.add_argument("--token", default=None, help="Admin token for X-Rasen-Admin-Token (auto-generated if omitted).")
    p_serve.add_argument("--tray", action="store_true", help="Attach silent Win32 tray notifier on break_seal.")
    p_serve.add_argument("--headless-tray", action="store_true", help="Run attached tray in headless in-memory mode.")

    # 15. roi
    p_roi = subparsers.add_parser("roi", parents=[sub_common], help="Inspect or record 7-decimal Anti-ProactivityTax compute & attention ROI.")
    roi_sub = p_roi.add_subparsers(dest="roi_action", required=True)
    roi_sub.add_parser("status", parents=[sub_common], help="Show 7-decimal USD ROI ledger summary and tax alert status.")

    p_roi_rec = roi_sub.add_parser("record", parents=[sub_common], help="Record a small-model cost and flagship savings event.")
    p_roi_rec.add_argument("--role", required=True, help="Stage/component role (e.g. torchbearer, fuzetsu).")
    p_roi_rec.add_argument("--prompt-tokens", type=int, default=0)
    p_roi_rec.add_argument("--cached-l0-tokens", type=int, default=0)
    p_roi_rec.add_argument("--completion-tokens", type=int, default=0)
    p_roi_rec.add_argument("--saved-flagship-tokens", type=int, default=0)
    p_roi_rec.add_argument("--cliff-200k-avoided", action="store_true", default=False)
    p_roi_rec.add_argument("--intent-id", default="")
    p_roi_rec.add_argument("--now", dest="now_iso", default="")

    p_roi_price = roi_sub.add_parser("set-pricing", parents=[sub_common], help="Update ROI pricing overrides (USD per 1M tokens).")
    p_roi_price.add_argument("--flash-input", default=None)
    p_roi_price.add_argument("--flash-cached-l0", default=None)
    p_roi_price.add_argument("--flash-output", default=None)
    p_roi_price.add_argument("--flagship-input", default=None)
    p_roi_price.add_argument("--cliff-200k-multiplier", default=None)

    # 16. epoch
    p_epoch = subparsers.add_parser("epoch", parents=[sub_common], help="Manage append-only SHA-256 verified epoch cold vault.")
    epoch_sub = p_epoch.add_subparsers(dest="epoch_action", required=True)

    p_ep_scan = epoch_sub.add_parser("scan", parents=[sub_common], help="Dry-run scan archivable terminal intentions and consumed monologues.")
    p_ep_scan.add_argument("--older-than-days", type=int, default=DEFAULT_OLDER_THAN_DAYS)
    p_ep_scan.add_argument("--now", dest="now_iso", default=None)
    p_ep_scan.add_argument("--vault-dir", default=None, help="Override epoch cold vault directory.")

    p_ep_seal = epoch_sub.add_parser("seal", parents=[sub_common], help="Archive eligible terminal intentions into a verified epoch.")
    p_ep_seal.add_argument("--older-than-days", type=int, default=DEFAULT_OLDER_THAN_DAYS)
    p_ep_seal.add_argument("--now", dest="now_iso", default=None)
    p_ep_seal.add_argument("--vault-dir", default=None, help="Override epoch cold vault directory.")

    p_ep_verify = epoch_sub.add_parser("verify", parents=[sub_common], help="Verify SHA-256 integrity of every sealed epoch.")
    p_ep_verify.add_argument("--vault-dir", default=None, help="Override epoch cold vault directory.")

    p_ep_restore = epoch_sub.add_parser("restore", parents=[sub_common], help="Verify and losslessly restore a sealed epoch into the hot DB.")
    p_ep_restore.add_argument("epoch_id", help="Epoch ID to restore.")
    p_ep_restore.add_argument("--vault-dir", default=None, help="Override epoch cold vault directory.")

    # 17. radar
    p_radar = subparsers.add_parser("radar", parents=[sub_common], help="Probe or opportunistically tail-sync transcripts via 250s thermal radar.")
    radar_sub = p_radar.add_subparsers(dest="radar_action", required=True)

    p_rad_probe = radar_sub.add_parser("probe", parents=[sub_common], help="Inspect thermal state, KV cooling TTL, and 180K/200K context cliff.")
    p_rad_probe.add_argument("path", help="Transcript file path to probe.")
    p_rad_probe.add_argument("--now-epoch", type=float, default=None, help="Optional POSIX epoch timestamp override.")

    p_rad_sync = radar_sub.add_parser("sync", parents=[sub_common], help="Opportunistically tail-sync new transcript lines into ingest_turn.")
    p_rad_sync.add_argument("path", help="Transcript file path to sync.")
    p_rad_sync.add_argument("--now-epoch", type=float, default=None, help="Optional POSIX epoch timestamp override.")
    p_rad_sync.add_argument("--force", action="store_true", default=False, help="Force sync even when HOT or WARM.")
    p_rad_sync.add_argument("--origin-trust", default="user_verified", choices=ORIGIN_TRUST_LEVELS)
    p_rad_sync.add_argument("--domain", default=None, choices=LOCKED_DOMAINS)
    p_rad_sync.add_argument("--no-compile", action="store_true", help="Skip TorchPicker compilation during sync.")

    # 18. daemon
    p_daemon = subparsers.add_parser("daemon", parents=[sub_common], help="Run zero-token single-instance background daemon scheduler.")
    daemon_sub = p_daemon.add_subparsers(dest="daemon_action", required=True)

    p_dm_once = daemon_sub.add_parser("run-once", parents=[sub_common], help="Execute a single zero-token fault-isolated daemon step.")
    p_dm_once.add_argument("--now", dest="now_iso", default=None, help="ISO-8601 timestamp override.")
    p_dm_once.add_argument("--no-sync-cards", action="store_true", default=False, help="Skip foresight card sync.")
    p_dm_once.add_argument("--lock-path", default=None, help="Optional single-instance lock file path.")

    p_dm_start = daemon_sub.add_parser("start", parents=[sub_common], help="Start the single-instance background daemon loop.")
    p_dm_start.add_argument("--interval", type=float, default=15.0, help="Polling interval in seconds.")
    p_dm_start.add_argument("--no-sync-cards", action="store_true", default=False, help="Skip foresight card sync.")
    p_dm_start.add_argument("--lock-path", default=None, help="Optional single-instance lock file path.")
    p_dm_start.add_argument(
        "--max-ticks",
        type=int,
        default=None,
        help="Optional bounded tick count before graceful shutdown.",
    )

    # 19. import
    p_import = subparsers.add_parser(
        "import",
        parents=[sub_common],
        help="Idempotently import unfinished task packs, checkpoints, or session transcripts.",
    )
    p_import.add_argument(
        "import_args",
        nargs=argparse.REMAINDER,
        help="[tasks|checkpoints|transcript <path>] or --tasks-dir / --checkpoints-dir / --transcript",
    )

    # 20. migrate
    p_migrate = subparsers.add_parser(
        "migrate",
        parents=[sub_common],
        help="Run or inspect idempotent SQLite PRAGMA user_version schema migrations.",
    )
    p_migrate.add_argument(
        "--status",
        action="store_true",
        help="Inspect current schema version and applied migrations without migrating.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``rasen``."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    cmd = args.command
    if cmd == "bench":
        if args.bench_action == "list-cases":
            from rasen_fuukin.plugins.pm_bench import V2_BENCHMARK_DIMENSIONS

            names = (BENCHMARK_DIMENSIONS if args.suite != "v2" else ()) + (
                V2_BENCHMARK_DIMENSIONS if args.suite != "v1" else ()
            )
            payload = {"ok": True, "dimensions": list(names)}
            _emit(
                payload,
                as_json=args.json,
                human_lines=["PM-Bench Dimensions:"] + [f"- {name}" for name in names],
            )
            return 0
        if args.bench_action == "run":
            from math import isfinite

            if args.fail_below is not None and (not isfinite(args.fail_below) or not 0 <= args.fail_below <= 100):
                parser.error("--fail-below must be a finite score in [0.0, 100.0]")
            result = RasenBenchHarness().run_all(suite=args.suite)
            if args.json and not args.markdown:
                _emit(result, as_json=True)
            else:
                print(render_markdown_report(result))
            return 0 if result["all_passed"] and (args.fail_below is None or result["score"] >= args.fail_below) else 1

    if cmd == "companion":
        try:
            action = args.companion_action
            if action == "mcp-config":
                cfg = render_mcp_server_config(
                    python_executable=args.python_executable,
                    server_name=args.server_name,
                    home=args.home,
                    db_path=args.db,
                    framing=args.framing,
                )
                print(json.dumps(cfg, ensure_ascii=False, indent=2))
                return 0
            installer = CompanionInstaller(args.config, server_name=args.server_name)
            if action == "status":
                res = installer.status()
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        f"Companion [{args.server_name}] @ {res.get('config_path', args.config)}: "
                        f"installed={res.get('installed')} valid_json={res.get('valid_json', True)}",
                    ],
                )
                return 0
            if action == "install":
                res = installer.install(
                    python_executable=args.python_executable,
                    home=args.home,
                    db_path=args.db,
                    framing=args.framing,
                )
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        f"Companion installed [{args.server_name}] -> {res.get('config_path', args.config)}",
                    ],
                )
                return 0
            if action == "uninstall":
                res = installer.uninstall()
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        f"Companion uninstalled [{args.server_name}] <- {res.get('config_path', args.config)} "
                        f"(removed={res.get('removed')})",
                    ],
                )
                return 0
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    disable_plugins = True if args.disable_plugins else None
    engine = RasenEngine(
        home=args.home,
        db_path=args.db,
        disable_plugins=disable_plugins,
    )
    try:
        if cmd == "status":
            info = engine.status(now_iso=args.now)
            if args.json:
                _emit(info, as_json=True)
            else:
                print(engine.render_pulse_banner(now_iso=args.now))
            return 0

        if cmd == "pin":
            predicate = _parse_json_object(args.predicate, "--predicate")
            intent_id = args.intent_id or f"intent_{uuid.uuid4().hex[:10]}"
            pin = TriggerPin(
                kind=args.pin_kind,
                target=args.pin_target,
                predicate=predicate,
                not_before=args.not_before,
                expires_at=args.expires_at,
            )
            intent = TypedIntention(
                intent_id=intent_id,
                domain=args.domain,
                title=args.title,
                scope=args.scope,
                pin=pin,
                cancel_cues=tuple(args.cancel_cues or ()),
                tags=tuple(args.tags or ()),
                salience=args.salience,
                urgency=args.urgency,
                source_card_id=args.source_card_id,
            )
            stored = engine.commit_intention(intent)
            payload = {"ok": True, "intention": stored.to_dict()}
            _emit(
                payload,
                as_json=args.json,
                human_lines=[f"Pinned [{stored.domain}] {stored.intent_id}: {stored.title}"],
            )
            return 0

        if cmd == "ingest":
            report = engine.ingest_turn(
                args.content,
                now_iso=args.now,
                origin_trust=args.origin_trust,
                auto_compile=not args.no_compile,
                domain=args.domain,
            )
            _emit(
                report,
                as_json=args.json,
                human_lines=[
                    f"Ingested ({report['origin_trust']}, mode={report['compiler_mode']}): "
                    f"compiled={report['compiled_count']} cancelled={report['cancelled_count']} "
                    f"redacted={report['redacted_count']} blocked={report['blocked_count']} "
                    f"audit_seq={report['audit_seq']}",
                ],
            )
            return 0

        if cmd == "audit":
            res = engine.verify_audit()
            _emit(
                res,
                as_json=args.json,
                human_lines=[
                    f"Audit Chain Verification: ok={res['ok']} checked={res['checked']} broken_seq={res['broken_seq']}",
                ],
            )
            return 0 if res.get("ok") else 1

        if cmd == "tick":
            state_map = (
                _parse_json_object(args.state_json, "--state")
                if args.state_json is not None
                else None
            )
            report = engine.idle_tick(
                now_iso=args.now,
                user_state=args.user_state,
                events=tuple(args.events or ()),
                state_map=state_map,
                sync_cards=bool(args.sync_cards),
            )
            _emit(
                report,
                as_json=args.json,
                human_lines=[
                    f"Tick @ {report['now_iso']} ({report['user_state']}): due={report['due_count']} "
                    f"break_seal={len(report['break_seal'])} whisper={len(report['whisper_pool'])} "
                    f"hold={len(report['hold_silent'])} self_cancel={len(report['self_cancel'])}",
                ],
            )
            return 0

        if cmd == "whisper":
            hits = engine.whisper_for_context(
                args.context,
                domain=args.domain,
                top_k=args.top_k,
                min_score=args.min_score,
                consume=not args.no_consume,
            )
            payload = {"ok": True, "count": len(hits), "whispers": hits}
            lines = [f"Whispers ({len(hits)}):"] + [
                f"- [{w['domain']}] ({w['score']:.3f}) {w['summary']}" for w in hits
            ]
            _emit(payload, as_json=args.json, human_lines=lines)
            return 0

        if cmd == "feedback":
            res = engine.record_feedback(
                args.domain,
                args.feedback,
                now_iso=args.now,
            )
            _emit(
                res,
                as_json=args.json,
                human_lines=[
                    f"Feedback recorded: domain={res['domain']} kind={res['feedback']} threshold={res['threshold']}",
                ],
            )
            return 0

        if cmd == "mcp":
            return run_mcp_stdio(
                engine=engine,
                framing=args.framing,
                include_v2_tools=bool(args.include_v2),
            )

        if cmd == "presence":
            snap = engine.sample_presence()
            _emit(
                snap,
                as_json=args.json,
                human_lines=[
                    f"Presence: user_state={snap['user_state']} raw_state={snap['raw_state']} "
                    f"idle_sec={snap['idle_sec']} active_streak_sec={snap['active_streak_sec']} "
                    f"local_hour={snap['local_hour']}",
                ],
            )
            return 0

        if cmd == "vault":
            action = args.vault_action
            if action == "set-secret":
                engine.vault.set_secret(args.key, args.value)
                payload = {"ok": True, "key": args.key, "stored": True}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[f"Vault secret stored: {args.key}"],
                )
                return 0
            if action == "get-secret":
                val = engine.vault.get_secret(args.key)
                found = val is not None
                payload = {"ok": found, "key": args.key, "found": found, "value": val}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        f"{args.key}={val}" if found else f"Secret not found: {args.key}",
                    ],
                )
                return 0 if found else 1
            if action == "list-keys":
                keys = engine.vault.list_keys()
                payload = {"ok": True, "count": len(keys), "keys": keys}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=["Vault Keys:"] + ([f"- {k}" for k in keys] or ["(none)"]),
                )
                return 0
            if action == "verify-seals":
                res = engine.verify_seals()
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        f"Intention Seals: ok={res['ok']} checked={res['checked']} tampered={len(res['tampered_ids'])}",
                    ],
                )
                return 0 if res.get("ok") else 1
            if action == "export":
                res = engine.export_bundle(args.bundle_path)
                payload = {"ok": True, **res}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        f"Bundle exported -> {res['bundle_path']} (size={res['db_size']} sha256={res['db_sha256'][:12]}...)",
                    ],
                )
                return 0
            if action == "import":
                res = engine.import_bundle(
                    args.bundle_path,
                    dest_db_path=args.dest_db_path,
                    max_bytes=args.max_bytes,
                    overwrite=bool(args.overwrite),
                )
                payload = {"ok": True, **res}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        f"Bundle imported ({res['status']}) -> {res['dest_db_path']} (size={res['db_size']})",
                    ],
                )
                return 0

        if cmd == "approvals":
            action = args.approvals_action
            if action == "list":
                filter_status = None if str(args.status).lower() in ("all", "*", "") else args.status
                proposals = engine.list_action_proposals(status=filter_status)
                payload = {"ok": True, "count": len(proposals), "proposals": proposals}
                lines = [f"Approvals ({len(proposals)}):"] + [
                    f"- [{p['tier']}/{p['status']}] {p['proposal_id']} ({p['intent_id']}): {p['command']}"
                    for p in proposals
                ]
                _emit(payload, as_json=args.json, human_lines=lines)
                return 0
            if action == "propose":
                res = engine.propose_action(
                    args.intent_id,
                    args.action_command,
                    summary=args.summary,
                )
                payload = {"ok": res.get("status") != "rejected_l2", "proposal": res}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        f"Proposed [{res['tier']}] {res['proposal_id']} -> status={res['status']} ({res['reason']})",
                    ],
                )
                return 0
            if action == "approve":
                res = engine.decide_action(args.proposal_id, approve=True, actor=args.actor)
                payload = {"ok": bool(res.get("changed", False)), "proposal": res}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        f"Approval {res['proposal_id']}: status={res['status']} changed={res.get('changed')}",
                    ],
                )
                return 0 if res.get("changed") else 1
            if action == "reject":
                res = engine.decide_action(args.proposal_id, approve=False, actor=args.actor)
                payload = {"ok": bool(res.get("changed", False)), "proposal": res}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        f"Rejection {res['proposal_id']}: status={res['status']} changed={res.get('changed')}",
                    ],
                )
                return 0 if res.get("changed") else 1

        if cmd == "serve":
            tray: RasenTrayController | None = None
            if args.tray or args.headless_tray:
                _tray_fb_map = {"accept": "accepted", "dismiss": "dismissed", "ignore": "ignored"}
                tray = RasenTrayController(
                    headless=True if args.headless_tray else None,
                    on_feedback=lambda dom, kind: engine.record_feedback(
                        dom, _tray_fb_map.get(kind, kind)
                    ),
                )
                tray.start()
                engine.tray_controller = tray
            server = engine.create_loopback_server(
                host=args.host,
                port=args.port,
                admin_token=args.token,
            )
            info = {
                "ok": True,
                "base_url": server.base_url,
                "host": server.host,
                "port": server.port,
                "exclusive_addr": server.exclusive_addr_enabled,
                "tray_attached": tray is not None,
            }
            _emit(
                info,
                as_json=args.json,
                human_lines=[
                    f"Rasen-Fuukin Loopback Server listening on {server.base_url} "
                    f"(exclusive_addr={server.exclusive_addr_enabled}, tray={tray is not None})",
                ],
            )
            sys.stdout.flush()
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.stop()
                if tray is not None:
                    tray.stop()
            return 0

        if cmd == "roi":
            action = args.roi_action
            if action == "status":
                res = engine.roi.summary()
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"ROI Ledger: entries={res['entries']} net={res['net_roi_usd']} USD "
                            f"(saved={res['gross_saved_usd']} / cost={res['flash_cost_usd']} | "
                            f"multiple={res['roi_multiple']}x | tax_alert={res['tax_alert']})"
                        ),
                    ],
                )
                return 0
            if action == "record":
                res = engine.roi.record_event(
                    args.role,
                    prompt_tokens=args.prompt_tokens,
                    cached_l0_tokens=args.cached_l0_tokens,
                    completion_tokens=args.completion_tokens,
                    saved_flagship_tokens=args.saved_flagship_tokens,
                    cliff_200k_avoided=bool(args.cliff_200k_avoided),
                    intent_id=args.intent_id,
                    now_iso=args.now_iso,
                )
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"ROI Recorded [{res['role']}] #{res['id']}: "
                            f"net={res['net_roi_usd']} USD (saved={res['gross_saved_usd']} / cost={res['flash_cost_usd']})"
                        ),
                    ],
                )
                return 0
            if action == "set-pricing":
                overrides: dict[str, str] = {}
                for field_name in (
                    "flash_input",
                    "flash_cached_l0",
                    "flash_output",
                    "flagship_input",
                    "cliff_200k_multiplier",
                ):
                    val = getattr(args, field_name, None)
                    if val is not None:
                        overrides[field_name] = val
                pricing = engine.roi.set_pricing(**overrides)
                payload = {"ok": True, "pricing": pricing}
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        "ROI Pricing Updated: "
                        + ", ".join(f"{k}={v}" for k, v in sorted(pricing.items())),
                    ],
                )
                return 0

        if cmd == "epoch":
            action = args.epoch_action
            if args.vault_dir is not None:
                if engine._is_memory_db:
                    raise ValueError("EpochColdVault requires a file-backed SQLite database")
                vault = EpochColdVault(
                    engine.db_path,
                    args.vault_dir,
                    seal_fn=engine.seals.seal,
                    verify_seal_fn=engine.seals.verify,
                )
            else:
                if engine.epoch_vault is None:
                    raise ValueError("EpochColdVault requires a file-backed SQLite database")
                vault = engine.epoch_vault

            if action == "scan":
                res = vault.scan_candidates(
                    older_than_days=args.older_than_days,
                    now_iso=args.now_iso,
                )
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Epoch Scan (>{res['older_than_days']}d): "
                            f"intentions={res['eligible_intentions']} monologues={res['eligible_monologues']} "
                            f"protected_active={res['protected_active_count']}"
                        ),
                    ],
                )
                return 0
            if action == "seal":
                res = vault.seal_epoch(
                    older_than_days=args.older_than_days,
                    now_iso=args.now_iso,
                )
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Epoch Sealed: sealed={res['sealed']} epoch_id={res['epoch_id']} "
                            f"intentions={res['intention_count']} monologues={res['monologue_count']}"
                        ),
                    ],
                )
                return 0
            if action == "verify":
                res = vault.verify_vault()
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Epoch Vault Verify: ok={res['ok']} epochs={res['epoch_count']} "
                            f"sealed_intentions={res['sealed_intentions']} broken={len(res['broken_epochs'])}"
                        ),
                    ],
                )
                return 0 if res.get("ok") else 1
            if action == "restore":
                res = vault.restore_epoch(args.epoch_id)
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Epoch Restored {res['epoch_id']}: "
                            f"intentions={res['restored_intentions']} resealed={res['resealed_count']} "
                            f"monologues={res['restored_monologues']}"
                        ),
                    ],
                )
                return 0

        if cmd == "radar":
            action = args.radar_action
            if action == "probe":
                res = engine.probe_transcript(args.path, now_epoch=args.now_epoch)
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Thermal Radar [{res['thermal_state']}]: "
                            f"TTL={res['remaining_ttl_sec']:.1f}s/250s "
                            f"tokens={res['estimated_tokens']:,} ({res['cliff_level']}) "
                            f"action={res['recommended_action']}"
                        ),
                    ],
                )
                return 0
            if action == "sync":
                res = engine.sync_transcript(
                    args.path,
                    now_epoch=args.now_epoch,
                    force=bool(args.force),
                    origin_trust=args.origin_trust,
                    auto_compile=not args.no_compile,
                    domain=args.domain,
                )
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Thermal Sync [{res['thermal_state']}]: synced={res['synced']} "
                            f"reason={res['reason']} bytes={res['bytes_read']} lines={res['lines_synced']}"
                        ),
                    ],
                )
                return 0

        if cmd == "daemon":
            action = args.daemon_action
            if action == "run-once":
                runner = engine.create_daemon_runner(
                    sync_cards=not args.no_sync_cards,
                    lock_path=args.lock_path,
                )
                res = runner.step_once(now_iso=args.now_iso)
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Daemon Run-Once: ok={res['ok']} tick={res['tick']} "
                            f"hooks={res['hooks_succeeded']}/{res['hooks_run']} "
                            f"errors={len(res['errors'])}"
                        ),
                    ],
                )
                return 0 if res.get("ok") else 1
            if action == "start":
                if args.max_ticks is not None and args.max_ticks <= 0:
                    raise ValueError("--max-ticks must be a positive integer")
                runner = engine.create_daemon_runner(
                    interval_sec=args.interval,
                    sync_cards=not args.no_sync_cards,
                    lock_path=args.lock_path,
                )
                runner.start()
                try:
                    if args.max_ticks is not None:
                        deadline = time.monotonic() + max(5.0, runner.interval_sec * args.max_ticks * 10.0)
                        while runner.tick_count < args.max_ticks and time.monotonic() < deadline:
                            time.sleep(min(0.02, runner.interval_sec))
                    else:
                        while runner.is_running:
                            time.sleep(0.25)
                except KeyboardInterrupt:
                    pass
                finally:
                    runner.stop()
                payload = {
                    "ok": True,
                    "ticks": runner.tick_count,
                    "interval_sec": runner.interval_sec,
                    "lock_path": str(runner.lock_path) if runner.lock_path is not None else None,
                    "last_result": runner.last_result,
                    "last_error": runner.last_error,
                }
                _emit(
                    payload,
                    as_json=args.json,
                    human_lines=[
                        f"Daemon Stopped cleanly after {runner.tick_count} tick(s) (interval={runner.interval_sec}s)",
                    ],
                )
                return 0

        if cmd == "import":
            import_args = list(args.import_args or ())
            if import_args:
                res = BootstrapImporterPlugin().handle_cli(import_args, engine=engine)
            else:
                importer = RasenBootstrapImporter(engine)
                cwd = Path.cwd()
                tasks_dir = cwd / ".agents" / "tasks"
                checkpoints_dir = cwd / ".agents" / "checkpoints"
                reports: dict[str, dict[str, Any]] = {}
                if tasks_dir.is_dir():
                    reports["tasks"] = importer.import_tasks_dir(tasks_dir)
                if checkpoints_dir.is_dir():
                    reports["checkpoints"] = importer.import_checkpoints_dir(checkpoints_dir)
                res = {
                    "ok": True,
                    "sources": list(reports.keys()),
                    "imported": sum(int(r.get("imported", 0)) for r in reports.values()),
                    "skipped_duplicates": sum(
                        int(r.get("skipped_duplicates", 0)) for r in reports.values()
                    ),
                    "skipped_unsafe": sum(
                        int(r.get("skipped_unsafe", 0)) for r in reports.values()
                    ),
                    "reports": reports,
                }
            _emit(
                res,
                as_json=args.json,
                human_lines=[
                    (
                        f"Import Complete: imported={res.get('imported', 0)} "
                        f"skipped_duplicates={res.get('skipped_duplicates', 0)} "
                        f"skipped_unsafe={res.get('skipped_unsafe', 0)}"
                    ),
                ],
            )
            return 0

        if cmd == "migrate":
            if args.status:
                res = engine.schema_status()
                _emit(
                    res,
                    as_json=args.json,
                    human_lines=[
                        (
                            f"Schema Status: user_version={res['current_version']}/{res['target_version']} "
                            f"up_to_date={res['up_to_date']} applied={len(res['applied_migrations'])}"
                        ),
                    ],
                )
                return 0
            res = engine.migrate_database()
            _emit(
                res,
                as_json=args.json,
                human_lines=[
                    (
                        f"Schema Migrate: v{res['previous_version']} -> v{res['current_version']} "
                        f"(applied={len(res['applied'])}, backup={res['backup_path']})"
                    ),
                ],
            )
            return 0

        parser.error(f"Unknown command: {cmd}")
        return 2
    except (
        ValueError,
        KeyError,
        FileNotFoundError,
        FileExistsError,
        PermissionError,
        DaemonAlreadyRunningError,
        EpochVerificationError,
        SchemaMigrationError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    finally:
        engine.close()


if __name__ == "__main__":
    raise SystemExit(main())
