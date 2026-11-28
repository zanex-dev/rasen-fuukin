"""Zero-top-level-coupling integration bridges for rasen-fuukin."""

from rasen_fuukin.bridges.mcp_stdio import (
    MCP_PROTOCOL_VERSION,
    RasenMCPServer,
    run_mcp_stdio,
)
from rasen_fuukin.bridges.reiji import (
    ReijiBridgePlugin,
    ReijiCardBridge,
)
from rasen_fuukin.bridges.shinobu import (
    RasenShinobuPlugin,
    create_plugin,
)
from rasen_fuukin.bridges.star_panel import (
    TAB_ID as STAR_PANEL_TAB_ID,
    TAB_TITLE as STAR_PANEL_TAB_TITLE,
    THEME as STAR_PANEL_THEME,
    StarPanelBridgePlugin,
    create_plugin as create_star_panel_plugin,
)
from rasen_fuukin.bridges.win_tray import (
    HeadlessTraySink,
    RasenTrayController,
    RasenWinTray,
    TrayNotification,
    build_balloon_info_flags,
    truncate_tray_text,
)

__all__ = [
    "HeadlessTraySink",
    "MCP_PROTOCOL_VERSION",
    "RasenMCPServer",
    "RasenShinobuPlugin",
    "RasenTrayController",
    "RasenWinTray",
    "ReijiBridgePlugin",
    "ReijiCardBridge",
    "STAR_PANEL_TAB_ID",
    "STAR_PANEL_TAB_TITLE",
    "STAR_PANEL_THEME",
    "StarPanelBridgePlugin",
    "TrayNotification",
    "build_balloon_info_flags",
    "create_plugin",
    "create_star_panel_plugin",
    "run_mcp_stdio",
    "truncate_tray_text",
]
