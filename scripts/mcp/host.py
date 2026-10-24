"""Free's Qt host for the pinned official Nexus service (protocol unchanged)."""
import os
from pathlib import Path
import sys

STATE = Path(__file__).resolve().parent
sys.path.insert(0, str(STATE / "site"))

import idaapi
import ida_kernwin
import ida_nexus.plugin
from ida_nexus._session import NexusSession, save_current_database

_session = None
_hook = None


def stop_worker():
    # Nexus invokes this on its watchdog thread. IDA cleanup must run on the UI.
    def finish():
        import ida_pro
        try:
            save_current_database()
            _session.stop()
        except Exception as exc:
            ida_kernwin.msg(f"[ida-free-mcp] Save/stop failed: {exc}\n")
            ida_pro.qexit(1)
        ida_pro.qexit(0)
        return False
    ida_kernwin.execute_ui_requests((finish,))


class Ready(ida_kernwin.UI_Hooks):
    def ready_to_run(self):
        _session.start(autoanalysis=False)
        ida_kernwin.msg("[ida-free-mcp] Managed Qt worker registered.\n")

    def postprocess_action(self):
        _session.reconcile_autoanalysis(disabled_is_complete=True)


class FreeMCPPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "Official IDA MCP with the IDA Free Qt host adapter"
    help = ""
    wanted_name = "IDA Free MCP"
    wanted_hotkey = ""

    def init(self):
        global _session, _hook
        if os.environ.get("IDA_FREE_MCP_WORKER") == "1":
            _session = NexusSession(
                backend="gui", managed=True,
                record_suffix=os.environ["IDA_FREE_MCP_SUFFIX"],
                lease_grace=float(os.environ["IDA_FREE_MCP_GRACE"]),
                on_shutdown=stop_worker, unattributed_operation_label="IDA Free Qt worker",
            )
            _session.hook_analysis()
            _hook = Ready()
            _hook.hook()
            return idaapi.PLUGIN_KEEP
        return idaapi.PLUGIN_KEEP if ida_nexus.plugin.init(owner="ida-free-mcp") else idaapi.PLUGIN_SKIP

    def run(self, arg):
        if _session is not None:
            ida_kernwin.msg("[ida-free-mcp] Managed Qt worker active.\n")
        else:
            ida_nexus.plugin.run(caller="ida-free-mcp")

    def term(self):
        if _hook is not None:
            _hook.unhook()
        if _session is not None:
            _session.stop()
            # Keep registration lifetime lock until IDA has closed the DB on exit.
        else:
            ida_nexus.plugin.term()
