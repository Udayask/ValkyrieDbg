#pragma once
// The dbg_agent window (default when started without --console): status, connected debugger, debugged
// processes with Detach/Kill, port options, connection info. Win32 + comctl32 only, so it runs under Wine.

#include "agent_status_model.hpp"

namespace wdbg {

int RunAgentGui(const AgentArgs& args);

} // namespace wdbg
