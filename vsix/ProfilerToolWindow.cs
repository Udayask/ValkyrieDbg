using System;
using System.Runtime.InteropServices;
using Microsoft.VisualStudio.Shell;

namespace ValkyrieDbg
{
    [Guid("b333af6f-8c1e-4d9a-9f41-7e2a9d10c554")]
    public sealed class ProfilerToolWindow : ToolWindowPane
    {
        public ProfilerToolWindow() : base(null)
        {
            Caption = "ValkyrieProf — Native Profiler";
            Content = new ProfilerToolWindowControl();
        }
    }
}
