using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.VisualStudio.Shell;
using Task = System.Threading.Tasks.Task;

namespace ValkyrieDbg
{
    [PackageRegistration(UseManagedResourcesOnly = true, AllowsBackgroundLoading = true)]
    [Guid(PackageGuidString)]
    [ProvideMenuResource("Menus.ctmenu", 1)]
    [ProvideToolWindow(typeof(ProfilerToolWindow))]
    public sealed class ValkyriePackage : AsyncPackage
    {
        public const string PackageGuidString = "b333af6f-8c1e-4d9a-9f41-7e2a9d10c551";

        protected override async Task InitializeAsync(CancellationToken cancellationToken, IProgress<ServiceProgressData> progress)
        {
            await JoinableTaskFactory.SwitchToMainThreadAsync(cancellationToken);
            await ValkyrieLaunchCommand.InitializeAsync(this);
        }
    }
}
