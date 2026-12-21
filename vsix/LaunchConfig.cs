using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading.Tasks;

namespace ValkyrieDbg
{
    [DataContract]
    public sealed class RemoteProcessItem
    {
        [DataMember(Name = "pid")] public int Pid { get; set; }
        [DataMember(Name = "ppid")] public int ParentPid { get; set; }
        [DataMember(Name = "name")] public string Name { get; set; } = string.Empty;

        public string DisplayLabel => $"{Pid,6}   {Name}";
        public override string ToString() => DisplayLabel;
    }

    [DataContract]
    public sealed class LaunchConfig
    {
        [DataMember] public bool AttachMode { get; set; } = false;
        [DataMember] public int AttachProcessId { get; set; } = 0;
        [DataMember] public string ExecutablePath { get; set; } = DevBuildPath("Debug", "test_launcher.exe");
        [DataMember] public string WorkingDirectory { get; set; } = DevBuildPath("Debug");
        [DataMember] public string Arguments { get; set; } = "--loops 10 --workers 2";
        [DataMember] public string TargetDlls { get; set; } = "test_host.exe,fake_d3d12.dll,d3d12.dll";
        [DataMember] public string SymbolPaths { get; set; } = DevBuildPath("Debug");
        [DataMember] public string Host { get; set; } = "127.0.0.1";
        [DataMember] public int Port { get; set; } = 47110;
        [DataMember] public bool AutoStartAgent { get; set; } = true;
        [DataMember] public bool FollowChildren { get; set; } = true;
        [DataMember] public bool StopOnEntry { get; set; } = true;
        [DataMember] public bool EnableDapLog { get; set; } = false;
        /// <summary>
        /// Wall-clock limit (seconds) for one F10/F11 on a single source line before the adapter stops
        /// mid-line and hands control back (dbg_adapter.exe --step-timeout). 0 = no limit. Default 10.
        /// </summary>
        [DataMember] public int StepTimeoutSeconds { get; set; } = 10;
        /// <summary>
        /// Optional explicit folder containing freshly built dbg_adapter.exe / dbg_agent.exe.
        /// Checked before VALKYRIEDBG_ROOT and the VSIX-bundled Native\ copies.
        /// </summary>
        [DataMember] public string DevBinariesDir { get; set; } = string.Empty;

        /// <summary>
        /// Optional dev-checkout root (env var VALKYRIEDBG_ROOT, e.g. C:\src\ValkyrieDbg) used for
        /// first-run defaults and preferred over VSIX-bundled native binaries when present.
        /// </summary>
        public static string DevRoot => (Environment.GetEnvironmentVariable("VALKYRIEDBG_ROOT") ?? string.Empty).Trim();

        /// <summary>Returns DevRoot\build\bin\&lt;config&gt;[\file], or "" when VALKYRIEDBG_ROOT is unset.</summary>
        public static string DevBuildPath(string config, string fileName = null)
        {
            if (string.IsNullOrEmpty(DevRoot)) return string.Empty;
            string dir = Path.Combine(DevRoot, "build", "bin", config);
            return string.IsNullOrEmpty(fileName) ? dir : Path.Combine(dir, fileName);
        }

        /// <summary>
        /// Resolves dbg_adapter.exe and dbg_agent.exe in priority order:
        ///   1. Explicit DevBinariesDir (from LaunchConfig)
        ///   2. VALKYRIEDBG_ROOT\build\bin\Release
        ///   3. Bundled &lt;extDir&gt;\Native\
        /// </summary>
        public static void ResolveNativePaths(string extDir, string devBinariesDir,
                                              out string adapterPath, out string agentPath,
                                              out string adapterSource, out string agentSource)
        {
            string bundledDir = Path.Combine(extDir ?? string.Empty, "Native");
            string bundledAdapter = Path.Combine(bundledDir, "dbg_adapter.exe");
            string bundledAgent = Path.Combine(bundledDir, "dbg_agent.exe");
            string explicitDir = (devBinariesDir ?? string.Empty).Trim();

            adapterPath = bundledAdapter;
            adapterSource = "bundled VSIX";
            if (!string.IsNullOrEmpty(explicitDir) && File.Exists(Path.Combine(explicitDir, "dbg_adapter.exe")))
            {
                adapterPath = Path.Combine(explicitDir, "dbg_adapter.exe");
                adapterSource = "DevBinariesDir";
            }
            else
            {
                string devAdapter = DevBuildPath("Release", "dbg_adapter.exe");
                if (!string.IsNullOrEmpty(devAdapter) && File.Exists(devAdapter))
                {
                    adapterPath = devAdapter;
                    adapterSource = "VALKYRIEDBG_ROOT";
                }
            }

            agentPath = bundledAgent;
            agentSource = "bundled VSIX";
            if (!string.IsNullOrEmpty(explicitDir) && File.Exists(Path.Combine(explicitDir, "dbg_agent.exe")))
            {
                agentPath = Path.Combine(explicitDir, "dbg_agent.exe");
                agentSource = "DevBinariesDir";
            }
            else
            {
                string devAgent = DevBuildPath("Release", "dbg_agent.exe");
                if (!string.IsNullOrEmpty(devAgent) && File.Exists(devAgent))
                {
                    agentPath = devAgent;
                    agentSource = "VALKYRIEDBG_ROOT";
                }
            }
        }

        public static string SettingsDir => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ValkyrieDbg");

        public static string LogsDir => Path.Combine(SettingsDir, "logs");

        public static string SettingsFilePath => Path.Combine(SettingsDir, "last_launch.json");

        public static LaunchConfig Load()
        {
            try
            {
                if (File.Exists(SettingsFilePath))
                {
                    using (var fs = File.OpenRead(SettingsFilePath))
                    {
                        var ser = new DataContractJsonSerializer(typeof(LaunchConfig));
                        if (ser.ReadObject(fs) is LaunchConfig cfg)
                            return cfg;
                    }
                }
            }
            catch
            {
            }
            return new LaunchConfig();
        }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(SettingsDir);
                using (var fs = File.Create(SettingsFilePath))
                {
                    var ser = new DataContractJsonSerializer(typeof(LaunchConfig));
                    ser.WriteObject(fs, this);
                }
            }
            catch
            {
            }
        }

        public static List<string> SplitCommandLineArgs(string commandLine)
        {
            var result = new List<string>();
            if (string.IsNullOrWhiteSpace(commandLine))
                return result;

            var current = new StringBuilder();
            bool inQuotes = false;
            for (int i = 0; i < commandLine.Length; i++)
            {
                char c = commandLine[i];
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                }
                else if (char.IsWhiteSpace(c) && !inQuotes)
                {
                    if (current.Length > 0)
                    {
                        result.Add(current.ToString());
                        current.Clear();
                    }
                }
                else
                {
                    current.Append(c);
                }
            }
            if (current.Length > 0)
                result.Add(current.ToString());
            return result;
        }

        public static string ConvertWindowsPathToWslWinePath(string winPath)
        {
            if (string.IsNullOrWhiteSpace(winPath))
                return winPath;
            string p = winPath.Trim();
            if (p.StartsWith("Z:\\mnt\\", StringComparison.OrdinalIgnoreCase))
                return p;
            if (p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
            {
                char drive = char.ToLowerInvariant(p[0]);
                string rest = p.Substring(3).Replace('/', '\\');
                return $"Z:\\mnt\\{drive}\\{rest}";
            }
            return p;
        }

        public static async Task<bool> PingAgentAsync(string host, int port, int timeoutMs = 600)
        {
            try
            {
                using (var client = new TcpClient())
                {
                    var connectTask = client.ConnectAsync(host, port);
                    var completed = await Task.WhenAny(connectTask, Task.Delay(timeoutMs)).ConfigureAwait(false);
                    return completed == connectTask && client.Connected;
                }
            }
            catch
            {
                return false;
            }
        }

        public static Task<(bool ok, string message)> RunAdbForwardAsync(int port)
        {
            return Task.Run(() =>
            {
                try
                {
                    var psi = new ProcessStartInfo("adb", $"forward tcp:{port} tcp:{port}")
                    {
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true
                    };
                    using (var proc = Process.Start(psi))
                    {
                        if (proc == null) return (false, "Could not start adb");
                        string stdout = proc.StandardOutput.ReadToEnd();
                        string stderr = proc.StandardError.ReadToEnd();
                        if (!proc.WaitForExit(5000))
                        {
                            try { proc.Kill(); } catch { }
                            return (false, "adb forward timed out");
                        }
                        if (proc.ExitCode == 0)
                        {
                            return (true, $"adb forward tcp:{port} -> device tcp:{port} active");
                        }
                        string err = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
                        return (false, string.IsNullOrWhiteSpace(err) ? $"adb exited with code {proc.ExitCode}" : err.Trim());
                    }
                }
                catch (Exception ex)
                {
                    return (false, $"adb failed ({ex.Message}). Ensure Android platform-tools (adb.exe) is on PATH.");
                }
            });
        }

        public static Task<(bool ok, List<RemoteProcessItem> processes, string error)> ListProcessesAsync(
            string adapterExePath, string host, int port, bool localDirect)
        {
            return Task.Run(() =>
            {
                if (localDirect)
                {
                    try
                    {
                        var list = new List<RemoteProcessItem>();
                        foreach (var p in Process.GetProcesses())
                        {
                            try
                            {
                                if (p.Id <= 0) continue;
                                list.Add(new RemoteProcessItem { Pid = p.Id, Name = p.ProcessName + ".exe" });
                            }
                            catch { }
                            finally { p.Dispose(); }
                        }
                        list.Sort((a, b) =>
                        {
                            int cmp = StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name);
                            return cmp != 0 ? cmp : a.Pid.CompareTo(b.Pid);
                        });
                        return (true, list, string.Empty);
                    }
                    catch (Exception ex)
                    {
                        return (false, new List<RemoteProcessItem>(), ex.Message);
                    }
                }

                try
                {
                    if (string.IsNullOrEmpty(adapterExePath) || !File.Exists(adapterExePath))
                    {
                        return (false, new List<RemoteProcessItem>(), "dbg_adapter.exe not found");
                    }
                    var psi = new ProcessStartInfo(
                        adapterExePath,
                        $"--list-processes --host \"{host}\" --port {port}")
                    {
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true,
                        StandardOutputEncoding = Encoding.UTF8
                    };
                    using (var proc = Process.Start(psi))
                    {
                        if (proc == null) return (false, new List<RemoteProcessItem>(), "Could not start dbg_adapter.exe");
                        string stdout = proc.StandardOutput.ReadToEnd();
                        string stderr = proc.StandardError.ReadToEnd();
                        if (!proc.WaitForExit(5000))
                        {
                            try { proc.Kill(); } catch { }
                            return (false, new List<RemoteProcessItem>(), "ListProcesses timed out");
                        }
                        if (proc.ExitCode != 0)
                        {
                            string err = string.IsNullOrWhiteSpace(stderr) ? $"exit {proc.ExitCode}" : stderr.Trim();
                            return (false, new List<RemoteProcessItem>(), err);
                        }
                        using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(stdout)))
                        {
                            var ser = new DataContractJsonSerializer(typeof(List<RemoteProcessItem>));
                            var items = ser.ReadObject(ms) as List<RemoteProcessItem> ?? new List<RemoteProcessItem>();
                            return (true, items, string.Empty);
                        }
                    }
                }
                catch (Exception ex)
                {
                    return (false, new List<RemoteProcessItem>(), ex.Message);
                }
            });
        }

        private static string JsonEscape(string s)
        {
            if (string.IsNullOrEmpty(s))
                return string.Empty;
            var sb = new StringBuilder(s.Length + 8);
            foreach (char c in s)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        public string WriteDebugAdapterLaunchJson(string adapterExePath, string bundledAgentPath)
        {
            Directory.CreateDirectory(SettingsDir);
            Directory.CreateDirectory(LogsDir);
            string launchJsonPath = Path.Combine(SettingsDir, "active_launch.json");
            // Always enable lightweight rotating JSONL flight recorder; checkbox enables verbose raw DAP payloads
            string adapterArgs = $"--log-dir \\\"{JsonEscape(LogsDir)}\\\"" +
                                 (EnableDapLog ? " --verbose-log" : "") +
                                 $" --step-timeout {Math.Max(0, StepTimeoutSeconds)}";

            var argList = SplitCommandLineArgs(Arguments);
            var argsJson = new StringBuilder("[");
            for (int i = 0; i < argList.Count; i++)
            {
                if (i > 0) argsJson.Append(", ");
                argsJson.Append('"').Append(JsonEscape(argList[i])).Append('"');
            }
            argsJson.Append(']');

            var symList = new List<string>();
            if (!string.IsNullOrWhiteSpace(SymbolPaths))
            {
                foreach (string raw in SymbolPaths.Split(new[] { ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string trimmed = raw.Trim();
                    if (!string.IsNullOrEmpty(trimmed))
                        symList.Add(trimmed);
                }
            }
            var symsJson = new StringBuilder("[");
            for (int i = 0; i < symList.Count; i++)
            {
                if (i > 0) symsJson.Append(", ");
                symsJson.Append('"').Append(JsonEscape(symList[i])).Append('"');
            }
            symsJson.Append(']');

            string cwd = WorkingDirectory?.Trim() ?? string.Empty;
            if (string.IsNullOrEmpty(cwd) && !string.IsNullOrEmpty(ExecutablePath))
            {
                int sep = ExecutablePath.LastIndexOfAny(new[] { '\\', '/' });
                if (sep > 0) cwd = ExecutablePath.Substring(0, sep);
            }

            string hostVal = JsonEscape(string.IsNullOrWhiteSpace(Host) ? "127.0.0.1" : Host.Trim());
            int portVal = (Port > 0 && Port <= 65535) ? Port : 47110;
            string configBlock;
            if (AttachMode)
            {
                configBlock = $@"    {{
      ""name"": ""ValkyrieDbg Attach"",
      ""type"": ""wine-dll-dbg"",
      ""request"": ""attach"",
      ""processId"": {Math.Max(0, AttachProcessId)},
      ""autoStartAgent"": {(AutoStartAgent ? "true" : "false")},
      ""agentPath"": ""{JsonEscape(bundledAgentPath)}"",
      ""followChildren"": {(FollowChildren ? "true" : "false")},
      ""host"": ""{hostVal}"",
      ""port"": {portVal},
      ""targetDlls"": ""{JsonEscape(TargetDlls?.Trim() ?? string.Empty)}"",
      ""symbolPaths"": {symsJson}
    }}";
            }
            else
            {
                configBlock = $@"    {{
      ""name"": ""ValkyrieDbg Launch"",
      ""type"": ""wine-dll-dbg"",
      ""request"": ""launch"",
      ""autoStartAgent"": {(AutoStartAgent ? "true" : "false")},
      ""agentPath"": ""{JsonEscape(bundledAgentPath)}"",
      ""followChildren"": {(FollowChildren ? "true" : "false")},
      ""host"": ""{hostVal}"",
      ""port"": {portVal},
      ""program"": ""{JsonEscape(ExecutablePath?.Trim() ?? string.Empty)}"",
      ""args"": {argsJson},
      ""cwd"": ""{JsonEscape(cwd)}"",
      ""targetDlls"": ""{JsonEscape(TargetDlls?.Trim() ?? string.Empty)}"",
      ""symbolPaths"": {symsJson},
      ""stopOnEntry"": {(StopOnEntry ? "true" : "false")}
    }}";
            }

            string json = $@"{{
  ""version"": ""0.2.0"",
  ""adapter"": ""{JsonEscape(adapterExePath)}"",
  ""adapterArgs"": ""{adapterArgs}"",
  ""languageMappings"": {{
    ""C++"": {{
      ""languageId"": ""3A12D0B7-C26C-11D0-B442-00A0244A1DD2"",
      ""extensions"": [ "".cpp"", "".cc"", "".cxx"", "".c"", "".h"", "".hpp"", "".inl"", ""*"" ]
    }}
  }},
  ""configurations"": [
{configBlock}
  ]
}}";

            File.WriteAllText(launchJsonPath, json, new UTF8Encoding(false));
            return launchJsonPath;
        }

        public static int ExportDiagnosticsZip(string outputZipPath)
        {
            Directory.CreateDirectory(SettingsDir);
            Directory.CreateDirectory(LogsDir);

            int includedLogs = 0;
            if (File.Exists(outputZipPath))
                File.Delete(outputZipPath);

            using (var zipStream = new FileStream(outputZipPath, FileMode.Create, FileAccess.ReadWrite))
            using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Create))
            {
                void AddFileSafe(string diskPath, string entryName)
                {
                    if (!File.Exists(diskPath)) return;
                    var entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                    using (var src = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (var dst = entry.Open())
                    {
                        src.CopyTo(dst);
                    }
                }

                AddFileSafe(Path.Combine(SettingsDir, "active_launch.json"), "active_launch.json");
                AddFileSafe(SettingsFilePath, "last_launch.json");

                if (Directory.Exists(LogsDir))
                {
                    foreach (string logFile in Directory.GetFiles(LogsDir, "*.jsonl"))
                    {
                        AddFileSafe(logFile, "logs/" + Path.GetFileName(logFile));
                        includedLogs++;
                    }
                }

                string envJson = $@"{{
  ""vsixVersion"": ""1.0.11"",
  ""exportedAtUtc"": ""{DateTime.UtcNow:O}"",
  ""osVersion"": ""{JsonEscape(Environment.OSVersion.ToString())}"",
  ""is64BitProcess"": {(Environment.Is64BitProcess ? "true" : "false")},
  ""includedLogFiles"": {includedLogs}
}}";
                var envEntry = archive.CreateEntry("environment.json", CompressionLevel.Optimal);
                using (var sw = new StreamWriter(envEntry.Open(), new UTF8Encoding(false)))
                {
                    sw.Write(envJson);
                }
            }

            return includedLogs;
        }
    }
}
