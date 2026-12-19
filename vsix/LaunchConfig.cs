using System;
using System.Collections.Generic;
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
    public sealed class LaunchConfig
    {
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
    {{
      ""name"": ""ValkyrieDbg Launch"",
      ""type"": ""wine-dll-dbg"",
      ""request"": ""launch"",
      ""autoStartAgent"": {(AutoStartAgent ? "true" : "false")},
      ""agentPath"": ""{JsonEscape(bundledAgentPath)}"",
      ""followChildren"": {(FollowChildren ? "true" : "false")},
      ""host"": ""{JsonEscape(string.IsNullOrWhiteSpace(Host) ? "127.0.0.1" : Host.Trim())}"",
      ""port"": {(Port > 0 && Port <= 65535 ? Port : 47110)},
      ""program"": ""{JsonEscape(ExecutablePath?.Trim() ?? string.Empty)}"",
      ""args"": {argsJson},
      ""cwd"": ""{JsonEscape(cwd)}"",
      ""targetDlls"": ""{JsonEscape(TargetDlls?.Trim() ?? string.Empty)}"",
      ""symbolPaths"": {symsJson},
      ""stopOnEntry"": {(StopOnEntry ? "true" : "false")}
    }}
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
  ""vsixVersion"": ""1.0.10"",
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
