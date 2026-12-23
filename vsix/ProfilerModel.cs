using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Windows.Media;

namespace ValkyrieDbg
{
    [DataContract]
    public sealed class ValkProfDocument
    {
        [DataMember(Name = "schema")] public string Schema { get; set; } = string.Empty;
        [DataMember(Name = "meta")] public ValkProfMeta Meta { get; set; } = new ValkProfMeta();
        [DataMember(Name = "globalPmu")] public Dictionary<string, ValkProfPmu> GlobalPmu { get; set; }
        [DataMember(Name = "ecBreakdown")] public List<ValkProfBucket> EcBreakdown { get; set; } = new List<ValkProfBucket>();
        [DataMember(Name = "hotspots")] public List<ValkProfHotspot> Hotspots { get; set; } = new List<ValkProfHotspot>();
        [DataMember(Name = "callEdges")] public List<ValkProfCallEdge> CallEdges { get; set; } = new List<ValkProfCallEdge>();
        [DataMember(Name = "topWaits")] public List<ValkProfWait> TopWaits { get; set; } = new List<ValkProfWait>();
        [DataMember(Name = "lineHeat")] public List<ValkProfFileHeat> LineHeat { get; set; } = new List<ValkProfFileHeat>();
        [DataMember(Name = "flameGraph")] public ValkProfFlameNode FlameGraph { get; set; }
        [DataMember(Name = "threads")] public List<ValkProfThread> Threads { get; set; } = new List<ValkProfThread>();

        public string SourcePath { get; set; } = string.Empty;
    }

    [DataContract]
    public sealed class ValkProfMeta
    {
        [DataMember(Name = "target")] public string Target { get; set; } = string.Empty;
        [DataMember(Name = "agentBuild")] public string AgentBuild { get; set; } = string.Empty;
        [DataMember(Name = "host")] public string Host { get; set; } = string.Empty;
        [DataMember(Name = "nativeMachine")] public string NativeMachine { get; set; } = string.Empty;
        [DataMember(Name = "sampleRateHz")] public int SampleRateHz { get; set; }
        [DataMember(Name = "durationMs")] public double DurationMs { get; set; }
        [DataMember(Name = "totalSamples")] public long TotalSamples { get; set; }
        [DataMember(Name = "onCpuSamples")] public long OnCpuSamples { get; set; }
        [DataMember(Name = "offCpuSamples")] public long OffCpuSamples { get; set; }
    }

    [DataContract]
    public sealed class ValkProfPmu
    {
        [DataMember(Name = "cycles")] public long Cycles { get; set; }
        [DataMember(Name = "instructions")] public long Instructions { get; set; }
        [DataMember(Name = "ipc")] public double Ipc { get; set; }
        [DataMember(Name = "l1dMpki")] public double L1dMpki { get; set; }
        [DataMember(Name = "l2dMpki")] public double L2dMpki { get; set; }
        [DataMember(Name = "branchMpki")] public double BranchMpki { get; set; }
        [DataMember(Name = "frontendStallPct")] public double FrontendStallPct { get; set; }
        [DataMember(Name = "backendStallPct")] public double BackendStallPct { get; set; }
        [DataMember(Name = "l1iTlbMpki")] public double L1iTlbMpki { get; set; }
        [DataMember(Name = "l1dTlbMpki")] public double L1dTlbMpki { get; set; }
    }

    public sealed class PmuClusterRow
    {
        public string Scope { get; set; } = string.Empty;
        public string Cluster { get; set; } = string.Empty;
        public double Ipc { get; set; }
        public double L1dMpki { get; set; }
        public double L2dMpki { get; set; }
        public double BranchMpki { get; set; }
        public double FrontendStallPct { get; set; }
        public double BackendStallPct { get; set; }
        public double L1dTlbMpki { get; set; }
        public long Cycles { get; set; }
        public long Instructions { get; set; }
    }

    [DataContract]
    public sealed class ValkProfBucket
    {
        [DataMember(Name = "id")] public string Id { get; set; } = string.Empty;
        [DataMember(Name = "name")] public string Name { get; set; } = string.Empty;
        [DataMember(Name = "color")] public string Color { get; set; } = "#607D8B";
        [DataMember(Name = "samples")] public long Samples { get; set; }
        [DataMember(Name = "pct")] public double Pct { get; set; }
    }

    [DataContract]
    public sealed class ValkProfHotspot
    {
        [DataMember(Name = "key")] public string Key { get; set; } = string.Empty;
        [DataMember(Name = "module")] public string Module { get; set; } = string.Empty;
        [DataMember(Name = "function")] public string Function { get; set; } = string.Empty;
        [DataMember(Name = "sourceFile")] public string SourceFile { get; set; } = string.Empty;
        [DataMember(Name = "line")] public int Line { get; set; }
        [DataMember(Name = "bucketId")] public string BucketId { get; set; } = string.Empty;
        [DataMember(Name = "bucket")] public string Bucket { get; set; } = string.Empty;
        [DataMember(Name = "color")] public string Color { get; set; } = "#607D8B";
        [DataMember(Name = "selfSamples")] public long SelfSamples { get; set; }
        [DataMember(Name = "totalSamples")] public long TotalSamples { get; set; }
        [DataMember(Name = "selfPct")] public double SelfPct { get; set; }
        [DataMember(Name = "totalPct")] public double TotalPct { get; set; }
        [DataMember(Name = "pmu")] public Dictionary<string, ValkProfPmu> Pmu { get; set; }

        public string SourceLocation => string.IsNullOrEmpty(SourceFile)
            ? string.Empty
            : (Line > 0 ? $"{Path.GetFileName(SourceFile)}:{Line}" : Path.GetFileName(SourceFile));
    }

    [DataContract]
    public sealed class ValkProfCallEdge
    {
        [DataMember(Name = "caller")] public string Caller { get; set; } = string.Empty;
        [DataMember(Name = "callee")] public string Callee { get; set; } = string.Empty;
        [DataMember(Name = "samples")] public long Samples { get; set; }
        [DataMember(Name = "pct")] public double Pct { get; set; }
    }

    [DataContract]
    public sealed class ValkProfWait
    {
        [DataMember(Name = "reason")] public string Reason { get; set; } = string.Empty;
        [DataMember(Name = "samples")] public long Samples { get; set; }
        [DataMember(Name = "pct")] public double Pct { get; set; }
    }

    [DataContract]
    public sealed class ValkProfLineHeatEntry
    {
        [DataMember(Name = "line")] public int Line { get; set; }
        [DataMember(Name = "selfSamples")] public long SelfSamples { get; set; }
        [DataMember(Name = "selfPct")] public double SelfPct { get; set; }
    }

    [DataContract]
    public sealed class ValkProfFileHeat
    {
        [DataMember(Name = "file")] public string File { get; set; } = string.Empty;
        [DataMember(Name = "lines")] public List<ValkProfLineHeatEntry> Lines { get; set; } = new List<ValkProfLineHeatEntry>();
    }

    [DataContract]
    public sealed class ValkProfFlameNode
    {
        [DataMember(Name = "name")] public string Name { get; set; } = string.Empty;
        [DataMember(Name = "module")] public string Module { get; set; } = string.Empty;
        [DataMember(Name = "sourceFile")] public string SourceFile { get; set; } = string.Empty;
        [DataMember(Name = "line")] public int Line { get; set; }
        [DataMember(Name = "bucketId")] public string BucketId { get; set; } = string.Empty;
        [DataMember(Name = "color")] public string Color { get; set; } = "#607D8B";
        [DataMember(Name = "samples")] public long Samples { get; set; }
        [DataMember(Name = "selfSamples")] public long SelfSamples { get; set; }
        [DataMember(Name = "pct")] public double Pct { get; set; }
        [DataMember(Name = "selfPct")] public double SelfPct { get; set; }
        [DataMember(Name = "children")] public List<ValkProfFlameNode> Children { get; set; } = new List<ValkProfFlameNode>();
    }

    [DataContract]
    public sealed class ValkProfSpan
    {
        [DataMember(Name = "startMs")] public double StartMs { get; set; }
        [DataMember(Name = "endMs")] public double EndMs { get; set; }
        [DataMember(Name = "isOffCpu")] public bool IsOffCpu { get; set; }
        [DataMember(Name = "bucketId")] public string BucketId { get; set; } = string.Empty;
        [DataMember(Name = "color")] public string Color { get; set; } = "#607D8B";
        [DataMember(Name = "label")] public string Label { get; set; } = string.Empty;
    }

    [DataContract]
    public sealed class ValkProfThread
    {
        [DataMember(Name = "pid")] public uint Pid { get; set; }
        [DataMember(Name = "tid")] public uint Tid { get; set; }
        [DataMember(Name = "name")] public string Name { get; set; } = string.Empty;
        [DataMember(Name = "onCpuSamples")] public long OnCpuSamples { get; set; }
        [DataMember(Name = "offCpuSamples")] public long OffCpuSamples { get; set; }
        [DataMember(Name = "offCpuPct")] public double OffCpuPct { get; set; }
        [DataMember(Name = "waitMsByReason")] public Dictionary<string, double> WaitMsByReason { get; set; }
        [DataMember(Name = "spans")] public List<ValkProfSpan> Spans { get; set; } = new List<ValkProfSpan>();
    }

    /// <summary>
    /// Shared process-wide store for the currently loaded ValkyrieProf document so the Profiler Tool Window
    /// and all open VS Editor Source-Line Heat Margins stay synchronized in real time.
    /// </summary>
    public static class ValkyrieProfileStore
    {
        private static readonly object _gate = new object();
        private static ValkProfDocument _active;
        private static bool _heatMarginEnabled = true;

        public static event EventHandler ProfileChanged;

        public static ValkProfDocument ActiveProfile
        {
            get { lock (_gate) return _active; }
        }

        public static bool HeatMarginEnabled
        {
            get { lock (_gate) return _heatMarginEnabled; }
            set
            {
                bool changed;
                lock (_gate)
                {
                    changed = (_heatMarginEnabled != value);
                    _heatMarginEnabled = value;
                }
                if (changed) ProfileChanged?.Invoke(null, EventArgs.Empty);
            }
        }

        public static void SetActiveProfile(ValkProfDocument doc)
        {
            lock (_gate) _active = doc;
            ProfileChanged?.Invoke(null, EventArgs.Empty);
        }

        public static ValkProfDocument LoadFromFile(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                throw new FileNotFoundException("Profile file not found.", path);

            string json = File.ReadAllText(path, Encoding.UTF8);
            var doc = ParseJson(json);
            doc.SourcePath = path;
            SetActiveProfile(doc);
            return doc;
        }

        public static ValkProfDocument ParseJson(string json)
        {
            var settings = new DataContractJsonSerializerSettings
            {
                UseSimpleDictionaryFormat = true,
            };
            var serializer = new DataContractJsonSerializer(typeof(ValkProfDocument), settings);
            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(json)))
            {
                var doc = serializer.ReadObject(ms) as ValkProfDocument;
                if (doc == null || doc.Schema != "valkprof-v1")
                    throw new InvalidDataException($"Unsupported profile schema (expected 'valkprof-v1', got '{doc?.Schema ?? "<null>"}').");
                return doc;
            }
        }

        /// <summary>
        /// Runs bundled/dev valk_prof.exe export --synthetic --out &lt;temp&gt; and loads it directly.
        /// </summary>
        public static ValkProfDocument GenerateAndLoadSynthetic(string valkProfExe)
        {
            if (string.IsNullOrWhiteSpace(valkProfExe) || !File.Exists(valkProfExe))
                throw new FileNotFoundException("Could not find valk_prof.exe.", valkProfExe);

            Directory.CreateDirectory(LaunchConfig.SettingsDir);
            string outPath = Path.Combine(LaunchConfig.SettingsDir, "synthetic_demo.valkprof.json");

            var psi = new ProcessStartInfo
            {
                FileName = valkProfExe,
                Arguments = $"export --synthetic --out \"{outPath}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using (var proc = Process.Start(psi))
            {
                if (proc == null) throw new InvalidOperationException("Failed to start valk_prof.exe.");
                string stderr = proc.StandardError.ReadToEnd();
                proc.WaitForExit(15000);
                if (proc.ExitCode != 0)
                    throw new InvalidOperationException($"valk_prof.exe exited with code {proc.ExitCode}: {stderr}");
            }
            return LoadFromFile(outPath);
        }

        /// <summary>
        /// Matches an open VS editor file path against the active profile's lineHeat entries
        /// (exact path -> longest trailing path-component suffix >= 2 -> filename fallback).
        /// </summary>
        public static Dictionary<int, ValkProfLineHeatEntry> GetLineHeatForFile(string editorFilePath)
        {
            ValkProfDocument doc;
            bool enabled;
            lock (_gate)
            {
                doc = _active;
                enabled = _heatMarginEnabled;
            }
            if (!enabled || doc == null || doc.LineHeat == null || doc.LineHeat.Count == 0 || string.IsNullOrEmpty(editorFilePath))
                return null;

            string normEditor = NormalizePath(editorFilePath);
            string[] editorParts = SplitPath(normEditor);
            if (editorParts.Length == 0) return null;

            ValkProfFileHeat best = null;
            int bestScore = 0;

            foreach (var fh in doc.LineHeat)
            {
                if (string.IsNullOrEmpty(fh?.File) || fh.Lines == null || fh.Lines.Count == 0) continue;
                string normCand = NormalizePath(fh.File);
                if (string.Equals(normCand, normEditor, StringComparison.Ordinal))
                {
                    best = fh;
                    break;
                }
                int score = CountSuffixComponents(editorParts, SplitPath(normCand));
                if (score > bestScore)
                {
                    bestScore = score;
                    best = fh;
                }
            }

            if (best == null) return null;
            var map = new Dictionary<int, ValkProfLineHeatEntry>();
            foreach (var l in best.Lines)
            {
                if (l.Line > 0) map[l.Line] = l;
            }
            return map;
        }

        public static Color ParseHexColor(string hex, Color fallback)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(hex))
                {
                    var obj = ColorConverter.ConvertFromString(hex);
                    if (obj is Color c) return c;
                }
            }
            catch { }
            return fallback;
        }

        private static string NormalizePath(string p) => p.Replace('/', '\\').Trim().ToLowerInvariant();

        private static string[] SplitPath(string p) =>
            p.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);

        private static int CountSuffixComponents(string[] a, string[] b)
        {
            int ia = a.Length - 1, ib = b.Length - 1, n = 0;
            while (ia >= 0 && ib >= 0 && string.Equals(a[ia], b[ib], StringComparison.Ordinal))
            {
                n++; ia--; ib--;
            }
            return n;
        }
    }
}
