using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace KernelRootWatch.Cli;

public static class ReportGenerator
{
    public sealed record Finding(uint Pid, string ImageName, string Reason);

    public sealed record ScanResult(
        DateTime Timestamp,
        IReadOnlyList<Finding> HiddenKernelOnly,
        IReadOnlyList<Finding> NewSinceBaseline,
        IReadOnlyList<Finding> TerminatedSinceBaseline
    );

    public static ScanResult Analyze(KernelSnapshot baseline, KernelSnapshot current)
    {
        var baselineMap = baseline.Processes.ToDictionary(p => p.Pid, p => p.ImageName);
        var currentMap = current.Processes.ToDictionary(p => p.Pid, p => p.ImageName);

        var userProcesses = Process.GetProcesses()
            .GroupBy(p => (uint)p.Id)
            .ToDictionary(g => g.Key, g => g.First().ProcessName);

        var hiddenKernelOnly = new List<Finding>();
        foreach (var kv in currentMap)
        {
            if (!userProcesses.ContainsKey(kv.Key))
            {
                hiddenKernelOnly.Add(new Finding(kv.Key, kv.Value, "kernel_only"));
            }
        }

        var newSinceBaseline = new List<Finding>();
        foreach (var kv in currentMap)
        {
            if (!baselineMap.ContainsKey(kv.Key))
            {
                newSinceBaseline.Add(new Finding(kv.Key, kv.Value, "new_since_baseline"));
            }
        }

        var terminatedSinceBaseline = new List<Finding>();
        foreach (var kv in baselineMap)
        {
            if (!currentMap.ContainsKey(kv.Key))
            {
                terminatedSinceBaseline.Add(new Finding(kv.Key, kv.Value, "terminated_since_baseline"));
            }
        }

        return new ScanResult(
            Timestamp: DateTime.UtcNow,
            HiddenKernelOnly: hiddenKernelOnly,
            NewSinceBaseline: newSinceBaseline,
            TerminatedSinceBaseline: terminatedSinceBaseline
        );
    }

    public static void WriteJson(ScanResult result, string path)
    {
        var options = new JsonSerializerOptions
        {
            WriteIndented = true
        };
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(result, options));
    }

    public static void WriteHtml(ScanResult result, string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var writer = new StreamWriter(path);

        writer.WriteLine("<!doctype html>");
        writer.WriteLine("<html><head><meta charset="utf-8" />");
        writer.WriteLine("<title>KernelRootWatch scan report</title>");
        writer.WriteLine("<style>");
        writer.WriteLine("body { font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 2rem; }");
        writer.WriteLine("h1 { margin-bottom: 0.2rem; }");
        writer.WriteLine(".section { margin-top: 1.5rem; }");
        writer.WriteLine("table { border-collapse: collapse; width: 100%; font-size: 0.9rem; }");
        writer.WriteLine("th, td { border: 1px solid #ddd; padding: 0.3rem 0.4rem; }");
        writer.WriteLine("th { background: #f5f5f5; }");
        writer.WriteLine("</style></head><body>");
        writer.WriteLine("<h1>KernelRootWatch scan</h1>");
        writer.WriteLine($"<div>Timestamp (UTC): {result.Timestamp:O}</div>");

        void WriteTable(string title, IReadOnlyList<Finding> findings)
        {
            writer.WriteLine("<div class="section">");
            writer.WriteLine($"<h2>{title} ({findings.Count})</h2>");
            if (findings.Count == 0)
            {
                writer.WriteLine("<p>None.</p>");
                writer.WriteLine("</div>");
                return;
            }
            writer.WriteLine("<table><thead><tr><th>PID</th><th>Image</th><th>Reason</th></tr></thead><tbody>");
            foreach (var f in findings.OrderBy(f => f.Pid))
            {
                writer.WriteLine($"<tr><td>{f.Pid}</td><td>{System.Net.WebUtility.HtmlEncode(f.ImageName)}</td><td>{f.Reason}</td></tr>");
            }
            writer.WriteLine("</tbody></table></div>");
        }

        WriteTable("Kernel-only processes (not in user-mode list)", result.HiddenKernelOnly);
        WriteTable("New processes since baseline", result.NewSinceBaseline);
        WriteTable("Terminated processes since baseline", result.TerminatedSinceBaseline);

        writer.WriteLine("</body></html>");
    }
}
