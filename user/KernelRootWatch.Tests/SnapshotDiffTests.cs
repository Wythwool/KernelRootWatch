using System.Collections.Generic;
using KernelRootWatch.Cli;
using Xunit;

namespace KernelRootWatch.Tests;

public class SnapshotDiffTests
{
    private static KernelSnapshot MakeSnapshot(params (uint pid, string name)[] procs)
    {
        var list = new List<KernelSnapshot.ProcessInfo>();
        foreach (var (pid, name) in procs)
        {
            list.Add(new KernelSnapshot.ProcessInfo(pid, name));
        }
        return new KernelSnapshot(list);
    }

    [Fact]
    public void DetectsNewAndTerminatedProcesses()
    {
        var baseline = MakeSnapshot(
            (1, "System"),
            (100, "explorer.exe"),
            (200, "cmd.exe")
        );

        var current = MakeSnapshot(
            (1, "System"),
            (100, "explorer.exe"),
            (300, "weird.exe")
        );

        var result = ReportGenerator.Analyze(baseline, current);

        // Terminated: PID 200
        Assert.Contains(result.TerminatedSinceBaseline, f => f.Pid == 200);

        // New: PID 300
        Assert.Contains(result.NewSinceBaseline, f => f.Pid == 300);
    }
}
