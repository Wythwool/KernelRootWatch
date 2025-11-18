using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace KernelRootWatch.Cli;

public static class Program
{
    private const uint FILE_DEVICE_UNKNOWN = 0x00000022;
    private const uint METHOD_BUFFERED = 0;
    private const uint FILE_ANY_ACCESS = 0;

    private static uint CTL_CODE(uint deviceType, uint function, uint method, uint access) =>
        ((deviceType << 16) | (access << 14) | (function << 2) | method);

    private static readonly uint IOCTL_KRW_GET_BASELINE =
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS);
    private static readonly uint IOCTL_KRW_GET_CURRENT =
        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS);

    public static void Main(string[] args)
    {
        string command = args.Length > 0 ? args[0].ToLowerInvariant() : "scan";
        if (command is "help" or "-h" or "--help")
        {
            PrintUsage();
            return;
        }

        switch (command)
        {
            case "scan":
                RunScan();
                break;
            default:
                Console.Error.WriteLine($"Unknown command: {command}");
                PrintUsage();
                Environment.Exit(1);
                break;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("KernelRootWatch CLI");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  krwctl scan");
        Console.WriteLine();
        Console.WriteLine("Commands:");
        Console.WriteLine("  scan   Take baseline + current snapshots and write JSON/HTML report.");
    }

    private static void RunScan()
    {
        using var handle = OpenDevice();
        if (handle.IsInvalid)
        {
            Console.Error.WriteLine("Failed to open \\.\\KernelRootWatch. Are you running as Administrator and is the driver loaded?");
            Environment.Exit(1);
        }

        byte[] baselineBuf = QuerySnapshot(handle, IOCTL_KRW_GET_BASELINE);
        byte[] currentBuf = QuerySnapshot(handle, IOCTL_KRW_GET_CURRENT);

        var baseline = KernelSnapshot.FromBuffer(baselineBuf);
        var current = KernelSnapshot.FromBuffer(currentBuf);

        var result = ReportGenerator.Analyze(baseline, current);

        string jsonPath = Path.GetFullPath("kernelrootwatch-report.json");
        string htmlPath = Path.GetFullPath("kernelrootwatch-report.html");

        ReportGenerator.WriteJson(result, jsonPath);
        ReportGenerator.WriteHtml(result, htmlPath);

        Console.WriteLine("[+] KernelRootWatch scan completed.");
        Console.WriteLine($"    Hidden processes (kernel-only): {result.HiddenKernelOnly.Count}");
        Console.WriteLine($"    New since baseline: {result.NewSinceBaseline.Count}");
        Console.WriteLine($"    Terminated since baseline: {result.TerminatedSinceBaseline.Count}");
        Console.WriteLine($"    Report JSON:  {jsonPath}");
        Console.WriteLine($"    Report HTML:  {htmlPath}");
    }

    private static SafeFileHandle OpenDevice()
    {
        var handle = CreateFile(
            @"\\.\KernelRootWatch",
            FileAccess.GenericRead,
            FileShare.Read | FileShare.Write,
            IntPtr.Zero,
            CreationDisposition.OpenExisting,
            0,
            IntPtr.Zero
        );
        if (handle.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFile(\\.\\KernelRootWatch) failed.");
        }
        return handle;
    }

    private static byte[] QuerySnapshot(SafeFileHandle handle, uint ioctl)
    {
        // 64 KB buffer should be enough for typical systems; driver will truncate if needed.
        int bufferSize = 64 * 1024;
        byte[] buffer = new byte[bufferSize];
        if (!DeviceIoControl(
                handle,
                ioctl,
                IntPtr.Zero,
                0,
                buffer,
                buffer.Length,
                out int bytesReturned,
                IntPtr.Zero))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"DeviceIoControl 0x{ioctl:x} failed.");
        }

        Array.Resize(ref buffer, bytesReturned);
        return buffer;
    }

    [Flags]
    private enum FileAccess : uint
    {
        GenericRead = 0x80000000,
        GenericWrite = 0x40000000,
    }

    [Flags]
    private enum FileShare : uint
    {
        Read = 0x00000001,
        Write = 0x00000002,
    }

    private enum CreationDisposition : uint
    {
        OpenExisting = 3,
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(
        string fileName,
        FileAccess desiredAccess,
        FileShare shareMode,
        IntPtr securityAttributes,
        CreationDisposition creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        int nInBufferSize,
        [Out] byte[] lpOutBuffer,
        int nOutBufferSize,
        out int lpBytesReturned,
        IntPtr lpOverlapped
    );
}
