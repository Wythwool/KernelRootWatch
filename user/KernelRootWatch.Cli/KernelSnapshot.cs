using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace KernelRootWatch.Cli;

public sealed class KernelSnapshot
{
    public sealed record ProcessInfo(uint Pid, string ImageName);

    public IReadOnlyList<ProcessInfo> Processes { get; }

    public KernelSnapshot(IReadOnlyList<ProcessInfo> processes)
    {
        Processes = processes;
    }

    public static KernelSnapshot FromBuffer(byte[] buffer)
    {
        if (buffer.Length < Marshal.SizeOf<KrwSnapshot>())
            throw new ArgumentException("Buffer too small for KRW_SNAPSHOT header.");

        unsafe
        {
            fixed (byte* ptr = buffer)
            {
                var header = Marshal.PtrToStructure<KrwSnapshot>((nint)ptr);
                var list = new List<ProcessInfo>((int)header.ReturnedProcesses);

                int entrySize = Marshal.SizeOf<KrwProcessEntry>();
                nint entryPtr = (nint)ptr + Marshal.OffsetOf<KrwSnapshot>(nameof(KrwSnapshot.Entries)).ToInt32();

                for (int i = 0; i < header.ReturnedProcesses; i++)
                {
                    var entry = Marshal.PtrToStructure<KrwProcessEntry>(entryPtr);
                    string name = ExtractString(entry.ImageName);
                    list.Add(new ProcessInfo(entry.ProcessId, name));
                    entryPtr += entrySize;
                }

                return new KernelSnapshot(list);
            }
        }
    }

    private static string ExtractString(byte[] bytes)
    {
        int len = Array.IndexOf(bytes, (byte)0);
        if (len < 0) len = bytes.Length;
        return System.Text.Encoding.ASCII.GetString(bytes, 0, len);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct KrwSnapshot
    {
        public uint TotalProcesses;
        public uint ReturnedProcesses;
        public KrwProcessEntry Entries;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct KrwProcessEntry
    {
        public uint ProcessId;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)]
        public byte[] ImageName;
    }
}
