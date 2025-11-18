# KernelRootWatch – Windows kernel anomaly detector (driver + CLI)

KernelRootWatch is a Windows kernel driver and user-mode CLI that work together to spot basic
rootkit-style anomalies:

* processes visible in kernel but missing from the standard Win32 process list;
* new processes compared to an initial baseline taken when the driver loads.

The driver is a read-only observer: it does **not** hook SSDT, does not patch kernel memory and
does not interfere with other drivers. It uses documented callbacks
(`PsSetCreateProcessNotifyRoutineEx`) and a simple IOCTL protocol to expose snapshots to user-mode.

This repository contains:

* `driver/` – WDK driver sources (KM driver, non-PnP, single device).
* `user/KernelRootWatch.Cli` – .NET console tool that talks to the driver, performs diffs and writes JSON/HTML reports.
* `user/KernelRootWatch.Tests` – small test project for the snapshot diff logic.

> Note: the first version focuses on process-level anomalies. Module and SSDT checks can be added
> on top of the same NT device/IOCTL interface without changing user-mode.

---

## Driver overview

The driver:

* creates a device `\Device\KernelRootWatch` and a symbolic link `\\.\KernelRootWatch`;
* on load, takes a **baseline snapshot** of all processes in the system;
* registers `PsSetCreateProcessNotifyRoutineEx` and records process start/exit events;
* exposes two IOCTLs:

  * `IOCTL_KRW_GET_BASELINE` – returns the baseline snapshot;
  * `IOCTL_KRW_GET_CURRENT` – returns the current snapshot generated on demand.

Each snapshot is a packed structure containing up to N process entries:

```c
typedef struct _KRW_PROCESS_ENTRY {
    ULONG ProcessId;
    CHAR  ImageName[64]; // truncated PsGetProcessImageFileName
} KRW_PROCESS_ENTRY;

typedef struct _KRW_SNAPSHOT {
    ULONG TotalProcesses;    // total number in kernel snapshot
    ULONG ReturnedProcesses; // number included in this buffer
    KRW_PROCESS_ENTRY Entries[1]; // variable-length array
} KRW_SNAPSHOT;
```

User-mode allocates the buffer; the driver fills as many entries as will fit. If there are more
processes than the buffer can contain, `ReturnedProcesses < TotalProcesses`.

The driver is intended to be built with the **Windows Driver Kit (WDK)** as a KM driver targeting
Windows 10/11 x64.

---

## CLI overview

The CLI (`krwctl.exe`) is a .NET console application that:

* opens the device `\\.\KernelRootWatch`;
* requests baseline and current snapshots via IOCTLs;
* enumerates user-mode processes via `System.Diagnostics.Process.GetProcesses()`;
* computes three groups:

  * `hidden_kernel_only` – PIDs present in kernel snapshot but missing from user-mode list;
  * `new_since_baseline` – PIDs present in current snapshot but not in baseline;
  * `terminated_since_baseline` – PIDs present in baseline but missing from current snapshot.

It then writes:

* `kernelrootwatch-report.json` – machine-readable report;
* `kernelrootwatch-report.html` – minimal HTML summary suitable for attaching to tickets.

Example usage:

```powershell
# Run as administrator (driver already loaded)
krwctl.exe scan
```

Output:

```text
[+] KernelRootWatch scan completed.
    Hidden processes (kernel-only): 0
    New since baseline: 3
    Terminated since baseline: 5
    Report JSON:  kernelrootwatch-report.json
    Report HTML:  kernelrootwatch-report.html
```

---

## Building

### Driver

Requirements:

* Windows 10/11 x64
* Visual Studio with WDK / EWDK (KMDF)

Steps (high level):

1. Create a new **Empty WDM/KM driver** project in Visual Studio.
2. Add `driver/KernelRootWatch.c` and `driver/KernelRootWatch.h` to the project.
3. Set:

   * Target platform: x64
   * Configuration: Win10 (or later) / Release
4. Build and sign the driver with a test certificate or use test-signing mode.

The code is written to be compatible with KMDF/WDM style projects – it does not depend on
framework objects and only uses `DriverEntry` for initialisation.

### CLI

Requirements:

* .NET 8 SDK

```powershell
cd user/KernelRootWatch.Cli
dotnet build -c Release
```

The resulting binary will be in `user/KernelRootWatch.Cli/bin/Release/net8.0/`.

### Tests

Tests only cover pure diff/report logic and do not require the driver:

```powershell
cd user/KernelRootWatch.Tests
dotnet test
```

---

## Safety

KernelRootWatch is deliberately conservative:

* it only takes snapshots and registers callbacks; it does not hook SSDT or patch tables;
* it only allocates memory from non-paged pool for the baseline snapshot and frees it on unload;
* all IOCTLs are `METHOD_BUFFERED` and perform bounds checks before writing to user buffers.

This makes it suitable as a lab tool or educational reference for process-level anomaly detection
without diving into aggressive anti-rootkit behaviour.
