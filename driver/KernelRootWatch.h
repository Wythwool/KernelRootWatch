#pragma once

#include <ntddk.h>

#define KRW_DEVICE_NAME      L"\\Device\\KernelRootWatch"
#define KRW_SYM_LINK_NAME    L"\\DosDevices\\KernelRootWatch"

#define KRW_MAX_IMAGE_NAME   64

#define KRW_IOCTL_INDEX      0x800

#define IOCTL_KRW_GET_BASELINE CTL_CODE(FILE_DEVICE_UNKNOWN, KRW_IOCTL_INDEX + 0, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_KRW_GET_CURRENT  CTL_CODE(FILE_DEVICE_UNKNOWN, KRW_IOCTL_INDEX + 1, METHOD_BUFFERED, FILE_READ_DATA)

typedef struct _KRW_PROCESS_ENTRY {
    ULONG ProcessId;
    CHAR  ImageName[KRW_MAX_IMAGE_NAME];
} KRW_PROCESS_ENTRY, *PKRW_PROCESS_ENTRY;

typedef struct _KRW_SNAPSHOT {
    ULONG TotalProcesses;
    ULONG ReturnedProcesses;
    KRW_PROCESS_ENTRY Entries[1]; // variable length
} KRW_SNAPSHOT, *PKRW_SNAPSHOT;

typedef struct _KRW_GLOBALS {
    PDRIVER_OBJECT DriverObject;
    PDEVICE_OBJECT DeviceObject;
    FAST_MUTEX     BaselineLock;
    PKRW_PROCESS_ENTRY Baseline;
    ULONG          BaselineCount;
} KRW_GLOBALS, *PKRW_GLOBALS;

extern KRW_GLOBALS g_KrwGlobals;

DRIVER_UNLOAD KrwUnload;
DRIVER_DISPATCH KrwCreateClose;
DRIVER_DISPATCH KrwDeviceControl;

VOID KrwCaptureBaseline(VOID);
NTSTATUS KrwCaptureCurrentSnapshot(
    _Out_writes_bytes_to_(OutputBufferLength, *BytesWritten) PKRW_SNAPSHOT Snapshot,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG BytesWritten
    );
