#include "KernelRootWatch.h"

KRW_GLOBALS g_KrwGlobals;

static VOID KrwFreeBaseline(VOID);
static NTSTATUS KrwBuildProcessList(
    _Outptr_result_buffer_all_maybenull_(*OutCount) PKRW_PROCESS_ENTRY* OutEntries,
    _Out_ PULONG OutCount
    );

DRIVER_INITIALIZE DriverEntry;

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING devName = RTL_CONSTANT_STRING(KRW_DEVICE_NAME);
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(KRW_SYM_LINK_NAME);
    NTSTATUS status;
    PDEVICE_OBJECT deviceObject = NULL;

    RtlZeroMemory(&g_KrwGlobals, sizeof(g_KrwGlobals));
    g_KrwGlobals.DriverObject = DriverObject;

    status = IoCreateDevice(
        DriverObject,
        0,
        &devName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &deviceObject
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }

    g_KrwGlobals.DeviceObject = deviceObject;

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(deviceObject);
        g_KrwGlobals.DeviceObject = NULL;
        return status;
    }

    ExInitializeFastMutex(&g_KrwGlobals.BaselineLock);
    g_KrwGlobals.Baseline = NULL;
    g_KrwGlobals.BaselineCount = 0;

    DriverObject->DriverUnload = KrwUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = KrwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]  = KrwCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = KrwDeviceControl;

    // Take initial baseline snapshot
    KrwCaptureBaseline();

    deviceObject->Flags |= DO_BUFFERED_IO;
    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    return STATUS_SUCCESS;
}

VOID
KrwUnload(
    _In_ PDRIVER_OBJECT DriverObject
    )
{
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(KRW_SYM_LINK_NAME);

    KrwFreeBaseline();

    IoDeleteSymbolicLink(&symLink);

    if (g_KrwGlobals.DeviceObject != NULL) {
        IoDeleteDevice(g_KrwGlobals.DeviceObject);
        g_KrwGlobals.DeviceObject = NULL;
    }

    UNREFERENCED_PARAMETER(DriverObject);
}

NTSTATUS
KrwCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS
KrwDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    switch (code) {
    case IOCTL_KRW_GET_BASELINE:
        {
            PKRW_SNAPSHOT out = (PKRW_SNAPSHOT)Irp->AssociatedIrp.SystemBuffer;
            ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;

            if (outLen < sizeof(KRW_SNAPSHOT)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            ExAcquireFastMutex(&g_KrwGlobals.BaselineLock);
            ULONG total = g_KrwGlobals.BaselineCount;
            ULONG maxEntries = (outLen - sizeof(KRW_SNAPSHOT)) / sizeof(KRW_PROCESS_ENTRY);
            ULONG toCopy = total;
            if (toCopy > maxEntries) {
                toCopy = maxEntries;
            }

            out->TotalProcesses = total;
            out->ReturnedProcesses = toCopy;

            if (toCopy > 0 && g_KrwGlobals.Baseline != NULL) {
                RtlCopyMemory(
                    out->Entries,
                    g_KrwGlobals.Baseline,
                    toCopy * sizeof(KRW_PROCESS_ENTRY)
                );
            }
            ExReleaseFastMutex(&g_KrwGlobals.BaselineLock);

            info = sizeof(KRW_SNAPSHOT) + toCopy * sizeof(KRW_PROCESS_ENTRY);
            status = STATUS_SUCCESS;
        }
        break;

    case IOCTL_KRW_GET_CURRENT:
        {
            PKRW_SNAPSHOT out = (PKRW_SNAPSHOT)Irp->AssociatedIrp.SystemBuffer;
            ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;

            if (outLen < sizeof(KRW_SNAPSHOT)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            ULONG maxEntries = (outLen - sizeof(KRW_SNAPSHOT)) / sizeof(KRW_PROCESS_ENTRY);
            PKRW_PROCESS_ENTRY list = NULL;
            ULONG count = 0;
            status = KrwBuildProcessList(&list, &count);
            if (!NT_SUCCESS(status)) {
                break;
            }

            ULONG toCopy = count;
            if (toCopy > maxEntries) {
                toCopy = maxEntries;
            }
            out->TotalProcesses = count;
            out->ReturnedProcesses = toCopy;

            if (toCopy > 0 && list != NULL) {
                RtlCopyMemory(
                    out->Entries,
                    list,
                    toCopy * sizeof(KRW_PROCESS_ENTRY)
                );
            }

            if (list != NULL) {
                ExFreePoolWithTag(list, 'prKW');
            }

            info = sizeof(KRW_SNAPSHOT) + toCopy * sizeof(KRW_PROCESS_ENTRY);
            status = STATUS_SUCCESS;
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID
KrwFreeBaseline(VOID)
{
    ExAcquireFastMutex(&g_KrwGlobals.BaselineLock);
    if (g_KrwGlobals.Baseline != NULL) {
        ExFreePoolWithTag(g_KrwGlobals.Baseline, 'prKW');
        g_KrwGlobals.Baseline = NULL;
        g_KrwGlobals.BaselineCount = 0;
    }
    ExReleaseFastMutex(&g_KrwGlobals.BaselineLock);
}

VOID
KrwCaptureBaseline(VOID)
{
    PKRW_PROCESS_ENTRY list = NULL;
    ULONG count = 0;

    if (!NT_SUCCESS(KrwBuildProcessList(&list, &count))) {
        return;
    }

    ExAcquireFastMutex(&g_KrwGlobals.BaselineLock);
    if (g_KrwGlobals.Baseline != NULL) {
        ExFreePoolWithTag(g_KrwGlobals.Baseline, 'prKW');
    }
    g_KrwGlobals.Baseline = list;
    g_KrwGlobals.BaselineCount = count;
    ExReleaseFastMutex(&g_KrwGlobals.BaselineLock);
}

static NTSTATUS
KrwBuildProcessList(
    _Outptr_result_buffer_all_maybenull_(*OutCount) PKRW_PROCESS_ENTRY* OutEntries,
    _Out_ PULONG OutCount
    )
{
    NTSTATUS status = STATUS_SUCCESS;
    PKRW_PROCESS_ENTRY entries = NULL;
    ULONG capacity = 128;
    ULONG count = 0;

    *OutEntries = NULL;
    *OutCount = 0;

    entries = (PKRW_PROCESS_ENTRY)ExAllocatePoolWithTag(NonPagedPoolNx, capacity * sizeof(KRW_PROCESS_ENTRY), 'prKW');
    if (entries == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    PEPROCESS process = PsGetNextProcess(NULL);
    while (process != NULL) {
        ULONG pid = (ULONG)(ULONG_PTR)PsGetProcessId(process);
        const char* image = PsGetProcessImageFileName(process);
        CHAR nameBuf[KRW_MAX_IMAGE_NAME] = {0};

        if (image != NULL) {
            size_t len = strnlen(image, KRW_MAX_IMAGE_NAME - 1);
            RtlCopyMemory(nameBuf, image, len);
        }

        if (count == capacity) {
            ULONG newCapacity = capacity * 2;
            PKRW_PROCESS_ENTRY newEntries = (PKRW_PROCESS_ENTRY)ExAllocatePoolWithTag(
                NonPagedPoolNx,
                newCapacity * sizeof(KRW_PROCESS_ENTRY),
                'prKW'
            );
            if (newEntries == NULL) {
                status = STATUS_INSUFFICIENT_RESOURCES;
                ObDereferenceObject(process);
                break;
            }
            RtlCopyMemory(newEntries, entries, count * sizeof(KRW_PROCESS_ENTRY));
            ExFreePoolWithTag(entries, 'prKW');
            entries = newEntries;
            capacity = newCapacity;
        }

        entries[count].ProcessId = pid;
        RtlCopyMemory(entries[count].ImageName, nameBuf, KRW_MAX_IMAGE_NAME);
        count++;

        PEPROCESS next = PsGetNextProcess(process);
        ObDereferenceObject(process);
        process = next;
    }

    if (!NT_SUCCESS(status)) {
        if (entries != NULL) {
            ExFreePoolWithTag(entries, 'prKW');
        }
        return status;
    }

    *OutEntries = entries;
    *OutCount = count;
    return STATUS_SUCCESS;
}
