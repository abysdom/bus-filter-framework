/*******************************************************************************
    Bus Filter Framework (BFF)

    A framework for KMDF-based upper filter drivers to behave as bus filters.
    You don't need to write WDM drivers any more!

    https://bus-filter-framework.blogspot.com/

    Copyright (C) 2017 Yang Yuanzhi <yangyuanzhi@gmail.com>

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*******************************************************************************/
#include <ntddk.h>
#include <initguid.h>
#include "bff.h"
#include "private.h"
#include <ntstrsafe.h>

/**
Global variables
**/
// {9B72BA39-1052-4D96-9EE8-500629E4EAF1}
DEFINE_GUID(GUID_BUS_FILTER_FRAMEWORK, 0x9b72ba39, 0x1052, 0x4d96, 0x9e, 0xe8, 0x50, 0x6, 0x29, 0xe4, 0xea, 0xf1);
static PBFF_PRIVATE_CONTEXT BffPrivateContext;

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
VOID
BffDeviceDestroy(
    _In_ WDFDEVICE           Device,
    _In_ BFFDEVICE           BffDevice,
    _In_ PBFF_DEVICE_CONTEXT ChildContext
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
NTSTATUS
BffDeviceRemove(
    _In_ BFFDEVICE           BffDevice,
    _In_ PBFF_DEVICE_CONTEXT ChildContext,
    _In_ PIRP                Irp
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
NTSTATUS
BffDeviceUsageNotification(
    _In_ PBFF_DEVICE_CONTEXT ChildContext,
    _In_ PIRP                Irp
    );

static DRIVER_DISPATCH BffDispatchAny;
static IO_COMPLETION_ROUTINE BffCompleteQueryBusRelations;
static EVT_WDF_DEVICE_CONTEXT_CLEANUP BffCleanupContext;

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, BffSetInitializationData)
#pragma alloc_text(INIT, BffInitialize)
#pragma alloc_text(PAGE, BffDeviceDestroy)
#pragma alloc_text(PAGE, BffDeviceRemove)
#pragma alloc_text(PAGE, BffDeviceUsageNotification)
#pragma alloc_text(PAGE, BffCleanupContext)
#pragma alloc_text(PAGE, BffAllocateContext)
#pragma alloc_text(PAGE, BffPreprocessQueryBusRelations)
#endif

_Use_decl_annotations_
static
VOID
BffDeviceDestroy(
    _In_ WDFDEVICE           Device,
    _In_ BFFDEVICE           BffDevice,
    _In_ PBFF_DEVICE_CONTEXT ChildContext
    )
{
    PAGED_CODE();
    PBFF_DEVICE_REMOVE deviceRemove = BffPrivateContext->BffInitializationData.DeviceConfig.DeviceRemove;
    if (deviceRemove)
        deviceRemove(Device, BffDevice);

    IoDetachDevice(ChildContext->TargetDeviceObject);
    IoDeleteDevice(ChildContext->DeviceObject);
    WdfObjectDelete(BffDevice);
    WdfObjectDereference(Device);   // paired with BffDeviceAdd
}

_Use_decl_annotations_
static
NTSTATUS
BffDeviceRemove(
    _In_ BFFDEVICE           BffDevice,
    _In_ PBFF_DEVICE_CONTEXT ChildContext,
    _In_ PIRP                Irp
    )
/*++

Routine Description:

    This routine is called when the device is to be removed.
    It will detach itself from the stack before deleting itself.

Arguments:

    BffDevice - The bus filter device object to be removed.
    ChildContext - The context of BffDevice.
    Irp - The PnP IRP that requests the removal of the device.

Return Value:
    NTSTATUS
--*/
{
    PAGED_CODE();

    //
    // Quoted from https://msdn.microsoft.com/en-us/library/windows/hardware/ff561048(v=vs.85).aspx
    // If the device is still present when the PnP manager sends the
    // IRP_MN_REMOVE_DEVICE request, the bus driver retains the PDO. If, at
    // some later time, the device is physically removed from the bus, the
    // PnP manager sends another IRP_MN_REMOVE_DEVICE. Upon receipt of the
    // subsequent remove IRP, the bus driver deletes the PDO for the device.
    //
    // A bus driver must be able to handle an IRP_MN_REMOVE_DEVICE for a
    // device it has already removed and whose PDO is marked for deletion.
    // In response to such an IRP, the bus driver can succeed the IRP or
    // return STATUS_NO_SUCH_DEVICE. The PDO for the device has not yet been
    // deleted in this case, despite the bus driver's previous call to
    // IoDeleteDevice, because some component still has a reference to the
    // object. Therefore, the bus driver can access the PDO while handling
    // the second remove IRP. The bus driver must not call IoDeleteDevice a
    // second time for the PDO; the I/O system deletes the PDO when its
    // reference count reaches zero.
    //
    // A bus driver does not remove its data structures for a child device
    // until it receives an IRP_MN_REMOVE_DEVICE request for the device. A
    // bus driver might detect that a device has been removed and call
    // IoInvalidateDeviceRelations, but it must not delete the device's PDO
    // until the PnP manager sends an IRP_MN_REMOVE_DEVICE request.
    //
    if (InterlockedCompareExchange(&ChildContext->Existing, 0, 0) != 0)
    {
        //
        // The bus still reports this PDO: the device is only being stopped or disabled and its PDO
        // stays. This filter was attached when the PDO was enumerated, not through AddDevice, so it
        // must live as long as the PDO does. Pass the IRP down and keep the filter attached.
        //
        InterlockedExchange(&ChildContext->RemoveSeen, 1);
        IoSkipCurrentIrpStackLocation(Irp);
        NTSTATUS status = IoCallDriver(ChildContext->TargetDeviceObject, Irp);
        IoReleaseRemoveLock(&ChildContext->RemoveLock, Irp);
        return status;
    }

    if (!IoForwardIrpSynchronously(ChildContext->TargetDeviceObject, Irp))
    {
        Irp->IoStatus.Status = STATUS_NO_SUCH_DEVICE;
    }

    NTSTATUS status = Irp->IoStatus.Status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);

    KdPrint(("%s: Driver %p Device %p\n",
            __FUNCTION__,
            WdfDriverWdmGetDriverObject(WdfGetDriver()),
            BffDeviceWdmGetPhysicalDevice(BffDevice)));
    // Allow queued I/O operations to complete
    IoReleaseRemoveLockAndWait(&ChildContext->RemoveLock, Irp);

    //
    // At this point, all outstanding acquisitions of RemoveLock have been
    // released; the bus filter device object is ready to be removed.
    //
    WDFDEVICE device = ChildContext->Parent;
    PBFF_PARENT_CONTEXT parentContext = BffGetParentContext(device);
    WdfWaitLockAcquire(parentContext->Lock, NULL);
    RemoveEntryList(&ChildContext->List);
    BffDeviceDestroy(device, BffDevice, ChildContext);
    WdfWaitLockRelease(parentContext->Lock);

    return status;
}

_Use_decl_annotations_
static
NTSTATUS
BffDeviceUsageNotification(
    _In_ PBFF_DEVICE_CONTEXT ChildContext,
    _In_ PIRP                Irp
    )
/*++

Routine Description:

    Default handler for IRP_MN_DEVICE_USAGE_NOTIFICATION. It keeps the
    DO_POWER_PAGABLE flag of the child filter DO consistent with the
    next lower device object.

--*/
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_OBJECT filterDeviceObject = ChildContext->DeviceObject;
    PDEVICE_OBJECT targetDeviceObject = ChildContext->TargetDeviceObject;
    ULONG savedPagable = filterDeviceObject->Flags & DO_POWER_PAGABLE;
    BOOLEAN inPath = stack->Parameters.UsageNotification.InPath;
    NTSTATUS status;

    PAGED_CODE();

    //
    // A device that is in a paging/hibernation/dump path must not be
    // power-pageable. Clear the flag before the IRP goes down, as the lower
    // drivers may rely on the whole stack being non-pageable.
    //
    if (inPath)
    {
        filterDeviceObject->Flags &= ~DO_POWER_PAGABLE;
    }

    if (!IoForwardIrpSynchronously(targetDeviceObject, Irp))
    {
        Irp->IoStatus.Status = STATUS_NO_SUCH_DEVICE;
    }

    status = Irp->IoStatus.Status;

    if (NT_SUCCESS(status))
    {
        //
        // Mirror the lower device object. When the last special file is
        // removed, the lower driver sets DO_POWER_PAGABLE again, and so do we.
        //
        if (targetDeviceObject->Flags & DO_POWER_PAGABLE)
            filterDeviceObject->Flags |= DO_POWER_PAGABLE;
        else
            filterDeviceObject->Flags &= ~DO_POWER_PAGABLE;
    }
    else
    {
        //
        // The request failed; restore the original state.
        //
        filterDeviceObject->Flags = (filterDeviceObject->Flags & ~DO_POWER_PAGABLE) | savedPagable;
    }

    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

_Use_decl_annotations_
static
NTSTATUS
BffDispatchAny(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP           Irp
    )
/*++

Routine Description:

This routine sends the Irp to the next driver in line
when the Irp is not processed by this driver.

Arguments:

    DeviceObject - The WDM device object that Irp is targeting
    Irp - The I/O request packet

Return Value:

    NTSTATUS

--*/
{
    PDEVICE_EXTENSION childExtension = DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    UCHAR major = stack->MajorFunction;

    if (DeviceObject->Size < sizeof(DEVICE_OBJECT) + DEVICE_EXTENSION_SIZE ||
        !IsEqualGUID(&childExtension->Signature, &GUID_BUS_FILTER_FRAMEWORK))
    {
        //
        // This must be the upper filter device object managed by WDF.
        //
        return BffPrivateContext->WdfMajorFunction[major](DeviceObject, Irp);
    }

    //
    // This must be a Bus Filter device object.
    //
    BFFDEVICE bffDevice = childExtension->Child;
    PBFF_DEVICE_CONTEXT childContext = BffDeviceGetContext(bffDevice);
    UCHAR minor = stack->MinorFunction;
    NTSTATUS status = IoAcquireRemoveLock(&childContext->RemoveLock, Irp);
    if (!NT_SUCCESS(status))
    {
        // Failure to acquire a remove lock indicates that DeviceObject is being deleted.
        Irp->IoStatus.Status = STATUS_DELETE_PENDING;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_DELETE_PENDING;
    }

    if (major == IRP_MJ_PNP)
    {
        if (minor == IRP_MN_REMOVE_DEVICE)
        {
            // RemoveLock will be released within BffDeviceRemove.
            status = BffDeviceRemove(bffDevice, childContext, Irp);
            return status;
        }
        else if (minor <= IRP_MN_DEVICE_ENUMERATED)
        {
            PBFF_DISPATCH_PNP dispatchPnp = BffPrivateContext->BffInitializationData.PnPMinorFunction[minor];
            if (dispatchPnp)
            {
                status = dispatchPnp(bffDevice, Irp);
                IoReleaseRemoveLock(&childContext->RemoveLock, Irp);
                return status;
            }

            //
            // Default handling when the client has not supplied a handler.
            //
            if (minor == IRP_MN_DEVICE_USAGE_NOTIFICATION)
            {
                status = BffDeviceUsageNotification(childContext, Irp);
                IoReleaseRemoveLock(&childContext->RemoveLock, Irp);
                return status;
            }
        }
    }

    //
    // Forward to the parent bus driver
    //
    IoSkipCurrentIrpStackLocation(Irp);
    if (major == IRP_MJ_POWER)
    {
        status = PoCallDriver(childContext->TargetDeviceObject, Irp);
    }
    else
    {
        status = IoCallDriver(childContext->TargetDeviceObject, Irp);
    }

    //
    // For I/O operations that do not set an IoCompletion routine, a driver should call IoReleaseRemoveLock after
    // passing the current IRP to the next-lower driver, but before exiting the dispatch routine.
    //
    IoReleaseRemoveLock(&childContext->RemoveLock, Irp);

    return status;
} // end BffDispatchAny()

_IRQL_requires_max_(DISPATCH_LEVEL)
_IRQL_requires_same_
static
VOID
BffLogError(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ ULONG          UniqueId,
    _In_ NTSTATUS       ErrorCode,
    _In_ NTSTATUS       Status
    )
/*++

Routine Description:

    Routine to log an error with the Error Logger

Arguments:

    DeviceObject - the device object responsible for the error
    UniqueId     - an id for the error
    Status       - the status of the error

Return Value:

    None

--*/
{
    PIO_ERROR_LOG_PACKET errorLogEntry;

    errorLogEntry = (PIO_ERROR_LOG_PACKET)IoAllocateErrorLogEntry(DeviceObject, (UCHAR)sizeof(IO_ERROR_LOG_PACKET));

    if (errorLogEntry != NULL)
    {
        errorLogEntry->MajorFunctionCode = IRP_MJ_PNP;
        errorLogEntry->ErrorCode = ErrorCode;
        errorLogEntry->UniqueErrorValue = UniqueId;
        errorLogEntry->FinalStatus = Status;
        IoWriteErrorLogEntry(errorLogEntry);
    }
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
FORCEINLINE
LONG
BffFindExistingPDO(
    _In_ PDEVICE_RELATIONS  DeviceRelations,
    _In_ PDEVICE_OBJECT     PhysicalDeviceObject
    )
{
    for (ULONG i = 0; i < DeviceRelations->Count; ++i)
    {
        if (DeviceRelations->Objects[i] == PhysicalDeviceObject)
        {
            return 1;
        }
    }

    return 0;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
FORCEINLINE
NTSTATUS
BffFindExistingChild(
    _In_ PBFF_PARENT_CONTEXT    ParentContext,
    _In_ PDEVICE_OBJECT         PhysicalDeviceObject
    )
{
    NTSTATUS status = STATUS_NO_SUCH_DEVICE;
    PBFF_DEVICE_CONTEXT childContext;
    PLIST_ENTRY entry;

    //
    // Check if the child device has already been added to the list of children.
    //
    WdfWaitLockAcquire(ParentContext->Lock, NULL);
    for (entry = ParentContext->List.Flink; entry != &ParentContext->List; entry = entry->Flink)
    {
        childContext = CONTAINING_RECORD(entry, BFF_DEVICE_CONTEXT, List);
        if (childContext->PhysicalDeviceObject == PhysicalDeviceObject)
        {
            status = STATUS_SUCCESS;
            break;
        }
    }
    WdfWaitLockRelease(ParentContext->Lock);

    return status;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
FORCEINLINE
VOID
BffCommitChild(
    _In_ PBFF_PARENT_CONTEXT ParentContext,
    _In_ PBFF_DEVICE_CONTEXT ChildContext
    )
{
    WdfWaitLockAcquire(ParentContext->Lock, NULL);
    InsertTailList(&ParentContext->List, &ChildContext->List);
    WdfWaitLockRelease(ParentContext->Lock);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
FORCEINLINE
NTSTATUS
BffDeviceAdd(
    _In_ WDFDEVICE              Device,
    _In_ PBFF_PARENT_CONTEXT    ParentContext,
    _In_ PDEVICE_OBJECT         PhysicalDeviceObject
    )
/*++

Routine Description:

    Create and attach a bus filter DO to a PDO for an upper filter device

Arguments:

    Device - The WDF device object representing an upper filter device object
    ParentContext - The context of Device
    PhysicalDeviceObject - The PDO to which a bus filter DO is going to attach

Return Value:

    NTSTATUS

--*/
{
    //
    // Create a filter device object for this device.
    //

    PDRIVER_OBJECT driverObject = WdfDriverWdmGetDriverObject(WdfGetDriver());
    KdPrint(("%s: Driver %p Device %p\n", __FUNCTION__, driverObject, PhysicalDeviceObject));

    PDEVICE_OBJECT filterDeviceObject;
    ULONG deviceType = BffPrivateContext->BffInitializationData.DeviceConfig.DeviceType;
    ULONG deviceCharacteristics = BffPrivateContext->BffInitializationData.DeviceConfig.DeviceCharacteristics;
    NTSTATUS status = IoCreateDevice(driverObject, DEVICE_EXTENSION_SIZE, NULL, deviceType,
                                     FILE_DEVICE_SECURE_OPEN | deviceCharacteristics, FALSE, &filterDeviceObject);
    if (!NT_SUCCESS(status))
    {
        KdPrint(("%s: Cannot create filterDeviceObject: %x\n", __FUNCTION__, status));
        return status;
    }

    //
    // Create a WDF object for the filter device object, so that we can store the filter device object in its context.
    //

    WDF_OBJECT_ATTRIBUTES attr;
    BFFDEVICE child;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, BFF_DEVICE_CONTEXT);
    status = WdfObjectCreate(&attr, &child);
    if (!NT_SUCCESS(status))
    {
        KdPrint(("%s: failed to create WDF object for child device: %x\n", __FUNCTION__, status));
        goto deleteDev;
    }

    PBFF_DEVICE_CONTEXT childContext = BffDeviceGetContext(child);
    childContext->DeviceObject = filterDeviceObject;
    childContext->TargetDeviceObject = NULL;
    childContext->PhysicalDeviceObject = PhysicalDeviceObject;
    childContext->Parent = Device;
    WdfObjectReference(Device);
    IoInitializeRemoveLock(&childContext->RemoveLock, 'tFFB', 0, 0);
    InterlockedExchange(&childContext->Existing, 1);

    //
    // Initialize the device extension of the filter device object.
    //

    PDEVICE_EXTENSION childExtension = (PDEVICE_EXTENSION)filterDeviceObject->DeviceExtension;
    RtlZeroMemory(childExtension, DEVICE_EXTENSION_SIZE);
    RtlCopyMemory(&childExtension->Signature, &GUID_BUS_FILTER_FRAMEWORK, sizeof(GUID));
    childExtension->Child = child;

    //
    // Attaches the device object to the highest device object in the chain and
    // return the previously highest device object, which is passed to
    // IoCallDriver when pass IRPs down the device stack
    //

    //
    // IoAttachDeviceToDeviceStackSafe updates childContext->TargetDeviceObject
    // while holding the I/O system database lock, hence avoidance of a race
    // condition that could otherwise occur if the filterDeviceObject received
    // an IRP before childContext->TargetDeviceObject was updated.
    //
    status = IoAttachDeviceToDeviceStackSafe(filterDeviceObject,
                                             PhysicalDeviceObject,
                                             &childContext->TargetDeviceObject);
    if (!NT_SUCCESS(status))
    {
        KdPrint(("%s: Unable to attach %p to target %p\n", __FUNCTION__, filterDeviceObject, PhysicalDeviceObject));
        goto deleteObj;
    }

    //
    // Set the device flags of the filter device object to be the same as those of the target device object.
    //

    PDEVICE_OBJECT targetDeviceObject = childContext->TargetDeviceObject;

    //
    // Mirror the attributes of the next lower device object, as WDM filters conventionally do.
    //

    filterDeviceObject->Flags |= targetDeviceObject->Flags &
                                 (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_INRUSH | DO_POWER_PAGABLE);

    filterDeviceObject->AlignmentRequirement = targetDeviceObject->AlignmentRequirement;

    //
    // Characteristics: keep what the client asked for, and add the hardware-related bits the lower device reports.
    //

    filterDeviceObject->Characteristics |=
        targetDeviceObject->Characteristics &
        (FILE_REMOVABLE_MEDIA | FILE_READ_ONLY_DEVICE | FILE_FLOPPY_DISKETTE | FILE_WRITE_ONCE_MEDIA);

    //
    // Call the client's DeviceAdd callback function if it exists.
    //

    PBFF_DEVICE_ADD deviceAdd = BffPrivateContext->BffInitializationData.DeviceConfig.DeviceAdd;
    if (deviceAdd)
    {
        status = deviceAdd(Device, child);
        if (!NT_SUCCESS(status))
        {
            KdPrint(("%s: Client's DeviceAdd failed: %x\n", __FUNCTION__, status));
            goto detachDev;
        }
    }

    BffCommitChild(ParentContext, childContext);

    //
    // Clear the DO_DEVICE_INITIALIZING flag
    //

    filterDeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    return STATUS_SUCCESS;

detachDev:
    IoDetachDevice(targetDeviceObject);
deleteObj:
    WdfObjectDelete(child);
    WdfObjectDereference(Device);
deleteDev:
    IoDeleteDevice(filterDeviceObject);
    return status;
}

_Use_decl_annotations_
static
NTSTATUS
BffCompleteQueryBusRelations(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP           Irp,
    _In_ PVOID          Event
    )
/*++

Routine Description:

    Complete a Query-Bus-Relations IRP

Arguments:

    DeviceObject - The WDM upper filter device object that Irp is targeting
    Irp - The I/O request packet that queries bus relations
    Event - The KEVENT object passed by BffPreprocessQueryBusRelations

Return Value:

    NTSTATUS

--*/
{
    UNREFERENCED_PARAMETER(DeviceObject);

    if (Irp->PendingReturned == TRUE)
    {
        //
        // You will set the event only if the lower driver has returned
        // STATUS_PENDING earlier. This optimization removes the need to
        // call KeSetEvent unnecessarily and improves performance because the
        // system does not have to acquire an internal lock.
        //
        KdPrint(("%s: lower driver has completed", __FUNCTION__));
        KeSetEvent((PKEVENT)Event, IO_NO_INCREMENT, FALSE);
    }
    // This is the only status you can return.
    return STATUS_MORE_PROCESSING_REQUIRED;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
FORCEINLINE
NTSTATUS
BffForwardIrpSynchronously(
    _In_ WDFDEVICE Device,
    _In_ PIRP      Irp
    )
{
    //
    // https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/different-ways-of-handling-irps-cheat-sheet
    // Refer to Scenario 2 of the web page above.
    //
    KEVENT event;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, BffCompleteQueryBusRelations, &event, TRUE, TRUE, TRUE);
    NTSTATUS status = WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
    if (status == STATUS_PENDING)
    {
        KdPrint(("%s: wait for lower driver to complete", __FUNCTION__));
        KeWaitForSingleObject(&event,
                              Executive, // WaitReason
                              KernelMode, // must be Kernelmode to prevent the stack getting paged out
                              FALSE,
                              NULL // indefinite wait
                              );
        status = Irp->IoStatus.Status;
    }

    return status;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
_IRQL_requires_same_
static
FORCEINLINE
VOID
BffPostprocessQueryBusRelations(
    _In_ WDFDEVICE Device,
    _In_ PIRP      Irp
    )
{
    PDEVICE_OBJECT deviceObject = WdfDeviceWdmGetDeviceObject(Device);
    //
    // BffPrivateContext could be NULL if BffInitialize has not been called yet.
    //
    if (!BffPrivateContext)
    {
        KdPrint(("%s: BFF has not been initialized yet:%x\n", __FUNCTION__, STATUS_NOT_SUPPORTED));
        BffLogError(deviceObject, IRP_MN_QUERY_DEVICE_RELATIONS, IO_ERR_INTERNAL_ERROR, STATUS_NOT_SUPPORTED);
    }

    //
    // parentContext could be NULL if BffAllocateContext has not been called yet.
    //
    PBFF_PARENT_CONTEXT parentContext = BffGetParentContext(Device);
    if (!parentContext)
    {
        KdPrint(("%s: BffAllocateContext has not been called yet:%x\n", __FUNCTION__, STATUS_NOT_SUPPORTED));
        BffLogError(deviceObject, IRP_MN_QUERY_DEVICE_RELATIONS, IO_ERR_INTERNAL_ERROR, STATUS_NOT_SUPPORTED);
    }

    if (NT_SUCCESS(Irp->IoStatus.Status) && BffPrivateContext && parentContext)
    {
        PDEVICE_RELATIONS dr = (PDEVICE_RELATIONS)Irp->IoStatus.Information;
        DEVICE_RELATIONS dummyDR;

        if (!dr)
        {
            KdPrint(("%s: failed to retreive device relations:%x\n", __FUNCTION__, Irp->IoStatus.Status));
            BffLogError(deviceObject, IRP_MN_QUERY_DEVICE_RELATIONS, IO_ERR_INTERNAL_ERROR, Irp->IoStatus.Status);
            //
            // Workaround for a buggy bus driver that returns NULL device relations. We will treat it as an empty
            // device relations.
            //
            dummyDR.Count = 0;
            dr = &dummyDR;
        }

        //
        // Check if any existing child device has been removed from the bus. If so, mark it as non-existing.
        //
        WdfWaitLockAcquire(parentContext->Lock, NULL);
        for (PLIST_ENTRY entry = parentContext->List.Flink; entry != &parentContext->List; entry = entry->Flink)
        {
            PBFF_DEVICE_CONTEXT childContext = CONTAINING_RECORD(entry, BFF_DEVICE_CONTEXT, List);
            InterlockedExchange(&childContext->Existing, BffFindExistingPDO(dr, childContext->PhysicalDeviceObject));
        }
        WdfWaitLockRelease(parentContext->Lock);

        //
        // Add new child devices to the list of children.
        //
        for (ULONG i = 0; i < dr->Count; i++)
        {
            NTSTATUS internalStatus = BffFindExistingChild(parentContext, dr->Objects[i]);
            if (NT_SUCCESS(internalStatus))
            {
                continue; // This child device has already been added to the list of children.
            }

            internalStatus = BffDeviceAdd(Device, parentContext, dr->Objects[i]);
            if (!NT_SUCCESS(internalStatus))
            {
                KdPrint(("%s: failed to add a child:%x\n", __FUNCTION__, internalStatus));
                BffLogError(deviceObject, IRP_MN_QUERY_DEVICE_RELATIONS, IO_ERR_INTERNAL_ERROR, internalStatus);
                // continue to add other new child devices
            }
        }
    }
}

_Use_decl_annotations_
static
VOID
BffCleanupContext(
    _In_ WDFDEVICE Device
    )
{
    PAGED_CODE();
    PBFF_PARENT_CONTEXT parentContext = BffGetParentContext(Device);
    WdfWaitLockAcquire(parentContext->Lock, NULL);
    while (!IsListEmpty(&parentContext->List))
    {
        PLIST_ENTRY entry = RemoveHeadList(&parentContext->List);
        PBFF_DEVICE_CONTEXT childContext = CONTAINING_RECORD(entry, BFF_DEVICE_CONTEXT, List);
        PDEVICE_OBJECT targetDeviceObject = childContext->TargetDeviceObject;
        PDEVICE_OBJECT physicalDeviceObject = childContext->PhysicalDeviceObject;
        BFFDEVICE bffDevice = ((PDEVICE_EXTENSION)(childContext->DeviceObject->DeviceExtension))->Child;
        //
        // Read before BffDeviceDestroy frees the context. A child whose IRP_MN_REMOVE_DEVICE already passed
        // through while its PDO was still reported was handled by the PnP manager, so the reference
        // obtained by the bus driver for it is not ours to release.
        //
        BOOLEAN removeSeen = (childContext->RemoveSeen != 0);
        KdPrint(("%s: Driver %p Device %p RemoveSeen: %d\n",
                __FUNCTION__,
                WdfDriverWdmGetDriverObject(WdfGetDriver()),
                BffDeviceWdmGetPhysicalDevice(bffDevice),
                removeSeen));
        BffDeviceDestroy(Device, bffDevice, childContext);
        if (targetDeviceObject == physicalDeviceObject && !removeSeen)
        {
            //
            // The PDO is not attached to any other bus filter device object,
            // so we can release the reference obtained by the bus driver for this PDO.
            //
            ObDereferenceObject(physicalDeviceObject);
        }
    }
    WdfWaitLockRelease(parentContext->Lock);
    WdfObjectDelete(parentContext->Lock);
}

/*******************************************************************************
 * APIs for upper filter device objects.
 ******************************************************************************/
/** Prepare the initialization data for BFF. Obviously, this routine must be
 *  called before BffInitialize. After this call,
 *  InitData->PnPMinorFunction[IRP_MN_*] will be NULL-initialized. You may
 *  selectively re-initialize InitData->PnPMinorFunction[IRP_MN_*] with your own
 *  handlers before calling BffInitialize.
 *  @param InitData         The pointer to the initialization data,
 *                          typically declared as a local variable.
 *  @param Type             The device type for creation of a bus filter
 *                          device object.
 *  @param Characteristics  The device characteristics for creation of a bus
 *                          filter device object.
 *  @param DeviceAdd        The callback function for creation of a bus
 *                          filter device object.
 *  @param DeviceRemove     The callback function for removal of a bus
 *                          filter device object.
 */
_Use_decl_annotations_
VOID
BffSetInitializationData(
    _Out_ PBFF_INITIALIZATION_DATA  InitData,
    _In_  DEVICE_TYPE               Type,
    _In_  ULONG                     Characteristics,
    _In_  PBFF_DEVICE_ADD           DeviceAdd,
    _In_  PBFF_DEVICE_REMOVE        DeviceRemove
    )
{
    RtlZeroMemory(InitData, sizeof(BFF_INITIALIZATION_DATA));
    InitData->Size = sizeof(BFF_INITIALIZATION_DATA);
    InitData->DeviceConfig.DeviceType = Type;
    InitData->DeviceConfig.DeviceCharacteristics = Characteristics;
    InitData->DeviceConfig.DeviceAdd = DeviceAdd;
    InitData->DeviceConfig.DeviceRemove = DeviceRemove;
}

/** Initialize Bus Filter Framework with the initialization data. This routine
 *  must be invoked in DriverEntry after a call to WdfDriverCreate.
 *  @param DriverObject The same as DriverEntry's first parameter.
 *  @param RegistryPath The same as DriverEntry's second parameter.
 *  @param InitData     The initialization data previously prepared by a call to
 *                      BffSetInitializationData.
 *  @param Driver       The WDF driver object.
 *  @return             One of the following values:
 *                      (a) 0 or any positive value for success;
 *                      (b) STATUS_NOT_SUPPORTED if the driver has not called
 *                          WdfDriverCreate, or if this routine is called for a
 *                          second time;
 *                      (c) STATUS_INVALID_PARAMETER if an invalid parameter is
 *                          speciifed; or
 *                      (e) Any other negative value for failure.
 */
_Use_decl_annotations_
NTSTATUS
BffInitialize(
    _In_ PDRIVER_OBJECT             DriverObject,
    _In_ PUNICODE_STRING            RegistryPath,
    _In_ PBFF_INITIALIZATION_DATA   InitData,
    _In_ WDFDRIVER                  Driver
    )
{
    NTSTATUS status;

    KdPrint(("%s: RegistryPath=%wZ\n", __FUNCTION__, RegistryPath));

    //
    // Do not proceed if WdfDriverCreate has not been called yet.
    //
    if (!Driver)
        return STATUS_NOT_SUPPORTED;

    //
    // Do not proceed if the BFF private context is existing.
    //
    if (BffPrivateContext)
        return STATUS_NOT_SUPPORTED;

    status = STATUS_INVALID_PARAMETER;
    if (DriverObject && InitData && InitData->Size == sizeof(BFF_INITIALIZATION_DATA))
    {
        //
        // Create the BFF private context
        //
        WDF_OBJECT_ATTRIBUTES attr;
        WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, BFF_PRIVATE_CONTEXT);
        status = WdfObjectAllocateContext(Driver, &attr, &BffPrivateContext);
        if (NT_SUCCESS(status))
        {
            ULONG ulIndex;
            PDRIVER_DISPATCH *dispatch;
            //
            // Create dispatch points
            //
            for (ulIndex = 0, dispatch = DriverObject->MajorFunction; ulIndex <= IRP_MJ_MAXIMUM_FUNCTION;
                 ulIndex++, dispatch++)
            {
                BffPrivateContext->WdfMajorFunction[ulIndex] = *dispatch;
                *dispatch = BffDispatchAny;
            }

            RtlCopyMemory(&BffPrivateContext->BffInitializationData, InitData, sizeof(BFF_INITIALIZATION_DATA));
            //
            // Clear illegal settings
            //
            BffPrivateContext->BffInitializationData.DeviceConfig.DeviceCharacteristics &=
                ~(FILE_AUTOGENERATED_DEVICE_NAME | FILE_CHARACTERISTIC_TS_DEVICE | FILE_CHARACTERISTIC_WEBDAV_DEVICE |
                  FILE_DEVICE_IS_MOUNTED | FILE_VIRTUAL_VOLUME);
        }
    }

    return status;
}

/** Allocate context space for an upper filter device object on behalf of Bus
 *  Filter Framework. This routine is typically called in the EvtDriverDeviceAdd
 *  callback function.
 *  @param Device   The WDF device object representing an upper filter
 *                  device object.
 *  @return         The value that WdfObjectAllocateContext returns.
 */
_Use_decl_annotations_
NTSTATUS
BffAllocateContext(
    _In_ WDFDEVICE Device
    )
{
    PAGED_CODE();
    PBFF_PARENT_CONTEXT parentContext;
    WDF_OBJECT_ATTRIBUTES attr;
    WDF_OBJECT_ATTRIBUTES_INIT(&attr);
    WDFWAITLOCK lock;
    NTSTATUS status = WdfWaitLockCreate(&attr, &lock);
    if (!NT_SUCCESS(status))
    {
        KdPrint(("%s: failed to create wait lock:%x", __FUNCTION__, status));
        BffLogError(WdfDeviceWdmGetDeviceObject(Device),
                    BFF_ERR_NO_WAITLOCK_CREATED,
                    IO_ERR_INSUFFICIENT_RESOURCES,
                    status);
        return status;
    }

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, BFF_PARENT_CONTEXT);
    //
    // BffCleanupContext is required in case BffDeviceRemove is not called for
    // some reason, e.g., child devices are hidden from PnP Manager by another
    // bus filter driver.
    //
    attr.EvtCleanupCallback = BffCleanupContext;
    status = WdfObjectAllocateContext(Device, &attr, &parentContext);
    if (NT_SUCCESS(status))
    {
        ASSERT(BffGetParentContext(Device) == parentContext);
        InitializeListHead(&parentContext->List);
        parentContext->Lock = lock;
    }
    else
    {
        KdPrint(("%s: failed to allocate context:%x", __FUNCTION__, status));
        BffLogError(WdfDeviceWdmGetDeviceObject(Device),
                    BFF_ERR_NO_CONTEXT_ALLOCATED,
                    IO_ERR_INSUFFICIENT_RESOURCES,
                    status);
        WdfObjectDelete(lock);
    }
    return status;
}

/** The callback function for an upper filter driver to preprocess
 *  IRP_MN_QUERY_DEVICE_RELATIONS/BusRelations before KMDF. This routine can be
 *  passed as EvtDeviceWdmIrpPreprocess into
 *  WdfDeviceInitAssignWdmIrpPreprocessCallback for IRP_MJ_PNP/
 *  IRP_MN_QUERY_DEVICE_RELATIONS, or be invoked in an upper filter driver's
 *  EvtDeviceWdmIrpPreprocess callback function. In the latter case, the upper
 *  filter driver must return the value that this routine returns.
 *  @param Device   The WDF device object representing an upper filter
 *                  device object.
 *  @param Irp      The IRP_MN_QUERY_DEVICE_RELATIONS I/O request packet.
 *  @return         The value that WdfDeviceWdmDispatchPreprocessedIrp returns.
 */
_Use_decl_annotations_
NTSTATUS
BffPreprocessQueryBusRelations(
    _In_ WDFDEVICE  Device,
    _In_ PIRP       Irp
    )
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);

    PAGED_CODE();

    if (stack->MajorFunction != IRP_MJ_PNP || stack->MinorFunction != IRP_MN_QUERY_DEVICE_RELATIONS ||
        stack->Parameters.QueryDeviceRelations.Type != BusRelations)
    {
        IoSkipCurrentIrpStackLocation(Irp);
        return WdfDeviceWdmDispatchPreprocessedIrp(Device, Irp);
    }

    NTSTATUS status = BffForwardIrpSynchronously(Device, Irp);
    BffPostprocessQueryBusRelations(Device, Irp);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/*******************************************************************************
 * APIs for bus filter device objects.
 ******************************************************************************/
/** Retrieve the WDM bus filter device object that is associated with the
 *  specified WDF object. Never call this function in EvtDestroyCallback of
 *  BffDevice.
 *  @param BffDevice    The WDF object as a bus filter device object.
 *  @return             The WDM bus filter device object for success; NULL
 *                      otherwise.
 */
_Use_decl_annotations_
PDEVICE_OBJECT
BffDeviceWdmGetDeviceObject(
    _In_ BFFDEVICE BffDevice
    )
{
    PBFF_DEVICE_CONTEXT childContext = BffDeviceGetContext(BffDevice);
    ASSERT(childContext);
    return childContext->DeviceObject;
}

/** Retrieve the next lower WDM device object in the device stack of the
 *  specified WDF object. Never call this function in EvtDestroyCallback of
 *  BffDevice.
 *  @param BffDevice    The WDF object as a bus filter device object.
 *  @return             The next lower WDM device object for success; NULL
 *                      otherwise.
 */
_Use_decl_annotations_
PDEVICE_OBJECT
BffDeviceWdmGetAttachedDevice(
    _In_ BFFDEVICE BffDevice
    )
{
    PBFF_DEVICE_CONTEXT childContext = BffDeviceGetContext(BffDevice);
    ASSERT(childContext);
    return childContext->TargetDeviceObject;
}

/** Retrieve the PDO from the device stack of the specified WDF object. Never
 *  call this function in EvtDestroyCallback of BffDevice.
 *  @param BffDevice    The WDF object as a bus filter device object.
 *  @return             The PDO for success; NULL otherwise.
 */
_Use_decl_annotations_
PDEVICE_OBJECT
BffDeviceWdmGetPhysicalDevice(
    _In_ BFFDEVICE BffDevice
    )
{
    PBFF_DEVICE_CONTEXT childContext = BffDeviceGetContext(BffDevice);
    ASSERT(childContext);
    return childContext->PhysicalDeviceObject;
}

/** Acquire the RemoveLock of the specified BFF device. Call this function only
 *  in BFF_DISPATCH_PNP or in the processing of Irp.
 *  @param BffDevice    The WDF object as a bus filter device object.
 *  @param Irp          The PnP IRP.
 *  @return             STATUS_SUCCESS if the RemoveLock is acquired; otherwise,
 *                      STATUS_DELETE_PENDING if the device is being removed.
 */
_Use_decl_annotations_
NTSTATUS
BffDeviceWdmAcquireRemoveLock(
    _In_ BFFDEVICE  BffDevice,
    _In_ PIRP       Irp
    )
{
    PBFF_DEVICE_CONTEXT childContext = BffDeviceGetContext(BffDevice);
    ASSERT(childContext);
    return IoAcquireRemoveLock(&childContext->RemoveLock, Irp);
}

/** Release the RemoveLock of the specified BFF device. Call this function only
 *  in BFF_DISPATCH_PNP or in the processing of Irp.
 *  @param BffDevice    The WDF object as a bus filter device object.
 *  @param Irp          The PnP IRP.
 */
_Use_decl_annotations_
VOID
BffDeviceWdmReleaseRemoveLock(
    _In_ BFFDEVICE  BffDevice,
    _In_ PIRP       Irp
    )
{
    PBFF_DEVICE_CONTEXT childContext = BffDeviceGetContext(BffDevice);
    ASSERT(childContext);
    IoReleaseRemoveLock(&childContext->RemoveLock, Irp);
}
