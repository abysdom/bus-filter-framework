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
#pragma once
#include <wdm.h>
#include <wdf.h>
#include "bff.h"

#define BFF_ERR_NO_WAITLOCK_CREATED 0xFFFFFFFFUL
#define BFF_ERR_NO_CONTEXT_ALLOCATED 0xFFFFFFFEUL

//
// Bus Filter Framework Context
//

typedef struct _BFF_PRIVATE_CONTEXT
{
    PDRIVER_DISPATCH WdfMajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1];
    BFF_INITIALIZATION_DATA BffInitializationData;
} BFF_PRIVATE_CONTEXT, *PBFF_PRIVATE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE(BFF_PRIVATE_CONTEXT)

//
// Bus Filter Device Extension
//

typedef struct _DEVICE_EXTENSION
{
    GUID Signature;
    BFFDEVICE Child;
} DEVICE_EXTENSION, *PDEVICE_EXTENSION;

#define DEVICE_EXTENSION_SIZE sizeof(DEVICE_EXTENSION)

typedef struct _BFF_DEVICE_CONTEXT
{
    //
    // Back pointer to device object
    //

    PDEVICE_OBJECT DeviceObject;

    //
    // Target Device Object
    //
    PDEVICE_OBJECT TargetDeviceObject;

    //
    // Physical device object
    //
    PDEVICE_OBJECT PhysicalDeviceObject;

    LIST_ENTRY List;
    WDFDEVICE Parent; // The upper filter of the parent bus
    IO_REMOVE_LOCK RemoveLock;

    //
    // Non-zero while the most recent BusRelations result of the parent bus included the PDO of this child.
    // Updated with every BusRelations query; read when IRP_MN_REMOVE_DEVICE arrives.
    //
    volatile LONG Existing;

    //
    // Non-zero once an IRP_MN_REMOVE_DEVICE passed through this filter while the PDO was still reported, i.e.
    // the stack above was torn down but this filter was kept.
    //
    volatile LONG RemoveSeen;
} BFF_DEVICE_CONTEXT, *PBFF_DEVICE_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(BFF_DEVICE_CONTEXT, BffDeviceGetContext)

//
// The device context performs the same job as
// a WDM device extension in the driver frameworks
//
typedef struct _BFF_PARENT_CONTEXT
{
    LIST_ENTRY List;  // Child list
    WDFWAITLOCK Lock; // Lock for child list
} BFF_PARENT_CONTEXT, *PBFF_PARENT_CONTEXT;

//
// This macro will generate an inline function called BffGetParentContext
// which will be used to get a pointer to the device context memory
// in a type safe manner.
//
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(BFF_PARENT_CONTEXT, BffGetParentContext)

typedef struct _BFF_WORKITEM_CONTEXT
{
    PDEVICE_OBJECT DeviceObject;
    PIRP Irp;
    WDFDEVICE Device;
    PDEVICE_RELATIONS DeviceRelations;
    PBFF_PARENT_CONTEXT ParentContext;
} BFF_WORKITEM_CONTEXT, *PBFF_WORKITEM_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(BFF_WORKITEM_CONTEXT, BffWorkItemGetContext)
