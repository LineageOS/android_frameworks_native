/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef ANDROID_MEMORY_BUDGET_MANAGER_H
#define ANDROID_MEMORY_BUDGET_MANAGER_H

#include <stdint.h>
#include <sys/cdefs.h>

#if !defined(__INTRODUCED_IN)
#define __INTRODUCED_IN(__api_level) /* nothing */
#endif

__BEGIN_DECLS

/**
 * Returns the memory usage for the current package against its budget.
 *
 * @return A positive memory usage value on success. Returns a negative errno code
 *         on failure. The error code can be any error returned from read, or -EINVAL
 *         in case we encounter an error converting the current usage value from a
 *         string into an integer.
 */
int64_t AMemoryBudgetManager_getPackageCurrentUsageBytes(void) __INTRODUCED_IN(38);

/**
 * Returns the memory usage for the current process against its budget.
 *
 * @return A positive memory usage value on success. Returns a negative errno code
 *         on failure. The error code can be any error returned from read, or -EINVAL
 *         in case we encounter an error converting the current usage value from a
 *         string into an integer.
 */
int64_t AMemoryBudgetManager_getProcessCurrentUsageBytes(void) __INTRODUCED_IN(38);

/**
 * Obtains a file descriptor that can be monitored for package memory budget breaches.
 *
 * The returned file descriptor is tied to the underlying cgroup v2 memory events.
 * It can be added to an existing `epoll` instance (or used with `select`/`poll`).
 * The FD will become readable (EPOLLIN/EPOLLPRI) when the package exceeds its
 * memory budget and is subjected to internal reclaim pressure.
 *
 * When the package is in excess of its memory budget, multiple events may be read,
 * potentially in close succession. It is the reader's responsibility to debounce
 * these events to keep from being overwhelmed. For instance, apps may consider
 * reading at most one event per some unit of time.
 *
 * When the package is in excess of its memory budget, any runtime memory
 * allocation may result in direct reclaim and further exacerbate the pressure.
 * As such, upon waking from the epoll wait for this FD, you must avoid making
 * further significant memory allocations.
 *
 * Application code can help ease memory pressure by discarding memory
 * allocations that are not strictly necessary to perform its functions.
 * For instance: trim and downsize caches of Bitmaps or network responses,
 * unmap/close files that are not currently necessary, or avoid prefetching
 * and preprocessing content.
 *
 * Such work done in response to this event should be quick to offer
 * immediate relief. Conversely, performing long computation or interim
 * allocations in order to free memory may do more harm than good.
 *
 * @return A valid file descriptor on success. The caller takes ownership of this
 *         file descriptor and must close it using `close()` when it is no longer
 *         needed. Returns a negative errno code such as -EBADF if access to the
 *         underlying file is unavailable or any error that open(2) can return.
 */
int AMemoryBudgetManager_getPackageMemoryEventsFd(void) __INTRODUCED_IN(38);

/**
 * Obtains a file descriptor that can be monitored for process memory budget breaches.
 *
 * The returned file descriptor is tied to the underlying cgroup v2 memory events.
 * It can be added to an existing `epoll` instance (or used with `select`/`poll`).
 * The FD will become readable (EPOLLIN/EPOLLPRI) when the process exceeds its
 * memory budget and is subjected to internal reclaim pressure.
 *
 * When the process is in excess of its memory budget, multiple events may be read,
 * potentially in close succession. It is the reader's responsibility to debounce
 * these events to keep from being overwhelmed. For instance, apps may consider
 * reading at most one event per some unit of time.
 *
 * When the process is in excess of its memory budget, any runtime memory
 * allocation may result in direct reclaim and further exacerbate the pressure.
 * As such, upon waking from the epoll wait for this FD, you must avoid making
 * further significant memory allocations.
 *
 * Application code can help ease memory pressure by discarding memory
 * allocations that are not strictly necessary to perform its functions.
 * For instance: trim and downsize caches of Bitmaps or network responses,
 * unmap/close files that are not currently necessary, or avoid prefetching
 * and preprocessing content.
 *
 * Such work done in response to this event should be quick to offer
 * immediate relief. Conversely, performing long computation or interim
 * allocations in order to free memory may do more harm than good.
 *
 * @return A valid file descriptor on success. The caller takes ownership of this
 *         file descriptor and must close it using `close()` when it is no longer
 *         needed. Returns a negative errno code such as -EBADF if access to the
 *         underlying file is unavailable or any error that open(2) can return.
 */
int AMemoryBudgetManager_getProcessMemoryEventsFd(void) __INTRODUCED_IN(38);

__END_DECLS

#endif // ANDROID_MEMORY_BUDGET_MANAGER_H