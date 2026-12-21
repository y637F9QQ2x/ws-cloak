# ws-cloak

Working set cloaking for local shellcode execution.  Chains three
undocumented `NtSetInformationVirtualMemory` information classes to evict
shellcode pages from the process working set, arm a tamper-detection
tripwire, and execute via the default thread pool -- generating zero
additional ETW-TI events beyond the two unavoidable local allocation and
protection-change events.

Windows 10 1803+ / Windows 11.  x64 only.

## Mechanism

1. **NtAllocateVirtualMemory** (RW) allocates pages for shellcode staging.

2. Shellcode bytes are copied into the RW region (pure memory operation).

3. **NtProtectVirtualMemory** flips the region from RW to RX.  No page is
   ever simultaneously writable and executable (strict W^X).

4. **NtSetInformationVirtualMemory(VmPagePriorityInformation, class 0x1)**
   sets page priority to 0 (lowest).  Pages become first candidates for
   eviction by the memory manager and first to be repurposed from the
   standby list.

5. **NtSetInformationVirtualMemory(VmRemoveFromWorkingSetInformation,
   class 0x7)** evicts the shellcode pages from the process working set.
   Pages transition to the standby list with transition PTEs replacing
   valid PTEs.  After eviction:
   - `QueryWorkingSetEx` reports `Valid=0` for these pages
   - Pages may be compressed by the MemCompression process
   - Physical memory forensics cannot easily locate them

6. **NtSetInformationVirtualMemory(VmPageDirtyStateInformation,
   class 0x3)** resets the accessed/dirty bits for the shellcode page
   range, establishing a tamper-detection baseline.

7. **Sleep** -- pages sit on the standby list at lowest priority.  During
   this window they are invisible to `QueryWorkingSetEx`, may be
   compressed by MemCompression, and any external access
   (`ReadProcessMemory` from an EDR scanner, etc.) causes a soft page
   fault that sets the accessed bit.

8. **Tamper check** -- re-queries dirty state (class 0x3, query-only
   mode).  If any page was accessed during sleep, the bitmap reveals it
   and execution is aborted.  If the dirty-state API is unavailable on the
   running build, the check degrades gracefully and execution proceeds.

9. **TpAllocWork + TpPostWork** queues the shellcode address as a work
   callback to the default thread pool.  An existing worker thread
   executes the shellcode.  The page fault on first access transparently
   restores pages from standby.

10. **Immediate re-eviction** (class 0x7) hides shellcode pages again
    between execution and memory release.

11. **NtFreeVirtualMemory** (MEM_RELEASE) releases the region.

## ETW-TI event profile

| Event | Count | Source |
|-------|-------|--------|
| `ALLOCVM_LOCAL` | 1 | `NtAllocateVirtualMemory` (RW, no exec flag) |
| `PROTECTEXECVM_LOCAL` | 1 | `NtProtectVirtualMemory` (RW -> RX) |
| **Total** | **2** | |

### Events NOT generated

| Event | Reason |
|-------|--------|
| Any `NtSetInformationVirtualMemory` event | All three VM info classes (0x1, 0x3, 0x7) generate zero ETW-TI events |
| `QueueApcThread` | Thread pool work callback, no APC queuing |
| `CreateThread` / `CreateRemoteThread` | Existing pool thread executes the callback |
| `SetContextThread` | No thread context manipulation |
| `ALLOCVM_REMOTE` / `WRITEVM_REMOTE` / `MapViewRemote` | Entirely local operation |

Steps 4 through 10 (the novel working-set cloaking chain) produce **zero**
ETW-TI events.  The two events generated are the minimum for any local
code execution and are common in legitimate application behavior.

## Minifilter IRPs generated

None.  No file I/O operations are performed.  Shellcode is written to
locally allocated virtual memory (pure memory operation).

## Kernel callbacks triggered

- `ObRegisterCallbacks` -- not triggered (self-process handle only;
  `NtCurrentProcess()` pseudo-handle does not go through `ObOpenObjectByPointer`)
- `PsSetCreateProcessNotifyRoutine` -- not triggered (no process creation)
- `PsSetCreateThreadNotifyRoutine` -- not triggered (existing pool thread)

## Handle access masks

| Handle | Access mask | Purpose |
|--------|-----------|---------|
| Process | `NtCurrentProcess()` (-1) | Pseudo-handle, no kernel object opened |

No external process handles are opened.  All operations target the
current process via the pseudo-handle.

## Build

```
make            # -> ws_cloak.x64.o
make verify     # check: no DFR symbols, no sensitive strings, no CRT helpers
make test       # standalone .exe for debugger testing
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64).

## Usage

Aggressor:

```
$sc = readb("beacon.bin");
bof_pack($args, "bi", $sc, 10);
beacon_inline_execute($bid, readb("ws_cloak.x64.o"), "go", $args);
```

cli4bofs:

```
cli4bofs.exe ws_cloak.x64.o b:beacon.bin i:10
```

COFFLoader64:

```
COFFLoader64.exe go ws_cloak.x64.o b:beacon.bin i:10
```

### Arguments

| # | Name | Type | Required | Description |
|---|------|------|----------|-------------|
| 1 | shellcode | file | yes | Raw x64 shellcode bytes |
| 2 | sleep | int | no | Sleep duration in seconds before execution (default: 5) |

The sleep window is the period during which shellcode pages reside on the
standby list and tamper detection is active.  Longer values increase the
chance of detecting an EDR page scan but also increase overall latency.

## OPSEC notes

- All NT APIs resolved via PEB walk + DJB2 hash (zero string residue in
  the COFF object)
- All syscalls dispatched via Hell's Hall SSN resolution + indirect
  syscall gadget within ntdll, with return-address spoofing
- Strict W^X: pages transition RW -> RX, never RWX
- Thread pool execution avoids thread creation, APC queuing, and context
  manipulation entirely
- Tamper tripwire detects EDR page access during the sleep window via
  undocumented dirty-state query (graceful degradation if unavailable)
- Self-process only: no cross-process handles, no remote memory events
- cli4bofs EAX zeroing via `static volatile int g_init`
- Compiler identification string (`.rdata$zzz`) stripped from COFF object
- Null-args guard prevents crash when invoked with no arguments

## Sigma rule / detection mapping

| Detection Logic | Applicable | Notes |
|----------------|-----------|-------|
| `win_etw_threat_intel_protectexecvm` | Yes | RW -> RX protection change on local allocation; common in JIT compilers and legitimate software |
| `win_etw_threat_intel_allocvm_local` | Yes | Local RW allocation; extremely high noise from legitimate allocations |
| `sysmon_process_access` (Sysmon EventID 10) | No | No external process handle opened |
| `sysmon_create_remote_thread` (Sysmon EventID 8) | No | No remote thread created |
| `win_etw_threat_intel_allocvm_remote` | No | Entirely local operation |
| `win_etw_threat_intel_writevm_remote` | No | Entirely local operation |
| `win_etw_threat_intel_queue_apc` | No | Thread pool callback, no APC |
| `win_etw_threat_intel_set_context` | No | No thread context manipulation |
| `win_etw_threat_intel_remote_map` | No | No remote section mapping |
| Memory scanner (`QueryWorkingSetEx`-based) | Reduced | Pages evicted from working set report `Valid=0`; scanner must force page-in to inspect, which triggers the tamper tripwire |
| Physical memory forensics | Reduced | Evicted pages may be compressed by MemCompression; lowest priority means earliest repurpose |

## Compatibility

| OS | Supported | Notes |
|----|-----------|-------|
| Windows 11 (all builds) | Yes | Full chain including dirty-state tamper detection |
| Windows 10 1803+ | Yes | VmPageDirtyStateInformation (class 0x3) may return STATUS_INVALID_INFO_CLASS on some builds; tamper detection degrades gracefully, execution proceeds |
| Windows 10 < 1803 | No | VmRemoveFromWorkingSetInformation (class 0x7) not available |
| x86 (32-bit) | No | x64 only |


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
