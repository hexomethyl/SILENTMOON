# SILENTMOON

A C++20 Windows security-research project that demonstrates local privilege escalation by abusing a vulnerable signed kernel driver.

SILENTMOON uses `EneIo64.sys` to gain physical memory read/write access from user mode, then walks x64 page tables to locate kernel structures and copy a security token from one process into another.

> **Authorized use only.** This project is for security research in isolated lab environments. The bundled driver exposes direct physical memory access and should never be used on a production system.

## At a glance

| Detail | Value |
| --- | --- |
| **Language** | C++20 |
| **Platform** | Windows x64 |
| **Build** | CMake 3.26+ with MSVC |
| **Focus** | Windows internals, virtual memory, kernel exploitation |
| **Core technique** | Vulnerable driver → physical memory R/W → kernel token swap |

## What this project demonstrates

- User-mode communication with a kernel driver through `DeviceIoControl` IOCTLs
- Building virtual-memory read/write primitives on top of physical-memory access
- Manual x64 page-table translation across 4 KB, 2 MB, and 1 GB pages
- Recovering the kernel CR3 and parsing `ntoskrnl.exe` exports from memory
- Temporarily redirecting `NtShutdownSystem` to call `PsLookupProcessByProcessId`
- Replacing a target process's `EPROCESS` token reference with another process's token

## How it works

```mermaid
flowchart TD
    A["Open EneIo64 device"] --> B["Read/write physical memory"]
    B --> C["Find ntoskrnl CR3"]
    C --> D["Walk x64 page tables for kernel virtual memory"]
    D --> E["Resolve ntoskrnl exports from its PE image"]
    E --> F["Redirect NtShutdownSystem to PsLookupProcessByProcessId"]
    F --> G["Locate source and target EPROCESS structures by PID"]
    G --> H["Copy the source token reference into the target process"]
```

1. **Open the driver.** `main.cpp` parses the two PID arguments, rejects PID 4 as a target, and opens `\\.\Global\EneIo`. The service is installed and started with the batch files in `scripts/`.
2. **Gain physical memory access.** `src/eneio64.cpp` implements the `vulnerable_driver` interface. Its `read` and `write` methods call the driver's map and unmap IOCTLs, then `memcpy` through the mapped physical pages.
3. **Find the kernel CR3.** `vdm::initialize` scans low physical memory below `0x10000` for a `PROCESSOR_START_BLOCK` and extracts its `CR3` value. This gives the page-table root used by `ntoskrnl.exe`.
4. **Build a kernel virtual-memory view.** `vdm::virtual_to_physical` walks the PML4, PDPT, PDE, and PTE entries, handling 4 KB, 2 MB, and 1 GB pages. `vdm::read` and `vdm::write` wrap that translation so kernel virtual addresses can be accessed through the physical memory primitive across page boundaries.
5. **Resolve kernel symbols.** The tool queries `SystemModuleInformation` to get the `ntoskrnl.exe` base address and size, then parses its PE export directory from kernel memory to locate symbols such as `PsInitialSystemProcess`, `NtShutdownSystem`, and `PsLookupProcessByProcessId`.
6. **Resolve process objects by PID.** To call `PsLookupProcessByProcessId` from user mode, `vdm::syscall` temporarily overwrites the start of the kernel's `NtShutdownSystem` routine with a `mov rax, target; jmp rax` stub. Calling the user-mode `ntdll!NtShutdownSystem` stub then lands in `PsLookupProcessByProcessId`, which fills the supplied `EPROCESS` pointer. The original `NtShutdownSystem` bytes are restored afterward.
7. **Copy the token.** `vdm::steal_token` reads the `_EX_FAST_REF` token field at `EPROCESS + 0x4B8` for both processes, writes the source process's token reference into the target process, and reads it back to verify the change. The target process now uses the source process's security token.

## Repository layout

| Path | Role |
| --- | --- |
| `main.cpp` | CLI argument handling and the end-to-end token-steal workflow |
| `src/eneio64.cpp` | EneIo64 IOCTL wrapper providing physical memory read/write |
| `src/vdm.cpp` | Kernel discovery, page-table translation, virtual memory access, and token theft |
| `includes/eneio64.hpp` | EneIo64 device handle, request structure, and public methods |
| `includes/vulnerable_driver.hpp` | Abstract `read`/`write` driver interface reused by `vdm` |
| `includes/vdm.hpp` | VDM public API and the temporary kernel-call template |
| `includes/pte.hpp` | x64 paging constants and address/index helpers |
| `includes/sdk.hpp` | NT/Win32 structure layouts, offsets, and project constants |
| `includes/ia32.h` | Intel architecture definitions for page-table entries |
| `bin/EneIo64.sys` | Bundled signed vulnerable driver used in the lab setup |
| `scripts/` | Batch files to create, start, stop, and delete the `EneIo64` service |
| `CMakeLists.txt` | C++20 build configuration and `phnt` fetch setup |

## Build

Requirements:

- Windows x64 with Visual Studio 2022 and the **Desktop development with C++** workload (MSVC)
- CMake 3.26 or newer
- Internet access on the first configure so CMake can download `phnt`
- An elevated prompt for driver installation and execution

From the repository root:

```powershell
cmake -S . -B cmake-build-release -G "Visual Studio 17 2022" -A x64
cmake --build cmake-build-release --config Release
```

The Release build is written to `target/Release/SILENTMOON.exe`. `cmake-build-release/` and `target/` are already ignored by Git.

## Usage

Run in an elevated Command Prompt from the repository root, on an isolated Windows x64 VM. The target process must already be running before SILENTMOON starts.

```bat
scripts\load_driver.bat
scripts\start_driver.bat

tasklist /FI "IMAGENAME eq winlogon.exe"
tasklist /FI "IMAGENAME eq cmd.exe"
target\Release\SILENTMOON.exe <victim_pid> <target_pid>

scripts\stop_driver.bat
scripts\unload_driver.bat
```

Arguments:

- `victim_pid` — PID of the process to copy the token from (the token donor).
- `target_pid` — PID of the process to elevate (the token recipient). PID 4 is rejected to avoid overwriting the kernel's own process token.

The tool prints the discovered ntoskrnl CR3, image base and size, `EPROCESS` addresses, token reference counts, and token addresses, ending with `[*] Victim process token stolen!` on success.

## Environment notes

- The `EPROCESS` offsets in `includes/sdk.hpp` are sourced from Windows 10 21H2 x64 layouts; update them if targeting another Windows build.
- The code uses MSVC-specific features (`__try`/`__finally` and `#pragma comment(lib, "ntdll.lib")`), so Linux and non-MSVC builds are not supported.
- Secure Boot, HVCI, Driver Signature Enforcement, and Microsoft's vulnerable-driver blocklist can prevent `EneIo64.sys` from loading. Use a snapshot-isolated test VM and configure it so the driver can run.
- This is a research implementation of the technique, not a production-hardened privilege-escalation utility.

## License

MIT — see [LICENSE](LICENSE).
