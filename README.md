# windows.piddb.PiDDB

Volatility 3 plugin that enumerates `nt!PiDDBCacheTable` (`_RTL_AVL_TABLE`) and recovers erased `PiDDBCacheEntry` records from physical memory via pointer-anchored orphan carving.

## Overview

BYOVD loaders such as `kdmapper` purge their helper driver record from `nt!PiDDBCacheTable` by unlinking `PiDDBCacheEntry.List`, calling `RtlDeleteElementGenericTableAvl`, and decrementing `DeleteCount` back to its prior value. Controlled captures show that `DeleteCount` remains `0` and `Ppsu` pool-tag carving misses the freed `112`-byte `PagedPool` slot after immediate header reuse (`FMdh` on Win10 22H2; full pre-`t=0` slot reuse on Win11 26H2). `windows.piddb.PiDDB` recovers erased entries through two complementary physical-memory strategies in a single pass:
1. **`CARVED-ORPHAN` (Pointer-Anchored Struct Carving)**: Anchors physical scans to `nt!PiDDBCacheList` and active node pointers to recover the full `PiDDBCacheEntry` (`DriverName`, `TimeDateStamp`, `LoadStatus`) after `FMdh` header reuse on Windows 10 22H2 (`t=0`, `t=+2m`).
2. **`CARVED-NAME` (`'Pp  '` `DriverName.Buffer` Carving)**: Scans for separate `PagedPool` `'Pp  '` string allocations (which hold `PiDDBCacheEntry.DriverName.Buffer`) not present in `PiDDBCacheTable`, `windows.modules`, the `MmLd` module pool scan, or `windows.unloadedmodules`—recovering `snEiYvRwXsrhiBpzwmJRdZvr` across `t=0`, `t=+2m`, and `t=+10m` on Windows 11 26H2 (`10.0.26300.9457`) even after the `'Ppsu'` struct was overwritten, with zero false positives across all controls.

The same pass also collects `MmLd` (`_LDR_DATA_TABLE_ENTRY`) pool allocations for the module cross-view, using the same tag, size and pool-type constraints as `windows.modscan`. On Win10+ `windows.modscan` walks the entire kernel virtual address space and dominated runtime, so folding it into the existing physical scan cuts a full run on a 4 GiB capture from about 210 s to about 115 s; the resulting module-name sets matched `windows.modscan` exactly (146–148 names, none missing or extra) on the five Win10 captures compared (`a_t0`, `b_t0`, `b_t5m`, `c_t0`, `d_t0`), and the full plugin output, including every `in modscan` observation, was identical to the previous release on 10 captures (all eight Win10 plus Win11 `a_t0` and `d_t0`). Finally, the plugin walks `nt!PiDDBCacheList` alongside the AVL tree, so a loader that cleans only one of the two structures still leaves a `LIST-ONLY` row or an `unlinked from PiDDBCacheList` note.

## Requirements

- Python `>= 3.8`
- `volatility3 >= 2.0.0` (tested on `2.28.3`)

## Installation

No modifications to Volatility 3 core are required. Clone this repository and point `-p` at `plugins/`:

```bash
git clone https://github.com/tryhard-26/windows-piddb.git
cd windows-piddb
```

## Usage

```bash
# Default: AVL tree + list walk, single physical pass (carving + MmLd module scan), cross-views
vol -p ./plugins -f capture.elf windows.piddb.PiDDB

# JSON or CSV output
vol -p ./plugins -f capture.elf -r json windows.piddb.PiDDB > piddb.json
vol -p ./plugins -f capture.elf -r csv  windows.piddb.PiDDB > piddb.csv

# Name the vulnerable driver behind randomized entries via LOLDrivers
curl -sSLo drivers.json https://www.loldrivers.io/api/drivers.json
vol -p ./plugins -f capture.elf windows.piddb.PiDDB --loldrivers drivers.json

# Table and list walk with module cross-views only, no PiDDB carving
vol -p ./plugins -f capture.elf windows.piddb.PiDDB --no-carve

# Skip the MmLd module pool scan as well (fastest; drops the `in modscan` observation)
vol -p ./plugins -f capture.elf windows.piddb.PiDDB --no-carve --no-modscan
```

`--no-modscan` also stops excluding pool-scan-only module names from `CARVED-NAME`, so keep the default for final reporting. When no physical layer is available the plugin falls back to `windows.modscan` itself for the module cross-view.

### Identifying the vulnerable driver (`--loldrivers`)

`kdmapper` registers its helper under a random name, but `PiDDBCacheEntry.TimeDateStamp` is the PE build timestamp of the vulnerable driver it actually loaded. With `--loldrivers`, every row with a timestamp (live or `CARVED-ORPHAN`) is compared against the `CreationTimestamp` of each known vulnerable sample in the [LOLDrivers](https://www.loldrivers.io) dataset, and a hit is appended to `Notes`, for example `loldrivers=iqvw64.sys/iqvw64e.sys (TimeDateStamp match, dataset offset -5h)`. LOLDrivers records that field in local wall-clock time (`iqvw64e.sys`, PE `0x5284eac3` = 15:22:43 UTC, is listed as 10:22:43), so a match requires identical minutes and seconds at a whole-hour offset of up to ±14 h, and the offset is reported. Filenames are deliberately not matched, because inbox drivers such as `afd.sys`, `csc.sys` and `usbxhci.sys` appear in LOLDrivers and would flag every clean capture. On the 15 evaluation captures this flagged exactly the erased `kdmapper` entry on Win10 `d_t0` and `d_t2m` and nothing else; `CARVED-NAME` rows carry no timestamp and so cannot be matched.

## Example Output

```text
DriverName                TimeDateStamp                     LoadStatus  EvidenceSource  CrossRefObservations  Notes
...
# Windows 10 22H2 (d_t0.elf): full struct recovered via PiDDBCacheList pointer anchor
MmjtQJKSzUpnuxlPuj        2013-11-14 15:22:43 UTC (0x5284eac3)  0x0     CARVED-ORPHAN   in neither            confidence=HIGH; state=reallocated; phys=0x101c28360; pool_tag='FMdh'; block_size=112; pool_type=0x03

# Windows 11 26H2 (d_t0.elf): DriverName.Buffer recovered via 'Pp  ' pool allocation after 'Ppsu' struct reuse
snEiYvRwXsrhiBpzwmJRdZvr  N/A                               N/A         CARVED-NAME     in neither            confidence=MEDIUM; artifact=DriverName.Buffer; phys=0xa5e1000; pool_tag='Pp  '; block_size=64; pool_type=0x03
```

## Output Columns

| Column | Description |
| :--- | :--- |
| `DriverName` | String from `PiDDBCacheEntry.DriverName` (`UNICODE_STRING`). |
| `TimeDateStamp` | PE COFF image link timestamp (UTC and hex), not runtime load time. |
| `LoadStatus` | `NTSTATUS` value stored in `PiDDBCacheEntry.LoadStatus`. |
| `EvidenceSource` | `IN-TREE` (AVL table), `LIST-ONLY` (reachable from `nt!PiDDBCacheList` but unlinked from the AVL tree, i.e. a partial cleanup), `CARVED-ORPHAN` (pointer-anchored full struct outside tree), or `CARVED-NAME` (residual `'Pp  '` `DriverName.Buffer` string, `TimeDateStamp`/`LoadStatus` `N/A`). |
| `CrossRefObservations` | Presence in `windows.modules` (`in loaded modules`), the `MmLd` module pool scan (`in modscan`), `windows.unloadedmodules` (`in unloaded view`), or `in neither`. |
| `Notes` | Node address, symbol resolution method (`ISF_SYMBOL` / `AVL_HEURISTIC`), tree coverage, `unlinked from PiDDBCacheList` for tree nodes missing from the list, `loldrivers=...` timestamp matches when `--loldrivers` is given, and pool metadata (`pool_tag`, `block_size`, `pool_type`, `state`). |

## Supported Platforms & Limitations

- **Supported**: Windows 10 and Windows 11 x64 (`Intel64`). `IN-TREE` AVL enumeration is verified end-to-end across **8 Windows 10 22H2 (`10.0.19045.2965`)** captures (`110/110` to `113/113`, `72.6%–73.3%` loaded-module match) and **7 Windows 11 26H2 (`10.0.26300.9457`)** captures (`122/122` to `124/124`, `73.6%` loaded-module match, `Ppsu`/`BlockSize=7` and `Pp  `/`PoolType=0x03` confirmed).
- **Orphan recovery (`CARVED-ORPHAN` vs `CARVED-NAME`)**: Full-struct `CARVED-ORPHAN` recovery was achieved on **Windows 10 22H2 only** (`t=0` and `t=+2m`, despite `_POOL_HEADER` reuse as `FMdh`, overwritten by `Ntce` before `t=+10m`; `0` false positives across Win10 controls). Because `PiDDBCacheTable.FreeRoutine` frees only the `0x58`-byte `'Ppsu'` node (`ExFreePoolWithTag(node, 0)`), the separate `'Pp  '` `DriverName.Buffer` allocation leaks in `PagedPool` (`PoolType=0x03`) on **both** OSes: secondary **`CARVED-NAME`** carving recovered `MmjtQJKSzUpnuxlPuj` on **Win10 `d_t10m`** (and `d_t0`/`d_t2m` before deduplication) and `snEiYvRwXsrhiBpzwmJRdZvr` on **Win11 `d_t0`, `d_t2m`, and `d_t10m`**, with `0` false positives across all evaluated Win10 (`a_t0`, `b_t0`, `c_t0`) and Win11 (`a_t0`, `b_t5m`, `c_t0`, `c_t5m`) controls.
- **List cross-check**: `PiDDBCacheList` and the AVL tree held exactly the same nodes on all 15 captures, so `LIST-ONLY` rows and `unlinked from PiDDBCacheList` notes never fired; unmodified `kdmapper` cleans both structures, so this check targets loaders that clean only one.
- **Zeroing loaders**: Loaders that zero `PiDDBCacheEntry.List` and `DriverName` before calling `RtlDeleteElementGenericTableAvl` cannot be recovered by pointer-anchored carving.

## Dataset

All 15 evaluation captures are public as a single archive, [`memory_capture.7z`](https://drive.google.com/file/d/1NSqqvJxW8iWogmdeUuwmXN9dV-4Dow7i/view?usp=sharing) (12.7 GB, SHA-256 `de6fdfe6c741a9819d07a4b532eda06274bd0f55a8a368a38798e1b6873867ba`). Inside, `win10/` holds the eight Windows 10 22H2 captures and `win11/` the seven Windows 11 26H2 captures, each as an individually 7z-compressed ELF64 core dump (`a_t0.elf.7z`, `d_t0.elf.7z`, ...). Each folder also has a `metadata.md` with per-capture timings and SHA-256 hashes; the archive additionally holds the capture log and the Win11 command screenshots. To reproduce a result, extract one capture and point `-f` at it:

```bash
7z x memory_capture.7z
7z x win10/d_t0.elf.7z
vol -p ./plugins -f d_t0.elf windows.piddb.PiDDB
```

## Tests

```bash
pytest -v tests/
```

Besides CLI discovery and helper checks, `test_scan_physical_synthetic_pool` builds a fake physical page containing an `FMdh`-reused erased entry, a stale copy of a live entry, a leaked `'Pp  '` name buffer, a non-paged `'Pp  '` decoy, and non-paged and paged `MmLd` module entries, then asserts that the single physical pass returns exactly the orphan, the name and the non-paged module. `test_loldrivers_timestamp_match` covers the time-zone-tolerant LOLDrivers lookup. Neither needs a memory image.

## References

1. Volatility Foundation, *Volatility 3 Framework*, https://github.com/volatilityfoundation/volatility3
2. Volatility Foundation, *Community 3 Plugins*, https://github.com/volatilityfoundation/community3
3. TheCruZ, *kdmapper (`intel_driver.cpp` / `ClearPiDDBCacheTable`)*, https://github.com/TheCruZ/kdmapper
4. Shh0ya, *Windows Kernel Driver Mapping & PiDDBCacheTable Analysis*, https://shhoya.github.io/windows_kdmap.html
5. Ocean Anti-Cheat, *Driver Mapping: Injecting Code into Kernel Mode*, https://anticheat.ac/blog/mappeddrivers
6. Microsoft Corporation, *Microsoft Public Symbol Server (`ntkrnlmp.pdb`)*, https://msdl.microsoft.com/download/symbols
7. MagicSword, *LOLDrivers: Living Off The Land Drivers*, https://www.loldrivers.io
