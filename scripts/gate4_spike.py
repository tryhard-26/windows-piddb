#!/usr/bin/env python3
"""Gate 3 & Gate 4 detection spike for windows.piddb against controlled ELF captures."""

from __future__ import annotations

import argparse
import ntpath
import pathlib
import struct
from typing import Dict, List, Optional, Set, Tuple

from volatility3.framework import automagic, constants, contexts, exceptions
from volatility3.plugins.windows import modules, poolscanner

# Verified offsets from Gate 2 (ntkrnlmp_26100.pdb & shimcache-win10-x64.json & nt.hpp)
AVL_BALANCED_ROOT_OFF = 0x00
AVL_NUMBER_ELEMENTS_OFF = 0x2C
AVL_DEPTH_OFF = 0x30
AVL_DELETE_COUNT_OFF = 0x40
LINKS_LEFT_OFF = 0x08
LINKS_RIGHT_OFF = 0x10

ENTRY_LIST_OFF = 0x20
ENTRY_DRIVER_NAME_OFF = 0x30
ENTRY_TIMESTAMP_OFF = 0x40
ENTRY_LOAD_STATUS_OFF = 0x44

MI_UNLOADED_DRIVERS = 50


def safe_read(layer, off: int, size: int) -> Optional[bytes]:
    try:
        return layer.read(off, size)
    except (exceptions.InvalidAddressException, ValueError):
        return None


def read_u32(layer, off: int) -> Optional[int]:
    b = safe_read(layer, off, 4)
    return struct.unpack("<I", b)[0] if b else None


def read_u64(layer, off: int) -> Optional[int]:
    b = safe_read(layer, off, 8)
    return struct.unpack("<Q", b)[0] if b else None


def read_unicode(layer, off: int, kstart: int) -> Tuple[Optional[str], bool]:
    raw = safe_read(layer, off, 16)
    if not raw:
        return None, False
    length, max_len, _pad, buf = struct.unpack("<HHIQ", raw)
    if length == 0:
        return "", (max_len == 0 and buf == 0)
    if length > max_len or length % 2 != 0 or length > 512 or buf < kstart:
        return None, False
    s = safe_read(layer, buf, length)
    if not s:
        return None, False
    try:
        return s.decode("utf-16-le", errors="strict").rstrip("\x00"), True
    except UnicodeDecodeError:
        return None, False


def pe_timestamp(layer, base: int) -> Optional[int]:
    dos = safe_read(layer, base, 0x40)
    if not dos or dos[:2] != b"MZ":
        return None
    lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    if lfanew < 0x40 or lfanew > 0x1000:
        return None
    nt = safe_read(layer, base + lfanew, 12)
    if not nt or nt[:4] != b"PE\x00\x00":
        return None
    return struct.unpack_from("<I", nt, 8)[0]


def norm(name: Optional[str]) -> str:
    return ntpath.basename((name or "").strip().rstrip("\x00")).lower()


def analyze_image(image_path: pathlib.Path, scan_pool: bool = True) -> None:
    ctx = contexts.Context()
    ctx.config["automagic.LayerStacker.single_location"] = image_path.resolve().as_uri()
    available = automagic.available(ctx)
    chosen = automagic.choose_automagic(available, modules.Modules)
    automagic.run(chosen, ctx, modules.Modules, "plugins")
    kernel_name = "kernel"
    if kernel_name not in ctx.modules:
        # Find module requirement key
        for k in ctx.modules:
            kernel_name = k
            break
    ntkrnl = ctx.modules[kernel_name]
    layer = ctx.layers[ntkrnl.layer_name]
    kstart = modules.Modules.get_kernel_space_start(ctx, kernel_name)

    print(f"\n================ {image_path.name} ================")
    print(f"Kernel base: 0x{ntkrnl.offset:x}, has PiDDBCacheTable={ntkrnl.has_symbol('PiDDBCacheTable')}, has PiDDBLock={ntkrnl.has_symbol('PiDDBLock')}")

    if not ntkrnl.has_symbol("PiDDBCacheTable"):
        print("ERROR: PiDDBCacheTable symbol missing")
        return

    table_va = ntkrnl.offset + ntkrnl.get_symbol("PiDDBCacheTable").address
    num_elems = read_u32(layer, table_va + AVL_NUMBER_ELEMENTS_OFF)
    depth = read_u32(layer, table_va + AVL_DEPTH_OFF)
    del_count = read_u32(layer, table_va + AVL_DELETE_COUNT_OFF)
    root_right = read_u64(layer, table_va + AVL_BALANCED_ROOT_OFF + LINKS_RIGHT_OFF)
    print(f"RTL_AVL_TABLE @ 0x{table_va:x}: NumberGenericTableElements={num_elems}, Depth={depth}, DeleteCount={del_count}")

    # Walk AVL tree
    avl_nodes: Set[int] = set()
    unreadable_avl = 0
    stack = [root_right] if (root_right and root_right >= kstart) else []
    while stack and len(avl_nodes) < 16384:
        node = stack.pop()
        if node in avl_nodes or node < kstart:
            continue
        if not safe_read(layer, node, 0x58):
            unreadable_avl += 1
            continue
        avl_nodes.add(node)
        left_child = read_u64(layer, node + LINKS_LEFT_OFF)
        right_child = read_u64(layer, node + LINKS_RIGHT_OFF)
        if left_child and left_child >= kstart:
            stack.append(left_child)
        if right_child and right_child >= kstart:
            stack.append(right_child)

    # Walk PiDDBCacheList
    list_nodes: Set[int] = set()
    if ntkrnl.has_symbol("PiDDBCacheList"):
        list_head = ntkrnl.offset + ntkrnl.get_symbol("PiDDBCacheList").address
        curr = read_u64(layer, list_head)
        while curr and curr >= kstart and curr != list_head and len(list_nodes) < 16384:
            node_va = curr - ENTRY_LIST_OFF
            if node_va in list_nodes:
                break
            list_nodes.add(node_va)
            curr = read_u64(layer, curr)

    piddb_entries: Dict[Tuple[str, int], Tuple[int, int]] = {}
    piddb_by_name: Dict[str, List[int]] = {}
    unreadable_names = 0
    for node in avl_nodes:
        dname, ok = read_unicode(layer, node + ENTRY_DRIVER_NAME_OFF, kstart)
        ts = read_u32(layer, node + ENTRY_TIMESTAMP_OFF) or 0
        st = read_u32(layer, node + ENTRY_LOAD_STATUS_OFF) or 0
        if not ok or not dname:
            unreadable_names += 1
            continue
        nn = norm(dname)
        piddb_entries[(nn, ts)] = (node, st)
        piddb_by_name.setdefault(nn, []).append(ts)

    print(f"Walked AVL={len(avl_nodes)} (unreadable_nodes={unreadable_avl}, unreadable_names={unreadable_names}), List={len(list_nodes)}, AVL-List_diff={len(avl_nodes ^ list_nodes)}")

    # Loaded modules cross-view (Gate 3)
    loaded_total = 0
    matched_name_ts = 0
    matched_name_only = 0
    missing_from_piddb: List[str] = []
    for mod in modules.Modules.list_modules(ctx, kernel_name):
        try:
            bname = norm(mod.BaseDllName.get_string())
            base = int(mod.DllBase)
        except Exception:
            continue
        if not bname:
            continue
        loaded_total += 1
        ts = pe_timestamp(layer, base)
        if ts is not None and (bname, ts) in piddb_entries:
            matched_name_ts += 1
        elif bname in piddb_by_name:
            matched_name_only += 1
        else:
            missing_from_piddb.append(f"{bname}(ts={hex(ts) if ts else '?'})")

    rate = (matched_name_ts / loaded_total * 100.0) if loaded_total else 0.0
    print(f"Loaded modules={loaded_total}: matched(name+ts)={matched_name_ts} ({rate:.1f}%), name_only={matched_name_only}, missing={len(missing_from_piddb)}")
    if missing_from_piddb:
        print("  Missing sample:", ", ".join(missing_from_piddb[:12]))

    # Check specific Gate 4 target drivers in PiDDB & MmUnloadedDrivers
    for target in ("appid.sys", "procexp152.sys", "iqvw64e.sys", "mmjtqjkzupnuxlpuj", "mmjtqjksupnuxlpuj"):
        hits = [k for k in piddb_by_name if target in k]
        if hits:
            print(f"  [PiDDB HIT] {hits}: ts={[hex(x) for x in piddb_by_name[hits[0]]]}")

    if ntkrnl.has_symbol("MmUnloadedDrivers") and ntkrnl.has_symbol("MmLastUnloadedDriver"):
        arr_ptr = read_u64(layer, ntkrnl.offset + ntkrnl.get_symbol("MmUnloadedDrivers").address)
        last_idx = read_u32(layer, ntkrnl.offset + ntkrnl.get_symbol("MmLastUnloadedDriver").address)
        unloaded_names = []
        if arr_ptr and arr_ptr >= kstart:
            for i in range(MI_UNLOADED_DRIVERS):
                uname, uok = read_unicode(layer, arr_ptr + i * 0x28, kstart)
                if uok and uname:
                    unloaded_names.append(f"{i}:{norm(uname)}")
        print(f"MmLastUnloadedDriver={last_idx}, populated_slots={len(unloaded_names)}: {unloaded_names[:10]}...")

    # Gate 4 Pool-carving spike for tag 'Ppsu' (0x75737050)
    if scan_pool:
        # Use PoolScanner on virtual/primary layer with PoolType.PAGED | PoolType.FREE
        constraint = poolscanner.PoolConstraint(
            b"Ppsu",
            type_name=ntkrnl.symbol_table_name + constants.BANG + "_POOL_HEADER",
            page_type=poolscanner.PoolType.PAGED | poolscanner.PoolType.FREE,
            size=(0x68, 0x90),
        )
        scanner = poolscanner.PoolHeaderScanner(ntkrnl, {b"Ppsu": constraint}, 16)
        ppsu_total = 0
        ppsu_free = 0
        orphans: List[str] = []
        # Scan kernel paged/primary layer
        for _c, header in layer.scan(ctx, scanner):
            ppsu_total += 1
            is_free = header.is_free_pool()
            if is_free:
                ppsu_free += 1
            node_va = header.vol.offset + 0x10
            if node_va in avl_nodes:
                continue
            dname, ok = read_unicode(layer, node_va + ENTRY_DRIVER_NAME_OFF, kstart)
            ts = read_u32(layer, node_va + ENTRY_TIMESTAMP_OFF) or 0
            if ok and dname and ".sys" in dname.lower():
                orphans.append(f"0x{node_va:x}(free={is_free},name={dname},ts=0x{ts:x})")
        print(f"PoolScan 'Ppsu' (0x68..0x90): total={ppsu_total}, free={ppsu_free}, carved_orphans={len(orphans)}")
        for o in orphans[:15]:
            print("  [CARVED-ORPHAN]", o)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("images", nargs="+", type=pathlib.Path)
    ap.add_argument("--no-pool", action="store_true")
    args = ap.parse_args()
    for img in args.images:
        analyze_image(img, scan_pool=not args.no_pool)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
