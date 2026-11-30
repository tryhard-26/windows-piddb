"""windows.piddb.PiDDB: Parse nt!PiDDBCacheTable and carve unlinked/freed PiDDB orphan entries."""

from __future__ import annotations

import datetime
import json
import logging
import ntpath
import re
import struct
from typing import Dict, Generator, Iterable, List, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import scanners
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import modscan, modules, unloadedmodules

vollog = logging.getLogger(__name__)

# Verified against ntkrnlmp.pdb (Win10 19041 / Win11 26100) & shimcache-win10-x64.json
AVL_BALANCED_ROOT_OFF = 0x00
AVL_NUMBER_ELEMENTS_OFF = 0x2C
AVL_DEPTH_OFF = 0x30
AVL_DELETE_COUNT_OFF = 0x40
AVL_COMPARE_ROUTINE_OFF = 0x48
AVL_ALLOCATE_ROUTINE_OFF = 0x50
AVL_FREE_ROUTINE_OFF = 0x58

LINKS_PARENT_OFF = 0x00
LINKS_LEFT_OFF = 0x08
LINKS_RIGHT_OFF = 0x10

# Verified against nt.hpp:119-126 and PiCompareDDBCacheEntries / PiUpdateDriverDBCache
ENTRY_LIST_OFF = 0x20
ENTRY_DRIVER_NAME_OFF = 0x30
ENTRY_TIMESTAMP_OFF = 0x40
ENTRY_LOAD_STATUS_OFF = 0x44
ENTRY_NODE_SIZE = 0x58

MAX_PIDDB_NODES = 16384
PP_NAME_TAG = b"Pp  "
MMLD_TAG = b"MmLd"  # _LDR_DATA_TABLE_ENTRY pool tag, as used by windows.modscan
_PP_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]{4,64}$")
_PP_EXT_RE = re.compile(r"\.(?:sys|dll)", re.IGNORECASE)


_PP_ALLOWED_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def _extract_pp_ident(payload: bytes) -> Optional[str]:
    """Decode a leading UTF-16LE driver identifier from a 'Pp  ' pool payload."""
    chars: List[str] = []
    for k in range(0, len(payload) - 1, 2):
        code = int.from_bytes(payload[k : k + 2], "little")
        if code == 0 or code > 0x7F or chr(code) not in _PP_ALLOWED_CHARS:
            break
        chars.append(chr(code))
    if len(chars) < 6:
        return None
    s = "".join(chars)
    m_ext = _PP_EXT_RE.search(s)
    if m_ext:
        s = s[: m_ext.end()]
    return s if _PP_IDENT_RE.match(s) else None


def _canon(addr: int) -> int:
    return addr | 0xFFFF000000000000 if (addr & (1 << 47)) else addr


def _safe_read(
    layer: interfaces.layers.DataLayerInterface, offset: int, length: int
) -> Optional[bytes]:
    if length <= 0 or offset < 0:
        return None
    try:
        return layer.read(offset, length)
    except (exceptions.InvalidAddressException, ValueError):
        return None


def _read_u32(layer: interfaces.layers.DataLayerInterface, offset: int) -> Optional[int]:
    b = _safe_read(layer, offset, 4)
    return struct.unpack("<I", b)[0] if b else None


def _read_u64(layer: interfaces.layers.DataLayerInterface, offset: int) -> Optional[int]:
    b = _safe_read(layer, offset, 8)
    return struct.unpack("<Q", b)[0] if b else None


def _read_unicode_string(
    layer: interfaces.layers.DataLayerInterface,
    offset: int,
    kernel_space_start: int,
    max_bytes: int = 512,
) -> Tuple[Optional[str], bool]:
    raw = _safe_read(layer, offset, 16)
    if not raw:
        return None, False
    length, max_len, _pad, buf = struct.unpack("<HHIQ", raw)
    if length == 0:
        return "", (max_len == 0 and buf == 0)
    if length > max_len or length % 2 != 0 or length > max_bytes or buf < kernel_space_start:
        return None, False
    data = _safe_read(layer, buf, length)
    if not data:
        return None, False
    try:
        return data.decode("utf-16-le", errors="strict").rstrip("\x00"), True
    except UnicodeDecodeError:
        return None, False


def _norm_name(name: Optional[str]) -> str:
    return ntpath.basename((name or "").strip().rstrip("\x00")).lower()


def _format_ts(ts: int) -> str:
    if ts == 0:
        return "0x0"
    try:
        dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
        return f"{dt.strftime('%Y-%m-%d %H:%M:%S')} UTC (0x{ts:08x})"
    except (OSError, OverflowError, ValueError):
        return f"0x{ts:08x}"


# LOLDrivers stores CreationTimestamp as local wall-clock time (iqvw64e.sys, PE 0x5284eac3 =
# 15:22:43 UTC, is listed as 10:22:43), so a match needs identical minutes and seconds at a
# whole-hour offset of up to +/-14 h. Filenames are not matched: inbox drivers such as afd.sys
# and csc.sys appear in LOLDrivers and would flag every clean capture.
LOL_MAX_TZ_HOURS = 14


def _load_loldrivers(path: str) -> Dict[int, Set[str]]:
    """Map LOLDrivers drivers.json CreationTimestamp (read as a UTC epoch) to driver filenames."""
    with open(path, encoding="utf-8") as fh:
        entries = json.load(fh)
    table: Dict[int, Set[str]] = {}
    for entry in entries:
        for sample in entry.get("KnownVulnerableSamples") or []:
            ev = sample.get("ResearchEvidence") or sample
            created = ev.get("CreationTimestamp")
            fname = ev.get("Filename") or ev.get("OriginalFilename")
            if not (created and fname):
                continue
            try:
                dt = datetime.datetime.strptime(created, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
            epoch = int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())
            table.setdefault(epoch, set()).add(fname.strip().lower())
    return table


def _loldrivers_note(ts: Optional[int], table: Dict[int, Set[str]]) -> str:
    """Return a Notes suffix naming the known vulnerable driver whose build timestamp matches ts."""
    if not ts or not table:
        return ""
    for hours in sorted(range(-LOL_MAX_TZ_HOURS, LOL_MAX_TZ_HOURS + 1), key=abs):
        names = table.get(ts + hours * 3600)
        if names:
            return (
                f"; loldrivers={'/'.join(sorted(names)[:3])} "
                f"(TimeDateStamp match, dataset offset {hours:+d}h)"
            )
    return ""


def _is_valid_avl_table(
    layer: interfaces.layers.DataLayerInterface, table_va: int, nt_base: int, nt_end: int
) -> bool:
    parent = _read_u64(layer, table_va + AVL_BALANCED_ROOT_OFF + LINKS_PARENT_OFF)
    if parent != table_va:
        return False
    cmp_fn = _read_u64(layer, table_va + AVL_COMPARE_ROUTINE_OFF)
    alloc_fn = _read_u64(layer, table_va + AVL_ALLOCATE_ROUTINE_OFF)
    free_fn = _read_u64(layer, table_va + AVL_FREE_ROUTINE_OFF)
    if not (cmp_fn and alloc_fn and free_fn):
        return False
    if not (
        nt_base <= cmp_fn < nt_end
        and nt_base <= alloc_fn < nt_end
        and nt_base <= free_fn < nt_end
    ):
        return False
    if len({cmp_fn, alloc_fn, free_fn}) != 3:
        return False
    num_elems = _read_u32(layer, table_va + AVL_NUMBER_ELEMENTS_OFF)
    return num_elems is not None and num_elems <= MAX_PIDDB_NODES


def _resolve_piddb_table(
    context: interfaces.context.ContextInterface, kernel_module_name: str
) -> Tuple[Optional[int], Optional[int], str]:
    """Resolve (PiDDBCacheTable_va, PiDDBCacheList_va, method)."""
    ntkrnl = context.modules[kernel_module_name]
    layer = context.layers[ntkrnl.layer_name]
    nt_base = _canon(ntkrnl.offset)
    nt_end = nt_base + (getattr(ntkrnl, "size", None) or 0x1000000)

    if ntkrnl.has_symbol("PiDDBCacheTable"):
        table_va = _canon(ntkrnl.offset + ntkrnl.get_symbol("PiDDBCacheTable").address)
        list_va = (
            _canon(ntkrnl.offset + ntkrnl.get_symbol("PiDDBCacheList").address)
            if ntkrnl.has_symbol("PiDDBCacheList")
            else None
        )
        return table_va, list_va, "ISF_SYMBOL"

    # Fallback: structural _RTL_AVL_TABLE scan in ntoskrnl data sections
    kstart = modules.Modules.get_kernel_space_start(context, kernel_module_name)
    dos = _safe_read(layer, nt_base, 0x40)
    if dos and dos[:2] == b"MZ":
        lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        nt_hdr = _safe_read(layer, nt_base + lfanew, 0x18)
        if nt_hdr and nt_hdr[:4] == b"PE\x00\x00":
            num_sec = struct.unpack_from("<H", nt_hdr, 6)[0]
            opt_sz = struct.unpack_from("<H", nt_hdr, 20)[0]
            sec_blob = _safe_read(layer, nt_base + lfanew + 24 + opt_sz, min(num_sec, 64) * 40)
            if sec_blob:
                for i in range(min(num_sec, 64)):
                    off = i * 40
                    sname = sec_blob[off : off + 8].split(b"\x00", 1)[0]
                    if sname not in (b".data", b"PAGEDATA"):
                        continue
                    vsize, vaddr = struct.unpack_from("<II", sec_blob, off + 8)
                    pos = 0
                    while pos < vsize:
                        chunk = _safe_read(layer, nt_base + vaddr + pos, min(0x10000, vsize - pos))
                        if not chunk:
                            pos += 0x10000
                            continue
                        for c_off in range(0, len(chunk) - 0x68, 8):
                            cand = nt_base + vaddr + pos + c_off
                            # BalancedRoot.Parent points at the table itself; check the
                            # chunk bytes first so only real candidates hit the layer.
                            if struct.unpack_from("<Q", chunk, c_off)[0] != cand:
                                continue
                            if not _is_valid_avl_table(layer, cand, nt_base, nt_end):
                                continue
                            child = _read_u64(layer, cand + AVL_BALANCED_ROOT_OFF + LINKS_RIGHT_OFF)
                            if child and child >= kstart:
                                dname, ok = _read_unicode_string(
                                    layer, child + ENTRY_DRIVER_NAME_OFF, kstart
                                )
                                if ok and dname and dname.lower().endswith(".sys"):
                                    return cand, None, "AVL_HEURISTIC"
                        pos += 0x10000

    return None, None, "NOT_FOUND"


def _module_names(mods: Iterable[interfaces.objects.ObjectInterface]) -> Set[str]:
    names: Set[str] = set()
    for mod in mods:
        try:
            n = _norm_name(mod.BaseDllName.get_string())
            if n:
                names.add(n)
        except (exceptions.InvalidAddressException, ValueError):
            continue
    return names


def _modscan_names(context: interfaces.context.ContextInterface, kernel_module_name: str) -> Set[str]:
    """windows.modscan names; fallback when no physical layer is available for the MmLd pass."""
    return _module_names(modscan.ModScan.scan_modules(context, kernel_module_name))


def _collect_cross_views(
    context: interfaces.context.ContextInterface, kernel_module_name: str
) -> Tuple[Set[str], Set[str]]:
    """Collect normalized driver names from Modules and UnloadedModules."""
    loaded = _module_names(modules.Modules.list_modules(context, kernel_module_name))

    unloaded: Set[str] = set()
    ntkrnl = context.modules[kernel_module_name]
    if ntkrnl.has_symbol("MmUnloadedDrivers") and ntkrnl.has_symbol("MmLastUnloadedDriver"):
        try:
            table_name = unloadedmodules.UnloadedModules.create_unloadedmodules_table(
                context, ntkrnl.symbol_table_name, "plugins.PiDDB"
            )
            for uname, _s, _e, _t in unloadedmodules.UnloadedModules.list_unloadedmodules(
                context, kernel_module_name, table_name
            ):
                n = _norm_name(uname)
                if n:
                    unloaded.add(n)
        except Exception as exc:
            vollog.debug("UnloadedModules cross-view skipped: %s", exc)

    return loaded, unloaded


def _format_cross_ref(name: str, loaded: Set[str], scanned: Set[str], unloaded: Set[str]) -> str:
    n = _norm_name(name)
    obs: List[str] = []
    if n in loaded:
        obs.append("in loaded modules")
    if n in scanned:
        obs.append("in modscan")
    if n in unloaded:
        obs.append("in unloaded view")
    if not obs:
        obs.append("in neither")
    return ", ".join(obs)


class PiDDB(interfaces.plugins.PluginInterface):
    """Walks nt!PiDDBCacheTable and PiDDBCacheList and carves erased PiDDBCacheEntry artifacts."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel64"],
            ),
            requirements.VersionRequirement(
                name="modules", component=modules.Modules, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="modscan", component=modscan.ModScan, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="unloadedmodules",
                component=unloadedmodules.UnloadedModules,
                version=(2, 0, 0),
            ),
            # vol maps BooleanRequirement to store_true, so toggles must default to False.
            requirements.BooleanRequirement(
                name="no-carve",
                description="Skip the physical-memory scan for erased PiDDBCacheEntry artifacts",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="no-modscan",
                description="Skip the MmLd module pool-scan cross-view",
                default=False,
                optional=True,
            ),
            requirements.StringRequirement(
                name="loldrivers",
                description="Path to LOLDrivers drivers.json; flag entries whose TimeDateStamp "
                "matches a known vulnerable driver",
                default=None,
                optional=True,
            ),
        ]

    def _scan_physical(
        self,
        vlayer: interfaces.layers.DataLayerInterface,
        phys_layer: interfaces.layers.DataLayerInterface,
        kstart: int,
        anchor_vas: Set[int],
        active_pairs: Set[Tuple[str, int]],
        carve: bool,
        ldr_name_off: Optional[int],
    ) -> Tuple[List[Tuple[str, int, int, str]], Dict[str, Tuple[int, str, int, int]], Set[str]]:
        """Single physical pass returning (orphans, 'Pp  ' name candidates, MmLd module names).

        Orphans are (driver_name, timestamp, load_status, note) full PiDDBCacheEntry records.
        MmLd names replace windows.modscan, which walks the whole kernel virtual space on
        Win10+ and dominated runtime; it is only collected when ldr_name_off is given.
        """
        patterns: List[bytes] = []
        if carve:
            patterns += [struct.pack("<Q", va) for va in anchor_vas]
            patterns.append(PP_NAME_TAG)
        if ldr_name_off is not None:
            patterns.append(MMLD_TAG)

        orphans: List[Tuple[str, int, int, str]] = []
        pp_candidates: Dict[str, Tuple[int, str, int, int]] = {}
        mmld_names: Set[str] = set()
        if not patterns:
            return orphans, pp_candidates, mmld_names

        seen_phys: Set[int] = set()
        for off, pat in phys_layer.scan(self.context, scanners.MultiStringScanner(patterns)):
            if pat == MMLD_TAG:
                if off < 4 or off % 16 != 4:
                    continue
                hdr = _safe_read(phys_layer, off - 4, 4)
                # Same constraint as windows.modscan: BlockSize*16 >= 76, NonPaged (even) or free (0)
                if not hdr or hdr[2] * 16 < 76 or hdr[3] % 2:
                    continue
                raw = _safe_read(phys_layer, off - 4 + 0x10 + ldr_name_off, 16)
                if not raw:
                    continue
                length, _ml, _pad, buf = struct.unpack("<HHIQ", raw)
                data = _safe_read(vlayer, buf, length) if 0 < length <= 512 else None
                if data:
                    n = _norm_name(data.decode("utf-16-le", errors="replace"))
                    if n:
                        mmld_names.add(n)
                continue

            if pat == PP_NAME_TAG:
                if off < 4 or off % 16 != 4:
                    continue
                hdr_phys = off - 4
                hdr = _safe_read(phys_layer, hdr_phys, 0x10)
                if not hdr:
                    continue
                bsz_blocks = hdr[2]
                ptype = hdr[3]
                if not (2 <= bsz_blocks <= 16 and ptype == 0x03):
                    continue
                payload = _safe_read(phys_layer, hdr_phys + 0x10, bsz_blocks * 16 - 0x10)
                if not payload:
                    continue
                s = _extract_pp_ident(payload)
                if not s:
                    continue
                norm = _norm_name(s)
                if norm and norm not in pp_candidates:
                    pp_candidates[norm] = (hdr_phys, s, bsz_blocks * 16, ptype)
                continue

            if off % 8 != 0:
                continue
            for list_rel in (ENTRY_LIST_OFF, ENTRY_LIST_OFF + 8):
                node_phys = off - list_rel
                if node_phys < 0x10 or node_phys in seen_phys:
                    continue
                raw = _safe_read(phys_layer, node_phys, ENTRY_NODE_SIZE)
                hdr = _safe_read(phys_layer, node_phys - 0x10, 0x10)
                if not raw or not hdr:
                    continue
                name_len, ml, _pad, buf = struct.unpack_from("<HHIQ", raw, ENTRY_DRIVER_NAME_OFF)
                ts, status = struct.unpack_from("<II", raw, ENTRY_TIMESTAMP_OFF)
                if not (2 <= name_len <= ml <= 512 and name_len % 2 == 0 and buf >= kstart and ts > 0):
                    continue
                sdata = _safe_read(vlayer, buf, name_len)
                if not sdata:
                    continue
                try:
                    s = sdata.decode("utf-16-le", errors="strict").rstrip("\x00")
                except UnicodeDecodeError:
                    continue
                if not s or (s, ts) in active_pairs:
                    continue
                seen_phys.add(node_phys)
                tag = hdr[4:8].decode("ascii", errors="replace")
                bsz = hdr[2] * 16
                ptype = hdr[3]
                alloc_state = "freed" if ptype == 0 else ("reallocated" if tag != "Ppsu" else "allocated")
                note = (
                    f"confidence=HIGH; state={alloc_state}; phys=0x{node_phys:x}; "
                    f"pool_tag={tag!r}; block_size={bsz}; pool_type=0x{ptype:02x}"
                )
                orphans.append((s, ts, status, note))

        return orphans, pp_candidates, mmld_names

    def _generator(self) -> Generator[Tuple[int, tuple], None, None]:
        kernel_name = self.config["kernel"]
        ntkrnl = self.context.modules[kernel_name]
        vlayer = self.context.layers[ntkrnl.layer_name]
        kstart = modules.Modules.get_kernel_space_start(self.context, kernel_name)
        carve = not self.config.get("no-carve", False)
        use_modscan = not self.config.get("no-modscan", False)
        lol_path = self.config.get("loldrivers")
        lol_table = _load_loldrivers(lol_path) if lol_path else {}

        table_va, list_va, method = _resolve_piddb_table(self.context, kernel_name)
        if table_va is None:
            vollog.error("Unable to resolve nt!PiDDBCacheTable (method=%s)", method)
            return

        expected = _read_u32(vlayer, table_va + AVL_NUMBER_ELEMENTS_OFF)
        root_right = _read_u64(vlayer, table_va + AVL_BALANCED_ROOT_OFF + LINKS_RIGHT_OFF)

        avl_nodes: Set[int] = set()
        unreadable_nodes = 0
        stack = [root_right] if (root_right and root_right >= kstart) else []
        while stack and len(avl_nodes) < MAX_PIDDB_NODES:
            node = stack.pop()
            if node in avl_nodes or node < kstart:
                continue
            if not _safe_read(vlayer, node, ENTRY_NODE_SIZE):
                unreadable_nodes += 1
                continue
            avl_nodes.add(node)
            left = _read_u64(vlayer, node + LINKS_LEFT_OFF)
            right = _read_u64(vlayer, node + LINKS_RIGHT_OFF)
            if left and left >= kstart:
                stack.append(left)
            if right and right >= kstart:
                stack.append(right)

        vollog.info(
            "PiDDBCacheTable @ 0x%x (%s): walked %d/%s nodes (unreadable=%d)",
            table_va,
            method,
            len(avl_nodes),
            expected if expected is not None else "?",
            unreadable_nodes,
        )

        # PiDDBCacheList links the same nodes as the AVL tree; a loader that cleans only
        # one structure leaves the entry reachable from the other.
        list_nodes: Set[int] = set()
        if list_va:
            curr = _read_u64(vlayer, list_va)
            while curr and curr >= kstart and curr != list_va and len(list_nodes) < MAX_PIDDB_NODES:
                node = curr - ENTRY_LIST_OFF
                if node in list_nodes:
                    break
                list_nodes.add(node)
                curr = _read_u64(vlayer, curr)
            vollog.info(
                "PiDDBCacheList @ 0x%x: %d nodes, %d list-only, %d tree-only",
                list_va,
                len(list_nodes),
                len(list_nodes - avl_nodes),
                len(avl_nodes - list_nodes),
            )

        active_pairs: Set[Tuple[str, int]] = set()
        anchor_vas: Set[int] = {list_va} if list_va else set()
        live_rows = []
        for node in sorted(avl_nodes | list_nodes):
            in_tree = node in avl_nodes
            if in_tree and not list_va:
                anchor_vas.add(node + ENTRY_LIST_OFF)
            dname, ok = _read_unicode_string(vlayer, node + ENTRY_DRIVER_NAME_OFF, kstart)
            ts = _read_u32(vlayer, node + ENTRY_TIMESTAMP_OFF) or 0
            status = _read_u32(vlayer, node + ENTRY_LOAD_STATUS_OFF) or 0
            if ok and dname:
                active_pairs.add((dname, ts))
            note = f"node=0x{node:x}; method={method}; coverage={len(avl_nodes)}/{expected}"
            if list_va and node not in list_nodes:
                note += "; unlinked from PiDDBCacheList"
            note += _loldrivers_note(ts, lol_table)
            live_rows.append((dname, ts, status, "IN-TREE" if in_tree else "LIST-ONLY", note))

        phys_name = vlayer.config.get("memory_layer")
        phys_layer = self.context.layers[phys_name] if phys_name in self.context.layers else None
        ldr_name_off = None
        if use_modscan and phys_layer is not None:
            ldr_name_off = ntkrnl.get_type("_LDR_DATA_TABLE_ENTRY").relative_child_offset(
                "BaseDllName"
            )

        orphans: List[Tuple[str, int, int, str]] = []
        pp_candidates: Dict[str, Tuple[int, str, int, int]] = {}
        scanned: Set[str] = set()
        if phys_layer is not None:
            orphans, pp_candidates, scanned = self._scan_physical(
                vlayer, phys_layer, kstart, anchor_vas, active_pairs, carve, ldr_name_off
            )
        if use_modscan and ldr_name_off is None:
            scanned = _modscan_names(self.context, kernel_name)
        loaded, unloaded = _collect_cross_views(self.context, kernel_name)

        for dname, ts, status, esrc, note in live_rows:
            yield (
                0,
                (
                    dname or renderers.UnparsableValue(),
                    _format_ts(ts),
                    format_hints.Hex(status),
                    esrc,
                    _format_cross_ref(dname or "", loaded, scanned, unloaded),
                    note,
                ),
            )

        for cname, cts, cstatus, cnote in orphans:
            yield (
                0,
                (
                    cname,
                    _format_ts(cts),
                    format_hints.Hex(cstatus),
                    "CARVED-ORPHAN",
                    _format_cross_ref(cname, loaded, scanned, unloaded),
                    cnote + _loldrivers_note(cts, lol_table),
                ),
            )

        known_names = (
            {_norm_name(n) for n, _ in active_pairs}
            | {_norm_name(o[0]) for o in orphans}
            | loaded
            | scanned
            | unloaded
        )
        for norm, (hdr_phys, s, bsz, ptype) in pp_candidates.items():
            if norm in known_names:
                continue
            note = (
                f"confidence=MEDIUM; artifact=DriverName.Buffer; phys=0x{hdr_phys:x}; "
                f"pool_tag='Pp  '; block_size={bsz}; pool_type=0x{ptype:02x}"
            )
            yield (
                0,
                (
                    s,
                    renderers.NotApplicableValue(),
                    renderers.NotApplicableValue(),
                    "CARVED-NAME",
                    _format_cross_ref(s, loaded, scanned, unloaded),
                    note,
                ),
            )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("DriverName", str),
                ("TimeDateStamp", str),
                ("LoadStatus", format_hints.Hex),
                ("EvidenceSource", str),
                ("CrossRefObservations", str),
                ("Notes", str),
            ],
            self._generator(),
        )
