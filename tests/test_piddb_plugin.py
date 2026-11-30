"""Unit and CLI discovery tests for windows.piddb.PiDDB."""

from __future__ import annotations

import pathlib
import struct
import subprocess
import sys

import volatility3.plugins

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGINS_DIR = ROOT / "plugins"
# The vol entry point installed alongside the interpreter running pytest.
VOL_BIN = str(pathlib.Path(sys.executable).with_name("vol"))

if str(PLUGINS_DIR) not in volatility3.plugins.__path__:
    volatility3.plugins.__path__.insert(0, str(PLUGINS_DIR))


def test_cli_help_and_json_support():
    proc = subprocess.run(
        [VOL_BIN, "-p", str(PLUGINS_DIR), "windows.piddb.PiDDB", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--no-carve" in proc.stdout
    assert "--no-modscan" in proc.stdout
    assert "--loldrivers" in proc.stdout


def test_cross_ref_formatting():
    sys.path.insert(0, str(PLUGINS_DIR))
    from volatility3.plugins.windows import piddb

    assert piddb._format_cross_ref("ntfs.sys", {"ntfs.sys"}, set(), set()) == "in loaded modules"
    assert piddb._format_cross_ref("appid.sys", set(), set(), {"appid.sys"}) == "in unloaded view"
    assert piddb._format_cross_ref("MmjtQJKSzUpnuxlPuj", set(), set(), set()) == "in neither"


def test_canon_helper():
    sys.path.insert(0, str(PLUGINS_DIR))
    from volatility3.plugins.windows import piddb

    assert piddb._canon(0xF80266D2EBE0) == 0xFFFFF80266D2EBE0
    assert piddb._canon(0x000012345678) == 0x000012345678
    assert struct.calcsize("<HHIQ") == 16


def test_extract_pp_ident():
    sys.path.insert(0, str(PLUGINS_DIR))
    from volatility3.plugins.windows import piddb

    # Win11 full-chunk 48-byte string without NUL
    w11 = "snEiYvRwXsrhiBpzwmJRdZvr".encode("utf-16-le")
    assert piddb._extract_pp_ident(w11) == "snEiYvRwXsrhiBpzwmJRdZvr"

    # Win10 un-terminated .sys with dirty slack bytes
    w10_slack = "tcpip.sysSYS".encode("utf-16-le")
    assert piddb._extract_pp_ident(w10_slack) == "tcpip.sys"

    # Win10 un-terminated random name followed by non-ASCII dirty slack (0xba0a 0xffff)
    w10_bin_slack = "MmjtQJKSzUpnuxlPuj".encode("utf-16-le") + b"\x0a\xba\xff\xff\x49\x00\x00\x00"
    assert piddb._extract_pp_ident(w10_bin_slack) == "MmjtQJKSzUpnuxlPuj"

    # Standard NUL-terminated string
    normal = "appid.sys".encode("utf-16-le") + b"\x00\x00\x41\x00"
    assert piddb._extract_pp_ident(normal) == "appid.sys"


class _FakeLayer:
    """Flat byte buffer mapped at `base`, enough of a DataLayer for _scan_physical."""

    def __init__(self, base: int, data: bytes):
        self.base, self.data = base, data

    def read(self, offset: int, length: int) -> bytes:
        from volatility3.framework import exceptions

        start = offset - self.base
        if start < 0 or start + length > len(self.data):
            raise exceptions.InvalidAddressException("fake", offset, "out of range")
        return self.data[start : start + length]

    def scan(self, _context, scanner):
        yield from scanner(self.data, self.base)


def _pool_header(blocks: int, pool_type: int, tag: bytes) -> bytes:
    return bytes([0, 0, blocks, pool_type]) + tag + b"\x00" * 8


def test_scan_physical_synthetic_pool():
    """Each carving strategy and the MmLd pass fire on a hand-built physical page."""
    import types

    sys.path.insert(0, str(PLUGINS_DIR))
    from volatility3.plugins.windows import piddb

    kstart = 0xFFFF800000000000
    list_va = 0xFFFFF80266D2EBE0
    names = {
        "orphan": "MmjtQJKSzUpnuxlPuj",
        "live": "ntfs.sys",
        "module": "kdcom.dll",
        "paged_module": "paged.sys",
    }
    vmem = bytearray(0x200)
    name_va = {}
    for i, (key, text) in enumerate(names.items()):
        raw = text.encode("utf-16-le")
        vmem[i * 0x80 : i * 0x80 + len(raw)] = raw
        name_va[key] = (kstart + i * 0x80, len(raw))

    def entry(key: str, ts: int) -> bytes:
        va, length = name_va[key]
        node = bytearray(piddb.ENTRY_NODE_SIZE)
        struct.pack_into("<Q", node, piddb.ENTRY_LIST_OFF, list_va)
        struct.pack_into("<HHIQ", node, piddb.ENTRY_DRIVER_NAME_OFF, length, length, 0, va)
        struct.pack_into("<II", node, piddb.ENTRY_TIMESTAMP_OFF, ts, 0)
        return bytes(node)

    phys = bytearray(0x1000)
    # Erased entry whose header was reused as 'FMdh': must come back as an orphan.
    phys[0x100:0x110] = _pool_header(7, 3, b"FMdh")
    phys[0x110 : 0x110 + piddb.ENTRY_NODE_SIZE] = entry("orphan", 0x5284EAC3)
    # Stale copy of a live tree entry: same (name, ts) as active_pairs, must be skipped.
    phys[0x200:0x210] = _pool_header(7, 3, b"Ppsu")
    phys[0x210 : 0x210 + piddb.ENTRY_NODE_SIZE] = entry("live", 0x11111111)
    # Leaked 'Pp  ' DriverName buffer in PagedPool (PoolType 0x03).
    pp_name = "snEiYvRwXsrhiBpzwmJRdZvr".encode("utf-16-le")
    phys[0x400:0x410] = _pool_header(4, 3, b"Pp  ")
    phys[0x410 : 0x410 + len(pp_name)] = pp_name
    # Same tag in a non-paged chunk (PoolType 0x02): wrong pool, must be ignored.
    phys[0x500:0x510] = _pool_header(4, 2, b"Pp  ")
    phys[0x510 : 0x510 + 16] = "IgnoredName1".encode("utf-16-le")[:16]
    # MmLd module entry (free pool, BlockSize*16 >= 76) whose BaseDllName points at kdcom.dll.
    ldr_name_off = 0x58
    va, length = name_va["module"]
    phys[0x800:0x810] = _pool_header(0x10, 0, b"MmLd")
    struct.pack_into("<HHIQ", phys, 0x810 + ldr_name_off, length, length, 0, va)
    # MmLd in paged pool (odd PoolType): windows.modscan rejects it, so must we.
    va, length = name_va["paged_module"]
    phys[0x900:0x910] = _pool_header(0x10, 3, b"MmLd")
    struct.pack_into("<HHIQ", phys, 0x910 + ldr_name_off, length, length, 0, va)

    orphans, pp_candidates, modules = piddb.PiDDB._scan_physical(
        types.SimpleNamespace(context=None),
        _FakeLayer(kstart, bytes(vmem)),
        _FakeLayer(0, bytes(phys)),
        kstart,
        {list_va},
        {("ntfs.sys", 0x11111111)},
        True,
        ldr_name_off,
    )

    assert [(o[0], o[1]) for o in orphans] == [("MmjtQJKSzUpnuxlPuj", 0x5284EAC3)]
    assert "pool_tag='FMdh'" in orphans[0][3] and "state=reallocated" in orphans[0][3]
    assert list(pp_candidates) == ["sneiyvrwxsrhibpzwmjrdzvr"]
    assert pp_candidates["sneiyvrwxsrhibpzwmjrdzvr"][0] == 0x400
    assert modules == {"kdcom.dll"}

    # carve=False and no MmLd offset means nothing is scanned at all.
    assert piddb.PiDDB._scan_physical(
        types.SimpleNamespace(context=None),
        _FakeLayer(kstart, bytes(vmem)),
        _FakeLayer(0, bytes(phys)),
        kstart,
        {list_va},
        set(),
        False,
        None,
    ) == ([], {}, set())


def test_loldrivers_timestamp_match(tmp_path):
    import json

    sys.path.insert(0, str(PLUGINS_DIR))
    from volatility3.plugins.windows import piddb

    # Trimmed real LOLDrivers shape: iqvw64e.sys is listed in local time (UTC-5).
    data = [
        {
            "KnownVulnerableSamples": [
                {
                    "ResearchEvidence": {
                        "Filename": "iqvw64e.sys",
                        "CreationTimestamp": "2013-11-14 10:22:43",
                    }
                },
                {"ResearchEvidence": {"Filename": "broken.sys", "CreationTimestamp": ""}},
            ]
        }
    ]
    path = tmp_path / "drivers.json"
    path.write_text(json.dumps(data))
    table = piddb._load_loldrivers(str(path))

    note = piddb._loldrivers_note(0x5284EAC3, table)
    assert "loldrivers=iqvw64e.sys" in note and "-5h" in note
    # One second off is a different binary, not a time-zone shift.
    assert piddb._loldrivers_note(0x5284EAC4, table) == ""
    assert piddb._loldrivers_note(0, table) == ""
    assert piddb._loldrivers_note(0x5284EAC3, {}) == ""
