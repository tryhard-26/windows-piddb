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
