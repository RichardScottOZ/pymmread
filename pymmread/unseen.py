"""Privacy-safe, data-free structural scanner for reporting unseen Micromine formats & versions.

Mirrors openlf.unseen: NEVER prints coordinates, assay values, hole IDs, project/wireframe names,
or file paths — only magic signatures, format versions, table/schema shapes, TLV tags, and field types.

Usage:
    python -m pymmread.unseen path/to/file.tridb
    mm-unseen path/to/file.dat
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import struct
from pathlib import Path

from .readers import (
    EXTENDED_DAT_MAGIC,
    GRD_HEADER_SIZE,
    detect_format,
)

KNOWN_TRIDB_VERSIONS = {0x00040000, 0x00050000}
KNOWN_TRIDB_TAGS = {1, 2, 3, 4, 9}
KNOWN_DAT_TYPES = {"C", "N", "R", "F", "L", "S", "B"}


def scan_file(path: Path | str) -> dict:
    """Return a strictly data-free structural fingerprint of a Micromine file."""
    p = Path(path)
    raw = p.read_bytes()
    fmt = detect_format(p)
    report: dict = {
        "extension": p.suffix.lower(),
        "size_bytes": len(raw),
        "detected_format": fmt,
        "magic_hex_16": raw[:16].hex(" "),
        "unseen_flags": [],
    }

    if fmt == "tridb_sqlite":
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        try:
            cur = con.cursor()
            tables = sorted(r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'"))
            report["sqlite_tables"] = tables
            versions: set[str] = set()
            tags: set[int] = set()
            unseen_tags: set[int] = set()
            n_blobs = 0
            if "Geometry" in tables:
                for (blob,) in cur.execute("SELECT Geometry FROM Geometry"):
                    if not blob or len(blob) < 8:
                        continue
                    n_blobs += 1
                    marker, ver = struct.unpack_from("<II", blob, 0)
                    versions.add(f"0x{ver:08x}")
                    if marker != 0xFFFFFFFF:
                        report["unseen_flags"].append(f"tridb_marker:0x{marker:08x}")
                    if ver not in KNOWN_TRIDB_VERSIONS:
                        report["unseen_flags"].append(f"tridb_version:0x{ver:08x}")
                    pos = 8
                    while pos + 16 <= len(blob):
                        clen, ctag = struct.unpack_from("<QQ", blob, pos)
                        pos += 16
                        tags.add(int(ctag))
                        if ctag not in KNOWN_TRIDB_TAGS:
                            unseen_tags.add(int(ctag))
                        pos += clen
                    if pos != len(blob):
                        report["unseen_flags"].append(f"tridb_trailing_bytes:{len(blob) - pos}")
            report["geometry_blob_count"] = n_blobs
            report["tridb_versions"] = sorted(versions)
            report["tridb_tlv_tags"] = sorted(tags)
            for t in sorted(unseen_tags):
                report["unseen_flags"].append(f"tridb_tlv_tag:{t}")
        finally:
            con.close()

    elif fmt in ("dat_standard", "dat_extended_4096"):
        pos = 4096 if raw.startswith(EXTENDED_DAT_MAGIC) or b"<?xml" in raw[42:512] else raw.find(b"\n") + 1
        nl = raw.find(b"\n", pos)
        if nl != -1:
            parts = raw[pos:nl].decode("ascii", errors="replace").strip().split()
            n_vars = int(parts[0]) if parts and parts[0].isdigit() else 0
            report["n_fields"] = n_vars
            pos = nl + 1
            ftypes: set[str] = set()
            has_long_names = False
            for _ in range(n_vars):
                nl2 = raw.find(b"\n", pos)
                if nl2 == -1:
                    break
                ln = raw[pos:nl2].decode("ascii", errors="replace").rstrip("\r\n")
                pos = nl2 + 1
                if "|" in ln:
                    has_long_names = True
                if len(ln) >= 11:
                    ft = ln[10:11].upper()
                    ftypes.add(ft)
                    if ft not in KNOWN_DAT_TYPES:
                        report["unseen_flags"].append(f"dat_field_type:{ft}")
            report["field_types"] = sorted(ftypes)
            report["has_pipe_long_names"] = has_long_names

    elif fmt == "grd_592":
        nx, ny = struct.unpack_from("<2d", raw, 0)
        nz_after_80 = sum(1 for b in raw[80:GRD_HEADER_SIZE] if b != 0)
        report["grid_dims"] = [int(nx), int(ny)]
        report["nonzero_header_bytes_80_592"] = nz_after_80
        report["stale_tail_cells"] = max(0, (len(raw) - GRD_HEADER_SIZE) // 8 - int(nx) * int(ny))
        if nz_after_80 > 0:
            report["unseen_flags"].append(f"grd_nonzero_reserved_header_bytes:{nz_after_80}")

    elif fmt == "unknown":
        report["unseen_flags"].append("unknown_format")

    report["unseen_flags"] = sorted(set(report["unseen_flags"]))
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description="Privacy-safe structural scanner for unseen Micromine files")
    ap.add_argument("files", nargs="+", type=Path, help="Micromine file(s) or directory(ies) to scan")
    args = ap.parse_args()
    targets: list[Path] = []
    for p in args.files:
        if p.is_dir():
            targets.extend(sorted(f for f in p.rglob("*") if f.is_file()))
        else:
            targets.append(p)
    results = [scan_file(f) for f in targets]
    print(json.dumps(results if len(results) > 1 else results[0], indent=2))


if __name__ == "__main__":
    main()
