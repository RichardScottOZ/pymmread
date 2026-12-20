#!/usr/bin/env python3
"""
mm_probe.py — All-in-one reverse-engineering toolkit for legacy Micromine data formats.
Pairs with geo_export.py for extension-dispatched exports (.geoh5, .zarr, .vti/.vtp/.vtr/.vtu, .parquet, .csv).

Subcommands:
  triage        Magic bytes, Micromine headers, embedded containers, entropy, preview
  batch-triage  Unpack .zip archives, locate Micromine files, and write a Markdown report
  parse-dat     Inspect Micromine .DAT/.STR/.SVY Standard or Extended (4096B XML) headers
  export-dat    Parse .DAT/.STR records -> .parquet, .csv, .geoh5, .vtp, .vtr, .vtu, or .zarr
  parse-grd     Inspect 592-byte .GRD header and float64 grid stats (nodata = -1e8)
  export-grd    Export .GRD surface -> .geoh5, .zarr, .vti, .csv, or Esri .asc
  dump-tridb    Inspect .TRIDB SQLite schema and optionally carve wireframe BLOBs to disk
  strings       Extract ASCII and UTF-16LE strings
  diff          Byte-level diff of two witness files
  carve-zlib    Carve and decompress embedded zlib streams (e.g., inside carved .tridb BLOBs)
  hunt          Search a single file for a known float64/float32 coordinate
  hunt-dir      Batch-scan a directory of carved BLOBs/blocks for a coordinate
  raw-to-ply    Dump packed float64/float32 XYZ triplets from a byte offset to .ply
  index-hunt    Scan for triangle index buffers (int32/uint32) -> .geoh5, .vtp, .ply, or .obj
"""

import argparse
import csv
import math
import re
import sqlite3
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter
from pathlib import Path

TARGET_EXTS = {
    ".dat", ".str", ".svy", ".tridb", ".tdb",
    ".grd", ".bdb", ".rdf", ".mmrdf", ".mmstruct", ".dhdb",
}

MAGIC_SIGNATURES = {
    b"SQLite format 3\x00": "SQLite 3 database (.tridb / modern DB)",
    b"\x00\x01\x00\x00Standard Jet DB": "MS Access Jet DB (.bdb)",
    b"\x00\x01\x00\x00Standard ACE DB": "MS Access ACE DB (.bdb)",
    b"PK\x03\x04": "ZIP archive",
    b"\x1f\x8b\x08": "GZIP stream",
}

BINARY_FIELD_MAP = {
    "R": ("<d", 8), "REAL": ("<d", 8), "DOUBLE": ("<d", 8),
    "F": ("<f", 4), "FLOAT": ("<f", 4),
    "L": ("<i", 4), "LONG": ("<i", 4), "INT": ("<i", 4), "INT32": ("<i", 4),
    "S": ("<h", 2), "SHORT": ("<h", 2), "INT16": ("<h", 2),
    "B": ("<B", 1), "BYTE": ("<B", 1), "UINT8": ("<B", 1),
}

ZLIB_HEADERS = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")
GRD_HEADER_SIZE = 592
GRD_NODATA = -100000000.0


# ---------------------------------------------------------------------------
# 1. Triage, Batch Triage, Strings & Diff
# ---------------------------------------------------------------------------

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_micromine_magic(raw: bytes, ext: str) -> str:
    hits = [desc for sig, desc in MAGIC_SIGNATURES.items() if raw.startswith(sig)]
    if len(raw) >= 4096 and b"<?xml" in raw[42:512]:
        hits.append("Micromine Extended .DAT/.STR (4096B XML header)")
    elif ext == ".grd" and len(raw) > GRD_HEADER_SIZE and (len(raw) - GRD_HEADER_SIZE) % 8 == 0:
        n_cells = (len(raw) - GRD_HEADER_SIZE) // 8
        hits.append(f"Micromine .GRD candidate (592B hdr + {n_cells:,} float64 cells)")
    return ", ".join(hits) if hits else f"Unknown (first 16B: {raw[:16].hex(' ')})"


def triage_text(path: Path, block_size: int = 4096) -> str:
    raw = path.read_bytes()
    size = len(raw)
    ext = path.suffix.lower()
    lines = [f"=== TRIAGE: {path.name} ({size:,} bytes) ==="]
    lines.append("Magic: " + detect_micromine_magic(raw, ext))

    for sig, desc in [
        (b"SQLite format 3", "SQLite"),
        (b"<?xml", "XML"),
        (b"PK\x03\x04", "ZIP"),
        (b"\x78\x9c", "zlib-default"),
        (b"\x78\xda", "zlib-best"),
    ]:
        offsets = [m.start() for m in re.finditer(re.escape(sig), raw)]
        if offsets:
            lines.append(f"  Embedded {desc}: {len(offsets)} hit(s), first 5 offsets = {offsets[:5]}")

    entropies = [shannon_entropy(raw[i : i + block_size]) for i in range(0, size, block_size)] or [0.0]
    high = sum(1 for e in entropies if e >= 7.5)
    mid = sum(1 for e in entropies if 3.5 <= e < 7.5)
    low = sum(1 for e in entropies if e < 3.5)
    lines.append(
        f"Entropy ({block_size}B blocks): min={min(entropies):.2f}, max={max(entropies):.2f} "
        f"| high(>7.5)={high}, mid={mid}, low(<3.5)={low}"
    )

    lines.append("\nFirst 256 bytes (printable preview):")
    preview = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in raw[:256])
    lines.append(preview)
    return "\n".join(lines)


def triage(path: Path, block_size: int = 4096) -> None:
    print(triage_text(path, block_size))


def _safe_extract(zip_path: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            target = (dest_dir / member.filename).resolve()
            if not str(target).startswith(str(dest_root)):
                print(f"  [WARN] Skipping unsafe path in {zip_path.name}: {member.filename}")
                continue
            zf.extract(member, dest_dir)


def batch_triage(input_dir: Path, report_path: Path) -> None:
    extract_root = input_dir / "_unpacked"
    for zp in sorted(input_dir.rglob("*.zip")):
        if extract_root.resolve() in zp.resolve().parents:
            continue
        out_dir = extract_root / zp.stem
        if not (out_dir.exists() and any(out_dir.iterdir())):
            try:
                print(f"  [UNZIP] {zp.name} -> {out_dir}")
                _safe_extract(zp, out_dir)
            except zipfile.BadZipFile:
                print(f"  [ERR] Corrupt zip: {zp.name}")

    files = sorted(p for p in input_dir.rglob("*") if p.is_file() and p.suffix.lower() in TARGET_EXTS)
    print(f"\nFound {len(files)} Micromine file(s) to triage.")

    rows, details = [], []
    for f in files:
        rel = f.relative_to(input_dir)
        size_kb = f.stat().st_size / 1024
        try:
            out, ok = triage_text(f), True
        except Exception as e:
            out, ok = f"ERROR: {e}", False

        magic = next((l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("Magic:")), "—") if ok else "ERROR"
        entropy = next((l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("Entropy")), "—") if ok else "—"
        rows.append((str(rel), f.suffix.lower(), f"{size_kb:,.1f} KB", magic, entropy))
        details.append((str(rel), out))
        print(f"  [{'OK' if ok else 'ERR'}] {rel} ({size_kb:,.1f} KB)")

    with report_path.open("w", encoding="utf-8") as md:
        md.write("# Micromine Sample Triage Report\n\n")
        md.write(f"Scanned `{input_dir}` — **{len(files)}** target file(s) found.\n\n")
        md.write("## Summary\n\n| File | Ext | Size | Magic | Entropy |\n| :--- | :--- | ---: | :--- | :--- |\n")
        for rel, ext, size_str, magic, entropy in rows:
            md.write(f"| `{rel}` | `{ext}` | {size_str} | {magic} | {entropy} |\n")
        md.write("\n---\n\n## Detailed `mm_probe.py` Output\n\n")
        for rel, out in details:
            md.write(f"### `{rel}`\n\n```text\n{out}\n```\n\n")
    print(f"\nReport written to {report_path}")


def dump_strings(path: Path, min_len: int = 5, limit: int = 60) -> None:
    raw = path.read_bytes()
    ascii_hits = re.findall(rb"[ -~]{" + str(min_len).encode() + rb",}", raw)
    utf16_hits = re.findall(rb"(?:[ -~]\x00){" + str(min_len).encode() + rb",}", raw)
    print(f"=== STRINGS ({len(ascii_hits)} ASCII, {len(utf16_hits)} UTF-16LE) ===")
    for s in ascii_hits[:limit]:
        print("  [A]", s.decode("ascii", errors="ignore"))
    for s in utf16_hits[: max(0, limit // 2)]:
        print("  [U]", s.decode("utf-16le", errors="ignore"))


def diff_files(path_a: Path, path_b: Path, max_diffs: int = 40) -> None:
    a, b = path_a.read_bytes(), path_b.read_bytes()
    print(f"=== DIFF: {path_a.name} ({len(a)}B) vs {path_b.name} ({len(b)}B) ===")
    shown = 0
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            print(f"  0x{i:08X}: {a[i]:02X} -> {b[i]:02X}")
            shown += 1
            if shown >= max_diffs:
                print("  ... (truncated)")
                break


# ---------------------------------------------------------------------------
# 2. Micromine .DAT / .STR Parsers & geo_export Integration
# ---------------------------------------------------------------------------

def parse_dat(path: Path, preview_bytes: int = 512) -> None:
    raw = path.read_bytes()
    print(f"=== PARSE DAT: {path.name} ({len(raw):,} bytes) ===")
    magic_42 = raw[:42].decode("ascii", errors="replace").strip("\x00 ")
    print(f"First 42 bytes (magic): {magic_42!r}")

    xml_start = raw.find(b"<?xml", 42, 4096)
    if xml_start != -1:
        null_pos = raw.find(b"\x00", xml_start)
        xml_end = null_pos if null_pos != -1 else 4096
        header_pages = math.ceil(xml_end / 4096)
        data_offset = header_pages * 4096
        xml_text = raw[xml_start:xml_end].decode("utf-8", errors="replace")
        print(f"Header Type: EXTENDED ({header_pages} page(s) = {data_offset:,} bytes)")
        print("\n--- XML Header ---")
        print(xml_text[:4000] + ("\n... (truncated)" if len(xml_text) > 4000 else ""))
        print(f"\n--- Data Preview @ 0