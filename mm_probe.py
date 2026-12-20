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
        print(f"\n--- Data Preview @ 0x{data_offset:X} ({preview_bytes}B) ---")
        chunk = raw[data_offset : data_offset + preview_bytes]
        print("".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in chunk))
    else:
        print("Header Type: STANDARD (legacy fixed-width header)")
        print("\n--- First 512 bytes ---")
        chunk = raw[:preview_bytes]
        print("".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in chunk))


def _parse_extended_dat_header(raw: bytes) -> tuple[list[dict], int]:
    xml_start = raw.find(b"<?xml", 42, 4096)
    null_pos = raw.find(b"\x00", xml_start)
    xml_end = null_pos if null_pos != -1 else 4096
    data_offset = math.ceil(xml_end / 4096) * 4096

    xml_text = raw[xml_start:xml_end].decode("utf-8", errors="replace").strip()
    root = ET.fromstring(xml_text)

    fields = []
    for elem in root.iter():
        if elem.tag.split("}")[-1].lower() != "field":
            continue
        attrib = {k.lower(): v for k, v in elem.attrib.items()}
        for child in elem:
            ctag = child.tag.split("}")[-1].lower()
            if child.text and ctag not in attrib:
                attrib[ctag] = child.text.strip()

        name = attrib.get("name") or attrib.get("id")
        ftype = (attrib.get("type") or "C").upper()
        width_str = attrib.get("width") or attrib.get("size") or attrib.get("length")
        decimals = int(attrib.get("decimals", "0") or 0)
        if not name:
            continue
        width = BINARY_FIELD_MAP[ftype][1] if ftype in BINARY_FIELD_MAP else (int(width_str) if width_str else 10)
        fields.append({"name": name, "type": ftype, "width": width, "decimals": decimals})

    return fields, data_offset


def _parse_standard_dat_header(raw: bytes) -> tuple[list[dict], int]:
    fields = []
    pos, lines_read = 0, 0
    field_re = re.compile(r"^([A-Za-z0-9_\-\.\$]+)\s+([CNRFSLB])\s+(\d+)(?:\s+(\d+))?\s*$", re.IGNORECASE)

    while pos < len(raw) and lines_read < 500:
        nl = raw.find(b"\n", pos)
        if nl == -1:
            break
        line_bytes = raw[pos : nl + 1]
        line_str = line_bytes.decode("ascii", errors="replace").strip()
        pos = nl + 1
        lines_read += 1

        m = field_re.match(line_str)
        if m:
            name, ftype, width, dec = m.group(1), m.group(2).upper(), int(m.group(3)), int(m.group(4) or 0)
            if ftype in BINARY_FIELD_MAP:
                width = BINARY_FIELD_MAP[ftype][1]
            fields.append({"name": name, "type": ftype, "width": width, "decimals": dec})
        elif fields:
            if line_str == "" or line_str.startswith("\x1a"):
                break
            pos -= len(line_bytes)
            break

    return fields, pos


def _decode_record_typed(rec: bytes, fields: list[dict]) -> list:
    row = []
    cursor = 0
    for f in fields:
        w, ftype = f["width"], f["type"]
        chunk = rec[cursor : cursor + w]
        cursor += w
        if len(chunk) < w:
            row.append(None)
            continue

        if ftype in BINARY_FIELD_MAP:
            val = struct.unpack(BINARY_FIELD_MAP[ftype][0], chunk)[0]
            if isinstance(val, float) and (not math.isfinite(val) or abs(val) >= 1e30):
                row.append(math.nan)
            else:
                row.append(val)
        elif ftype in ("N", "NUM", "NUMERIC"):
            s = chunk.decode("ascii", errors="replace").strip(" \x00")
            try:
                row.append(float(s) if s else math.nan)
            except ValueError:
                row.append(math.nan)
        else:
            row.append(chunk.decode("utf-8", errors="replace").strip(" \x00"))
    return row


def load_dat_dataframe(path: Path, limit: int | None = None, record_sep: str = "auto"):
    import pandas as pd

    raw = path.read_bytes()
    is_extended = len(raw) >= 4096 and b"<?xml" in raw[42:4096]
    fields, data_offset = _parse_extended_dat_header(raw) if is_extended else _parse_standard_dat_header(raw)
    hdr_kind = "Extended (4096B XML)" if is_extended else "Standard (legacy text)"

    if not fields:
        raise ValueError(f"Could not parse field definitions from {path.name} ({hdr_kind}). Run `parse-dat` first.")

    rec_width = sum(f["width"] for f in fields)
    sep_len = 0
    if record_sep == "auto":
        probe = data_offset + rec_width
        if raw[probe : probe + 2] == b"\r\n":
            sep_len = 2
        elif raw[probe : probe + 1] == b"\n":
            sep_len = 1
    elif record_sep == "crlf":
        sep_len = 2
    elif record_sep == "lf":
        sep_len = 1

    stride = rec_width + sep_len
    print(f"=== LOAD DAT: {path.name} | {hdr_kind} | {len(fields)} fields | stride={stride}B ===")

    rows = []
    pos = data_offset
    while pos + rec_width <= len(raw):
        if raw[pos : pos + 1] == b"\x1a":
            break
        rows.append(_decode_record_typed(raw[pos : pos + rec_width], fields))
        pos += stride
        if limit is not None and len(rows) >= limit:
            break

    df = pd.DataFrame(rows, columns=[f["name"] for f in fields])
    print(f"  Loaded {len(df):,} row(s) x {len(df.columns)} column(s)")
    return df


def export_dat(
    path: Path,
    out_path: Path,
    mode: str = "auto",
    xyz_cols: tuple[str, str, str] | None = None,
    size_cols: tuple[str, str, str] = ("_EAST", "_NORTH", "_RL"),
    join_col: str = "JOIN",
    closed: bool = False,
    numeric_only: bool = False,
    limit: int | None = None,
    record_sep: str = "auto",
) -> None:
    from geo_export import export_block_model, export_strings, export_table_or_points

    df = load_dat_dataframe(path, limit=limit, record_sep=record_sep)
    ext = out_path.suffix.lower()

    # Auto-detect mode if not explicitly set
    if mode == "auto":
        if ext in (".vtu", ".vtr", ".zarr") or all(c in df.columns for c in size_cols):
            mode = "block-model" if ext not in (".csv", ".parquet") else "table"
        elif path.suffix.lower() == ".str" and join_col in df.columns and ext in (".geoh5", ".vtp", ".vtk"):
            mode = "strings"
        else:
            mode = "table"

    xyz = xyz_cols or ("EAST", "NORTH", "RL")
    if mode == "block-model":
        export_block_model(df, out_path, xyz_cols=xyz, size_cols=size_cols, name=path.stem, numeric_only=numeric_only)
    elif mode == "strings":
        export_strings(df, out_path, xyz_cols=xyz, join_col=join_col, name=path.stem, numeric_only=numeric_only, closed=closed)
    else:
        export_table_or_points(
            df,
            out_path,
            xyz_cols=xyz if ext not in (".csv", ".parquet") else None,
            name=path.stem,
            numeric_only=numeric_only,
        )
    print(f"  Exported ({mode}) -> {out_path}")


# ---------------------------------------------------------------------------
# 3. Micromine .GRD Parser & geo_export Integration
# ---------------------------------------------------------------------------

def _infer_grd_dims(hdr: bytes, n_cells: int) -> tuple[int | None, int | None]:
    for off in range(0, GRD_HEADER_SIZE - 7, 4):
        a, b = struct.unpack_from("<ii", hdr, off)
        if a > 1 and b > 1 and a * b == n_cells:
            return a, b
    return None, None


def parse_grd(path: Path) -> None:
    raw = path.read_bytes()
    if len(raw) <= GRD_HEADER_SIZE:
        raise ValueError(f"File too small for a Micromine .GRD ({len(raw)} <= 592 bytes).")

    hdr, body = raw[:GRD_HEADER_SIZE], raw[GRD_HEADER_SIZE:]
    n_cells = len(body) // 8
    print(f"=== PARSE GRD: {path.name} ({len(raw):,} bytes) ===")
    print(f"Header: {GRD_HEADER_SIZE}B | Body: {len(body):,}B -> {n_cells:,} float64 cells (rem: {len(body) % 8}B)")

    inf_cols, inf_rows = _infer_grd_dims(hdr, n_cells)
    if inf_cols and inf_rows:
        print(f"Inferred dims: {inf_cols} cols x {inf_rows} rows")

    print("\nHeader candidate int32 values (1 < v < 100,000):")
    for off in range(0, GRD_HEADER_SIZE - 3, 4):
        v = struct.unpack_from("<i", hdr, off)[0]
        if 1 < v < 100000:
            print(f"  +0x{off:03X} ({off:3d}): int32 = {v}")

    print("\nHeader candidate float64 values (finite, non-zero):")
    shown = 0
    for off in range(0, GRD_HEADER_SIZE - 7, 8):
        v = struct.unpack_from("<d", hdr, off)[0]
        if math.isfinite(v) and 1e-6 < abs(v) < 1e12:
            print(f"  +0x{off:03X} ({off:3d}): float64 = {v:.6f}")
            shown += 1
            if shown >= 20:
                print("  ... (truncated)")
                break

    vals = struct.unpack_from(f"<{n_cells}d", body, 0)
    valid = [v for v in vals if math.isfinite(v) and v != GRD_NODATA]
    nodata_cnt = sum(1 for v in vals if v == GRD_NODATA)
    print(f"\nGrid Body Stats: valid={len(valid):,}, nodata(-1e8)={nodata_cnt:,}")
    if valid:
        print(f"  Z range: [{min(valid):.4f}, {max(valid):.4f}]")


def export_grd(
    path: Path,
    out_path: Path,
    ncols: int | None = None,
    nrows: int | None = None,
    x0: float = 0.0,
    y0: float = 0.0,
    dx: float = 1.0,
    dy: float | None = None,
    bottom_up: bool = False,
    crs: str | None = None,
) -> None:
    raw = path.read_bytes()
    if len(raw) <= GRD_HEADER_SIZE:
        raise ValueError(f"File too small for a Micromine .GRD ({len(raw)} <= 592 bytes).")

    hdr, body = raw[:GRD_HEADER_SIZE], raw[GRD_HEADER_SIZE:]
    n_cells = len(body) // 8
    cell_dy = dy if dy is not None else dx

    if ncols is None or nrows is None:
        inf_cols, inf_rows = _infer_grd_dims(hdr, n_cells)
        ncols = ncols or inf_cols
        nrows = nrows or inf_rows
    if not ncols or not nrows or (ncols * nrows != n_cells):
        raise ValueError(f"Cannot match dims to {n_cells:,} cells. Run `parse-grd` and pass --ncols/--nrows.")

    ext = out_path.suffix.lower()
    if ext == ".asc":
        vals = struct.unpack_from(f"<{n_cells}d", body, 0)
        nodata_out = -9999.0
        row_indices = range(nrows - 1, -1, -1) if bottom_up else range(nrows)
        with out_path.open("w", encoding="utf-8") as f:
            f.write(f"ncols         {ncols}\nnrows         {nrows}\nxllcorner     {x0}\nyllcorner     {y0}\ncellsize      {dx}\nNODATA_value  {nodata_out:g}\n")
            for r in row_indices:
                row_slice = vals[r * ncols : (r + 1) * ncols]
                f.write(" ".join(f"{nodata_out:g}" if (not math.isfinite(z) or z == GRD_NODATA) else f"{z:.6g}" for z in row_slice) + "\n")
        print(f"Exported Esri ASCII Grid ({ncols}x{nrows}) -> {out_path}")
        return

    import numpy as np
    from geo_export import export_grid

    arr = np.frombuffer(body, dtype="<f8", count=n_cells).reshape(nrows, ncols).copy()
    arr[arr == GRD_NODATA] = np.nan
    if not bottom_up:
        # Micromine .GRD is stored top-to-bottom; flip so row 0 corresponds to y0 (south)
        arr = np.flipud(arr)

    export_grid(arr, x0, y0, dx, cell_dy, out_path, name=path.stem, crs=crs)
    print(f"Exported .GRD ({ncols}x{nrows}) -> {out_path}")


# ---------------------------------------------------------------------------
# 4. .TRIDB SQLite Dumper, Zlib Carving, Coordinate & Index Hunting
# ---------------------------------------------------------------------------

def dump_tridb(path: Path, out_blobs: Path | None = None) -> None:
    print(f"=== DUMP TRIDB: {path.name} ===")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        cur = conn.cursor()
        tables = cur.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND sql IS NOT NULL ORDER BY name").fetchall()
        for name, ddl in tables:
            cnt = cur.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
            print(f"\n[TABLE] {name} ({cnt:,} rows)\n  {ddl}")
            if out_blobs is not None and cnt > 0:
                cols = [r[1] for r in cur.execute(f'PRAGMA table_info("{name}")').fetchall()]
                carved = 0
                for row in cur.execute(f'SELECT rowid, * FROM "{name}"').fetchall():
                    rowid = row[0]
                    for col_name, val in zip(cols, row[1:]):
                        if isinstance(val, (bytes, bytearray)) and len(val) > 0:
                            out_blobs.mkdir(parents=True, exist_ok=True)
                            (out_blobs / f"{name}_row{rowid}_{col_name}.bin").write_bytes(val)
                            carved += 1
                if carved:
                    print(f"  -> Carved {carved} BLOB(s) into {out_blobs}/")
    finally:
        conn.close()


def carve_zlib(path: Path, out_dir: Path, min_size: int = 32) -> None:
    raw = path.read_bytes()
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"=== CARVE ZLIB: {path.name} -> {out_dir} ===")
    pos, carved = 0, 0
    while pos < len(raw) - 2:
        next_hits = [h for h in (raw.find(h, pos) for h in ZLIB_HEADERS) if h != -1]
        if not next_hits:
            break
        off = min(next_hits)
        try:
            dobj = zlib.decompressobj()
            decomp = dobj.decompress(raw[off:]) + dobj.flush()
            consumed = (len(raw) - off) - len(dobj.unused_data)
            if len(decomp) >= min_size and consumed > 2:
                carved += 1
                (out_dir / f"zlib_0x{off:08X}.bin").write_bytes(decomp)
                preview = "".join(chr(b) if 32 <= b < 127 else "." for b in decomp[:60])
                print(f"  [#{carved:03d}] 0x{off:08X} | {consumed:,}B -> {len(decomp):,}B | {preview}")
                pos = off + consumed
                continue
        except zlib.error:
            pass
        pos = off + 1
    print(f"Done. Carved {carved} valid zlib stream(s).")


def _scan_buffer_for_float(raw: bytes, target: float, tol: float, aligned: bool = True):
    hits = []
    try:
        import numpy as np
        use_np = True
    except ImportError:
        use_np = False

    for dtype, fmt, np_dt, step in [("float64", "<d", "<f8", 8), ("float32", "<f", "<f4", 4)]:
        if len(raw) < step:
            continue
        if use_np:
            for phase in ([0] if aligned else range(step)):
                trimmed_len = ((len(raw) - phase) // step) * step
                if trimmed_len <= 0:
                    continue
                arr = np.frombuffer(raw, dtype=np_dt, count=trimmed_len // step, offset=phase)
                mask = np.isfinite(arr) & (np.abs(arr - target) <= tol)
                for idx in np.flatnonzero(mask)[:5]:
                    off = phase + int(idx) * step
                    neighbors = tuple(float(x) for x in arr[int(idx) : min(len(arr), int(idx) + 3)])
                    hits.append((dtype, off, float(arr[int(idx)]), neighbors))
        else:
            stride = step if aligned else 1
            for off in range(0, len(raw) - step + 1, stride):
                val = struct.unpack_from(fmt, raw, off)[0]
                if math.isfinite(val) and abs(val - target) <= tol:
                    neighbors = [struct.unpack_from(fmt, raw, off + k * step)[0] for k in range(3) if off + (k + 1) * step <= len(raw)]
                    hits.append((dtype, off, val, tuple(neighbors)))
                    if len(hits) >= 10:
                        break
    return hits


def hunt_coords(path: Path, target: float, tol: float = 0.05) -> None:
    hits = _scan_buffer_for_float(path.read_bytes(), target, tol, aligned=False)
    print(f"=== COORD HUNT: {path.name} | target={target} (tol={tol}) ===")
    for dtype, off, _, nb in hits[:20]:
        print(f"  {dtype:7s} @ 0x{off:08X} ({off}) -> [{', '.join(f'{x:.4f}' for x in nb)}]")
    if not hits:
        print("  No matches found.")


def hunt_dir(dir_path: Path, target: float, tol: float = 0.05, unaligned: bool = False) -> None:
    files = sorted(p for p in dir_path.rglob("*") if p.is_file())
    print(f"=== BATCH COORD HUNT: {dir_path} ({len(files)} files) | target={target} tol={tol} ===")
    matched = 0
    for f in files:
        hits = _scan_buffer_for_float(f.read_bytes(), target, tol, aligned=not unaligned)
        if not hits:
            continue
        matched += 1
        print(f"\n[MATCH] {f.relative_to(dir_path)} — {len(hits)} hit(s)")
        for dtype, off, _, nb in hits[:6]:
            print(f"  {dtype:7s} @ 0x{off:08X} -> [{', '.join(f'{x:.4f}' for x in nb)}]")
    print(f"\nDone. Matched {matched} / {len(files)} file(s).")


def _read_xyz_points(raw: bytes, offset: int, dtype: str = "float64", count: int | None = None, stride: int | None = None, big_endian: bool = False):
    itemsize = 8 if dtype == "float64" else 4
    fmt_char = "d" if dtype == "float64" else "f"
    triplet_size = 3 * itemsize
    step = stride if stride is not None else triplet_size
    unpack = struct.Struct(f"{'>' if big_endian else '<'}3{fmt_char}").unpack_from
    pts, skipped, pos = [], 0, offset
    while pos + triplet_size <= len(raw):
        x, y, z = unpack(raw, pos)
        if math.isfinite(x) and math.isfinite(y) and math.isfinite(z):
            pts.append((x, y, z))
        else:
            skipped += 1
        pos += step
        if count is not None and (len(pts) + skipped) >= count:
            break
    return pts, skipped


def raw_to_ply(path: Path, out_ply: Path, offset: int = 0, dtype: str = "float64", count: int | None = None, stride: int | None = None, big_endian: bool = False) -> None:
    pts, skipped = _read_xyz_points(path.read_bytes(), offset, dtype, count, stride, big_endian)
    if not pts:
        print("No finite XYZ points found.")
        return
    xs, ys, zs = zip(*pts)
    ply_type = "double" if dtype == "float64" else "float"
    with out_ply.open("w", encoding="utf-8") as f:
        f.write(f"ply\nformat ascii 1.0\nelement vertex {len(pts)}\nproperty {ply_type} x\nproperty {ply_type} y\nproperty {ply_type} z\nend_header\n")
        for x, y, z in pts:
            f.write(f"{x} {y} {z}\n")
    print(f"Wrote {len(pts):,} pts to {out_ply} (skipped {skipped:,}) | X[{min(xs):.2f},{max(xs):.2f}] Y[{min(ys):.2f},{max(ys):.2f}] Z[{min(zs):.2f},{max(zs):.2f}]")


def index_hunt(
    path: Path,
    num_verts: int,
    min_tris: int = 50,
    dtype: str = "uint32",
    big_endian: bool = False,
    out_mesh: Path | None = None,
    vert_file: Path | None = None,
    vert_offset: int | None = None,
    vert_dtype: str = "float64",
    vert_stride: int | None = None,
) -> None:
    raw = path.read_bytes()
    unpack = struct.Struct(f"{'>' if big_endian else '<'}3{'I' if dtype == 'uint32' else 'i'}").unpack_from
    candidates = []
    for phase in (0, 4, 8):
        run_start, run_count, min_idx, max_idx = None, 0, num_verts, -1
        for pos in range(phase, len(raw) - 11, 12):
            a, b, c = unpack(raw, pos)
            if 0 <= a < num_verts and 0 <= b < num_verts and 0 <= c < num_verts and a != b and b != c and a != c:
                if run_start is None:
                    run_start, run_count, min_idx, max_idx = pos, 0, num_verts, -1
                run_count += 1
                min_idx, max_idx = min(min_idx, a, b, c), max(max_idx, a, b, c)
            else:
                if run_start is not None and run_count >= min_tris:
                    candidates.append((run_start, run_count, min_idx, max_idx))
                run_start = None
        if run_start is not None and run_count >= min_tris:
            candidates.append((run_start, run_count, min_idx, max_idx))

    candidates.sort(key=lambda x: x[1], reverse=True)
    for i, (off, n_tris, lo, hi) in enumerate(candidates[:15], 1):
        print(f"  [#{i:02d}] 0x{off:08X} | {n_tris:,} tris | idx [{lo:,}..{hi:,}] ({((hi - lo + 1) / num_verts) * 100:.1f}%)")

    if out_mesh is not None and candidates and vert_offset is not None:
        v_path = vert_file or path
        verts, _ = _read_xyz_points(v_path.read_bytes(), vert_offset, vert_dtype, num_verts, vert_stride, big_endian)
        best_off, best_tris, _, _ = candidates[0]
        tris = [unpack(raw, best_off + t * 12) for t in range(best_tris)]

        if out_mesh.suffix.lower() == ".obj":
            with out_mesh.open("w", encoding="utf-8") as f:
                for x, y, z in verts:
                    f.write(f"v {x} {y} {z}\n")
                for a, b, c in tris:
                    f.write(f"f {a + 1} {b + 1} {c + 1}\n")
        else:
            from geo_export import export_mesh
            export_mesh(verts, tris, out_mesh, name=path.stem)
        print(f"Exported {out_mesh} ({len(verts):,} verts, {best_tris:,} tris)")


# ---------------------------------------------------------------------------
# 5. CLI Entrypoint
# ---------------------------------------------------------------------------

def main() -> None:
    p = argparse.ArgumentParser(description="Micromine binary format reverse-engineering toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("triage").add_argument("file", type=Path)

    p_bt = sub.add_parser("batch-triage")
    p_bt.add_argument("--input", type=Path, default=Path("micromine_samples"))
    p_bt.add_argument("--report", type=Path, default=Path("mm_triage_report.md"))

    p_dat = sub.add_parser("parse-dat")
    p_dat.add_argument("file", type=Path)
    p_dat.add_argument("--preview", type=int, default=512)

    p_ed = sub.add_parser("export-dat", help="Parse .DAT/.STR -> .geoh5, .zarr, .vtu/.vtr/.vtp, .parquet, .csv")
    p_ed.add_argument("file", type=Path)
    p_ed.add_argument("out", type=Path)
    p_ed.add_argument("--mode", choices=["auto", "table", "block-model", "strings"], default="auto")
    p_ed.add_argument("--xyz", nargs=3, metavar=("X", "Y", "Z"), default=None)
    p_ed.add_argument("--size-cols", nargs=3, metavar=("DX", "DY", "DZ"), default=("_EAST", "_NORTH", "_RL"))
    p_ed.add_argument("--join-col", default="JOIN")
    p_ed.add_argument("--closed", action="store_true")
    p_ed.add_argument("--numeric-only", action="store_true")
    p_ed.add_argument("--limit", type=int, default=None)
    p_ed.add_argument("--sep", choices=["auto", "crlf", "lf", "none"], default="auto")

    sub.add_parser("parse-grd").add_argument("file", type=Path)

    p_eg = sub.add_parser("export-grd", help="Export .GRD -> .geoh5, .zarr, .vti, .csv, or .asc")
    p_eg.add_argument("file", type=Path)
    p_eg.add_argument("out", type=Path)
    p_eg.add_argument("--ncols", type=int, default=None)
    p_eg.add_argument("--nrows", type=int, default=None)
    p_eg.add_argument("--x0", type=float, default=0.0)
    p_eg.add_argument("--y0", type=float, default=0.0)
    p_eg.add_argument("--dx", type=float, default=1.0)
    p_eg.add_argument("--dy", type=float, default=None)
    p_eg.add_argument("--bottom-up", action="store_true")
    p_eg.add_argument("--crs", type=str, default=None)

    p_tri = sub.add_parser("dump-tridb")
    p_tri.add_argument("file", type=Path)
    p_tri.add_argument("--out-blobs", type=Path, default=None)

    p_str = sub.add_parser("strings")
    p_str.add_argument("file", type=Path)
    p_str.add_argument("--min", type=int, default=5)

    p_diff = sub.add_parser("diff")
    p_diff.add_argument("file_a", type=Path)
    p_diff.add_argument("file_b", type=Path)

    p_z = sub.add_parser("carve-zlib")
    p_z.add_argument("file", type=Path)
    p_z.add_argument("--out", type=Path, default=Path("carved_zlib"))
    p_z.add_argument("--min-size", type=int, default=32)

    p_h = sub.add_parser("hunt")
    p_h.add_argument("file", type=Path)
    p_h.add_argument("value", type=float)
    p_h.add_argument("--tol", type=float, default=0.05)

    p_hd = sub.add_parser("hunt-dir")
    p_hd.add_argument("dir", type=Path)
    p_hd.add_argument("value", type=float)
    p_hd.add_argument("--tol", type=float, default=0.05)
    p_hd.add_argument("--unaligned", action="store_true")

    p_ply = sub.add_parser("raw-to-ply")
    p_ply.add_argument("file", type=Path)
    p_ply.add_argument("out", type=Path)
    p_ply.add_argument("--offset", type=lambda x: int(x, 0), default=0)
    p_ply.add_argument("--dtype", choices=["float64", "float32"], default="float64")
    p_ply.add_argument("--count", type=int, default=None)
    p_ply.add_argument("--stride", type=int, default=None)
    p_ply.add_argument("--big-endian", action="store_true")

    p_idx = sub.add_parser("index-hunt")
    p_idx.add_argument("file", type=Path)
    p_idx.add_argument("num_verts", type=int)
    p_idx.add_argument("--min-tris", type=int, default=50)
    p_idx.add_argument("--dtype", choices=["uint32", "int32"], default="uint32")
    p_idx.add_argument("--big-endian", action="store_true")
    p_idx.add_argument("--out", type=Path, default=None)
    p_idx.add_argument("--vert-file", type=Path, default=None)
    p_idx.add_argument("--vert-offset", type=lambda x: int(x, 0), default=None)
    p_idx.add_argument("--vert-dtype", choices=["float64", "float32"], default="float64")
    p_idx.add_argument("--vert-stride", type=int, default=None)

    a = p.parse_args()
    if a.cmd == "triage": triage(a.file)
    elif a.cmd == "batch-triage": batch_triage(a.input, a.report)
    elif a.cmd == "parse-dat": parse_dat(a.file, a.preview)
    elif a.cmd == "export-dat":
        export_dat(
            a.file, a.out, a.mode,
            tuple(a.xyz) if a.xyz else None,
            tuple(a.size_cols), a.join_col, a.closed, a.numeric_only, a.limit, a.sep,
        )
    elif a.cmd == "parse-grd": parse_grd(a.file)
    elif a.cmd == "export-grd":
        export_grd(a.file, a.out, a.ncols, a.nrows, a.x0, a.y0, a.dx, a.dy, a.bottom_up, a.crs)
    elif a.cmd == "dump-tridb": dump_tridb(a.file, a.out_blobs)
    elif a.cmd == "strings": dump_strings(a.file, a.min)
    elif a.cmd == "diff": diff_files(a.file_a, a.file_b)
    elif a.cmd == "carve-zlib": carve_zlib(a.file, a.out, a.min_size)
    elif a.cmd == "hunt": hunt_coords(a.file, a.value, a.tol)
    elif a.cmd == "hunt-dir": hunt_dir(a.dir, a.value, a.tol, a.unaligned)
    elif a.cmd == "raw-to-ply": raw_to_ply(a.file, a.out, a.offset, a.dtype, a.count, a.stride, a.big_endian)
    elif a.cmd == "index-hunt":
        index_hunt(
            a.file, a.num_verts, a.min_tris, a.dtype, a.big_endian,
            a.out, a.vert_file, a.vert_offset, a.vert_dtype, a.vert_stride,
        )


if __name__ == "__main__":
    main()