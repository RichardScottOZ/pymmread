"""Clean-room binary & structured readers for Micromine data formats.

Supported formats (read-only):
  - .TRIDB : Modern SQLite 3 triangulation DB (v4 0x00040000 & v5 0x00050000 TLV Geometry BLOBs)
  - .TDB   : Legacy MS Access Jet 3 (2 KB) & Jet 4 (4 KB) triangulation DB (LVAL Geometry BLOBs)
  - .GRD   : 592-byte float64 header + row-major (ny, nx) float64 surface grid (nodata = -1e8)
  - .DAT / .STR / .SVY : Standard fixed-column ASCII & Extended 4096B XML header + |LongName + binary/ASCII records
  - .DHDB  : Modern SQLite 3 & Legacy Jet 3/4 drillhole databases (HoleInfo + 3D HoleTraces)
  - .PEX / .PEL : Plot Editor XML (<PlotEditorDocument>) & legacy ASCII (Version 1001 PE)
"""

from __future__ import annotations

import math
import sqlite3
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

EXTENDED_DAT_MAGIC = b"THIS IS MICROMINE EXTENDED DATA FILE!"
SQLITE_MAGIC = b"SQLite format 3\x00"
JET_MAGIC = b"\x00\x01\x00\x00Standard Jet DB"
ACE_MAGIC = b"\x00\x01\x00\x00Standard ACE DB"

GRD_HEADER_SIZE = 592
GRD_NODATA = -100000000.0

BINARY_FIELD_FORMATS: dict[str, tuple[str, int]] = {
    "R": ("<d", 8),
    "F": ("<f", 4),
    "L": ("<i", 4),
    "S": ("<h", 2),
    "B": ("<B", 1),
}

# Sentinel values used by Micromine for blank binary fields
_INT16_BLANK = -32768
_INT32_BLANK = -2147483648


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MicromineField:
    name: str
    short_name: str
    ftype: str  # 'C', 'N', 'R', 'F', 'L', 'S', 'B'
    width: int
    decimals: int = 0


@dataclass
class MicromineTable:
    path: Path
    format_kind: str  # "standard" or "extended_4096"
    description: str
    codepage: str
    fields: list[MicromineField]
    rows: list[list[Any]]
    record_width: int
    record_stride: int
    trailing_bytes: int = 0

    @property
    def column_names(self) -> list[str]:
        return [f.name for f in self.fields]

    @property
    def n_rows(self) -> int:
        return len(self.rows)

    def to_dataframe(self):
        import pandas as pd

        return pd.DataFrame(self.rows, columns=self.column_names)


@dataclass
class MicromineWireframe:
    id: int
    name: str
    vertices: np.ndarray  # (N, 3) float64
    triangles: np.ndarray  # (T, 3) uint32
    code: str = ""
    title: str = ""
    colour: int | None = None
    guid: str = ""
    format_version: str = ""
    stored_bbox: tuple[float, float, float, float, float, float] | None = None
    stored_volume: float | None = None
    stored_surface_area: float | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    point_attributes: dict[str, list[Any]] = field(default_factory=dict)
    triangle_attributes: dict[str, list[Any]] = field(default_factory=dict)

    @property
    def n_vertices(self) -> int:
        return int(self.vertices.shape[0])

    @property
    def n_triangles(self) -> int:
        return int(self.triangles.shape[0])

    @property
    def bbox(self) -> tuple[float, float, float, float, float, float]:
        if self.n_vertices == 0:
            return (math.nan,) * 6
        lo = self.vertices.min(axis=0)
        hi = self.vertices.max(axis=0)
        return (float(lo[0]), float(hi[0]), float(lo[1]), float(hi[1]), float(lo[2]), float(hi[2]))

    def surface_area(self) -> float:
        if self.n_triangles == 0:
            return 0.0
        v0 = self.vertices[self.triangles[:, 0]]
        v1 = self.vertices[self.triangles[:, 1]]
        v2 = self.vertices[self.triangles[:, 2]]
        return float(0.5 * np.linalg.norm(np.cross(v1 - v0, v2 - v0), axis=1).sum())


@dataclass
class MicromineWireframeDB:
    path: Path
    container: str  # "sqlite_tridb" or "jet3_tdb" or "jet4_tdb"
    wireframes: list[MicromineWireframe]
    schema_tables: list[str] = field(default_factory=list)


@dataclass
class MicromineGrid:
    path: Path
    nx: int
    ny: int
    dx: float
    dy: float
    xmin: float
    xmax: float
    ymin: float
    ymax: float
    zmin: float
    zmax: float
    data: np.ndarray  # (ny, nx) float64 with NaN for nodata (-1e8)
    stale_tail_cells: int = 0

    @property
    def x_coords(self) -> np.ndarray:
        return self.xmin + np.arange(self.nx, dtype=np.float64) * self.dx

    @property
    def y_coords(self) -> np.ndarray:
        return self.ymin + np.arange(self.ny, dtype=np.float64) * self.dy


@dataclass
class MicromineDrillholeDB:
    path: Path
    container: str  # "sqlite_dhdb" or "jet3_dhdb" or "jet4_dhdb"
    holes: list[dict[str, Any]]
    traces: dict[int, np.ndarray]  # Unique Drill Hole Num -> (K, 4) float64 [E, N, RL, Depth]
    linked_files: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


@dataclass
class MicrominePlotLayout:
    path: Path
    format_kind: str  # "pex_xml" or "pel_ascii"
    version: str
    bounds: dict[str, float]
    frames: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Format Detection
# ---------------------------------------------------------------------------


def detect_format(path: Path | str) -> str:
    """Identify the Micromine (or non-Micromine) format of a file from magic bytes & extension."""
    p = Path(path)
    raw = p.read_bytes()[:4096]
    ext = p.suffix.lower()

    if raw.startswith(SQLITE_MAGIC):
        if ext == ".tridb":
            return "tridb_sqlite"
        if ext == ".dhdb":
            return "dhdb_sqlite"
        return "sqlite_other"

    if raw.startswith((JET_MAGIC, ACE_MAGIC)):
        ver_byte = raw[20] if len(raw) > 20 else 0
        jet_tag = "jet4" if ver_byte >= 1 else "jet3"
        if ext == ".tdb":
            return f"tdb_{jet_tag}"
        if ext == ".dhdb":
            return f"dhdb_{jet_tag}"
        if ext == ".bdb":
            return f"bdb_{jet_tag}"
        return f"access_{jet_tag}"

    if raw.startswith(EXTENDED_DAT_MAGIC) or (len(raw) >= 512 and b"<?xml" in raw[42:512] and b"<metadata" in raw[42:1024]):
        return "dat_extended_4096"

    if raw.lstrip(b"\xef\xbb\xbf").startswith(b"<?xml") and b"<PlotEditorDocument" in raw:
        return "pex_xml"

    if raw.startswith(b"Version ") and b" PE " in raw[:40]:
        return "pel_ascii"

    if ext == ".grd" and p.stat().st_size > GRD_HEADER_SIZE:
        nx, ny, dx, dy = struct.unpack_from("<4d", raw, 0)
        if (
            math.isfinite(nx)
            and math.isfinite(ny)
            and nx >= 2
            and ny >= 2
            and nx == int(nx)
            and ny == int(ny)
            and dx > 0
            and dy > 0
            and GRD_HEADER_SIZE + int(nx) * int(ny) * 8 <= p.stat().st_size
        ):
            return "grd_592"

    # Check dBase III (.DBF disguised as .DAT from MapInfo)
    if len(raw) >= 32 and raw[0] in (0x03, 0x83) and 1 <= raw[2] <= 12 and 1 <= raw[3] <= 31:
        hdr_len = struct.unpack_from("<H", raw, 8)[0]
        if 33 <= hdr_len < 4096 and (hdr_len - 1) % 32 == 0 and raw[hdr_len - 1 : hdr_len] == b"\r":
            return "dbase3_not_micromine"

    # Check Standard Micromine ASCII header: 40-char description line + "<N> VARIABLES"
    nl1 = raw.find(b"\n")
    if 0 < nl1 <= 128:
        nl2 = raw.find(b"\n", nl1 + 1)
        if nl2 != -1:
            line2 = raw[nl1 + 1 : nl2].decode("ascii", errors="replace").strip().upper()
            if "VARIABLES" in line2 and line2.split()[0].isdigit():
                return "dat_standard"

    return "unknown"


# ---------------------------------------------------------------------------
# 1. .DAT / .STR / .SVY Reader (Standard + Extended 4096B XML)
# ---------------------------------------------------------------------------


def _parse_codepage(xml_text: str) -> str:
    try:
        root = ET.fromstring(xml_text)
        for el in root.iter():
            cp = el.attrib.get("codepage", "").lower()
            if "5348" in cp or "1252" in cp:
                return "cp1252"
            if "utf-8" in cp or "utf8" in cp:
                return "utf-8"
            if "1251" in cp:
                return "cp1251"
    except ET.ParseError:
        pass
    return "cp1252"


def _parse_field_def_line(line: str) -> MicromineField:
    """Parse a Micromine fixed-column variable definition line.

    Format:
      cols 0..10  : short field name (10 chars, right-padded; may contain spaces)
      col  10     : single-char type ('C', 'N', 'R', 'F', 'L', 'S', 'B')
      cols 11..14 : field width (3 chars, right-aligned int; may touch type char e.g. 'C236')
      cols 14..17 : decimals (right-aligned int; optional)
      optional '|LongFieldName...' suffix (Extended .DAT files for names >10 chars)
    """
    prefix, sep, suffix = line.partition("|")
    if len(prefix) < 12:
        raise ValueError(f"Malformed Micromine field definition line: {line!r}")

    short_name = prefix[:10].strip()
    ftype = prefix[10:11].upper()
    rest = prefix[11:]

    # Parse width (cols 11..14) and decimals (cols 14..).
    # Standard files sometimes use 4-char width + 3-char decimals (' 13  2') or 3-char ('236  0').
    tokens = rest.split()
    if len(tokens) >= 2:
        width = int(tokens[0])
        decimals = int(tokens[1])
    elif len(tokens) == 1:
        width = int(tokens[0])
        decimals = 0
    else:
        raise ValueError(f"Cannot parse width/decimals from field line: {line!r}")

    if ftype in BINARY_FIELD_FORMATS:
        width = BINARY_FIELD_FORMATS[ftype][1]

    long_name = suffix.split("|")[0].strip() if sep else ""
    name = long_name or short_name
    return MicromineField(name=name, short_name=short_name, ftype=ftype, width=width, decimals=decimals)


def _decode_dat_record(rec: bytes, fields: list[MicromineField], encoding: str) -> list[Any]:
    row: list[Any] = []
    cursor = 0
    for f in fields:
        chunk = rec[cursor : cursor + f.width]
        cursor += f.width
        if len(chunk) < f.width:
            row.append(None)
            continue
        if f.ftype in BINARY_FIELD_FORMATS:
            fmt, _ = BINARY_FIELD_FORMATS[f.ftype]
            val = struct.unpack(fmt, chunk)[0]
            if f.ftype in ("R", "F"):
                if not math.isfinite(val) or abs(val) >= 1e30 or val == GRD_NODATA:
                    row.append(math.nan)
                else:
                    row.append(val)
            elif (f.ftype == "S" and val == _INT16_BLANK) or (f.ftype == "L" and val == _INT32_BLANK):
                row.append(None)
            else:
                row.append(val)
        elif f.ftype == "N":
            s = chunk.decode("ascii", errors="replace").strip(" \x00")
            if not s:
                row.append(math.nan)
            else:
                try:
                    row.append(float(s))
                except ValueError:
                    row.append(math.nan)
        else:
            row.append(chunk.decode(encoding, errors="replace").strip(" \x00"))
    return row


def read_dat(path: Path | str, limit: int | None = None) -> MicromineTable:
    """Read a Micromine Standard or Extended (4096B XML) .DAT, .STR, or .SVY file."""
    p = Path(path)
    raw = p.read_bytes()
    kind = detect_format(p)
    if kind == "dbase3_not_micromine":
        raise ValueError(f"{p.name} is a dBase III (.DBF) table, not a Micromine .DAT file.")

    description = ""
    codepage = "cp1252"

    if raw.startswith(EXTENDED_DAT_MAGIC) or (len(raw) >= 4096 and b"<?xml" in raw[42:512]):
        format_kind = "extended_4096"
        xml_start = raw.find(b"<?xml", 42, 4096)
        if xml_start != -1:
            null_pos = raw.find(b"\x00", xml_start)
            xml_end = null_pos if null_pos != -1 else 4096
            xml_text = raw[xml_start:xml_end].decode("utf-8", errors="replace").strip()
            codepage = _parse_codepage(xml_text)
            pages = max(1, math.ceil(xml_end / 4096))
        else:
            pages = 1
        pos = pages * 4096
    else:
        format_kind = "standard"
        nl1 = raw.find(b"\n")
        if nl1 == -1:
            raise ValueError(f"{p.name} has no header newline.")
        description = raw[:nl1].decode("ascii", errors="replace").rstrip("\r\n").strip()
        pos = nl1 + 1

    # Read "<N>   VARIABLES"
    nl_var = raw.find(b"\n", pos)
    if nl_var == -1:
        raise ValueError(f"{p.name}: missing VARIABLES header line at offset 0x{pos:X}.")
    var_line = raw[pos:nl_var].decode("ascii", errors="replace").strip()
    parts = var_line.split()
    if len(parts) < 2 or not parts[0].isdigit() or "VARIABLE" not in parts[1].upper():
        raise ValueError(f"{p.name}: expected '<N> VARIABLES' at 0x{pos:X}, got {var_line!r}.")
    n_vars = int(parts[0])
    pos = nl_var + 1

    fields: list[MicromineField] = []
    for _ in range(n_vars):
        nl = raw.find(b"\n", pos)
        if nl == -1:
            raise ValueError(f"{p.name}: truncated field definition table.")
        line = raw[pos:nl].decode(codepage, errors="replace").rstrip("\r\n")
        pos = nl + 1
        fields.append(_parse_field_def_line(line))

    rec_w = sum(f.width for f in fields)
    if rec_w <= 0:
        raise ValueError(f"{p.name}: zero record width.")

    data_start = pos
    rem = len(raw) - data_start
    # Detect record separator (\r\n, \n, or none)
    sep_len = 0
    if data_start + rec_w <= len(raw):
        if raw[data_start + rec_w : data_start + rec_w + 2] == b"\r\n":
            sep_len = 2
        elif raw[data_start + rec_w : data_start + rec_w + 1] == b"\n":
            sep_len = 1
    stride = rec_w + sep_len

    rows: list[list[Any]] = []
    cur = data_start
    while cur + rec_w <= len(raw):
        if format_kind == "standard" and fields[0].ftype in ("C", "N") and raw[cur : cur + 1] == b"\x1a":
            break
        rows.append(_decode_dat_record(raw[cur : cur + rec_w], fields, codepage))
        cur += stride
        if limit is not None and len(rows) >= limit:
            break

    trailing = max(0, len(raw) - cur) if limit is None else rem % stride
    return MicromineTable(
        path=p,
        format_kind=format_kind,
        description=description,
        codepage=codepage,
        fields=fields,
        rows=rows,
        record_width=rec_w,
        record_stride=stride,
        trailing_bytes=trailing,
    )


def read_str(path: Path | str, limit: int | None = None) -> MicromineTable:
    """Read a Micromine .STR string file (uses the identical .DAT header & record format)."""
    return read_dat(path, limit=limit)


# ---------------------------------------------------------------------------
# 2. .GRD Reader (592-Byte Header + Row-Major float64 Grid)
# ---------------------------------------------------------------------------


def read_grd(path: Path | str) -> MicromineGrid:
    """Read a Micromine .GRD 2D surface grid.

    Header bytes 0..80 hold 10 little-endian float64 values:
      (nx, ny, dx, dy, xmin, xmax, ymin, ymax, zmin, zmax)
    Body begins at byte 592 as row-major (ny, nx) float64 with nodata = -1e8.
    Note: Legacy Micromine overwrote .GRD files in-place without truncating, so
    we always read exactly nx * ny float64 cells and record any stale tail count.
    """
    p = Path(path)
    raw = p.read_bytes()
    if len(raw) <= GRD_HEADER_SIZE:
        raise ValueError(f"{p.name}: file too small for Micromine .GRD ({len(raw)} <= 592 bytes).")

    nx_f, ny_f, dx, dy, xmin, xmax, ymin, ymax, zmin, zmax = struct.unpack_from("<10d", raw, 0)
    nx, ny = round(nx_f), round(ny_f)
    if nx <= 0 or ny <= 0 or abs(nx - nx_f) > 1e-6 or abs(ny - ny_f) > 1e-6:
        raise ValueError(f"{p.name}: invalid float64 grid dimensions nx={nx_f}, ny={ny_f}.")

    n_cells = nx * ny
    avail_cells = (len(raw) - GRD_HEADER_SIZE) // 8
    if avail_cells < n_cells:
        raise ValueError(f"{p.name}: truncated .GRD body ({avail_cells} < {nx}*{ny}={n_cells} cells).")

    arr = np.frombuffer(raw, dtype="<f8", count=n_cells, offset=GRD_HEADER_SIZE).reshape(ny, nx).copy()
    arr[(arr == GRD_NODATA) | ~np.isfinite(arr)] = np.nan

    return MicromineGrid(
        path=p,
        nx=nx,
        ny=ny,
        dx=float(dx),
        dy=float(dy),
        xmin=float(xmin),
        xmax=float(xmax),
        ymin=float(ymin),
        ymax=float(ymax),
        zmin=float(zmin),
        zmax=float(zmax),
        data=arr,
        stale_tail_cells=avail_cells - n_cells,
    )


# ---------------------------------------------------------------------------
# 3. .TRIDB Reader (Modern SQLite 3 + TLV Geometry BLOBs v4 & v5)
# ---------------------------------------------------------------------------


def decode_tridb_geometry_blob(blob: bytes) -> tuple[np.ndarray, np.ndarray, str, str]:
    """Decode a Micromine .TRIDB Geometry BLOB into (vertices[N,3], triangles[T,3], guid, version_hex).

    Layout (verified on v4 0x00040000 and v5 0x00050000):
      [uint32 marker = 0xFFFFFFFF][uint32 version]
      followed by repeated TLV chunks:
        [uint64 byte_len][uint64 tag][byte_len bytes payload]
        tag 9: 36-byte ASCII GUID (v5+)
        tag 1: N * float64 X coordinates (Structure-of-Arrays)
        tag 2: N * float64 Y coordinates
        tag 3: N * float64 Z coordinates
        tag 4: T * 3 * uint32 triangle vertex indices (0-based)
    """
    if len(blob) < 8:
        raise ValueError(f"TRIDB Geometry BLOB too short ({len(blob)}B).")
    marker, version = struct.unpack_from("<II", blob, 0)
    if marker != 0xFFFFFFFF:
        raise ValueError(f"Unexpected TRIDB Geometry marker 0x{marker:08X} (expected 0xFFFFFFFF).")

    pos = 8
    chunks: dict[int, bytes] = {}
    while pos + 16 <= len(blob):
        clen, ctag = struct.unpack_from("<QQ", blob, pos)
        pos += 16
        if pos + clen > len(blob):
            raise ValueError(f"Truncated TRIDB TLV chunk tag={ctag} len={clen} at offset {pos}.")
        chunks[ctag] = blob[pos : pos + clen]
        pos += clen

    guid = chunks[9].decode("ascii", errors="replace").strip("\x00") if 9 in chunks else ""
    if 1 in chunks and 2 in chunks and 3 in chunks:
        xs = np.frombuffer(chunks[1], dtype="<f8")
        ys = np.frombuffer(chunks[2], dtype="<f8")
        zs = np.frombuffer(chunks[3], dtype="<f8")
        if not (len(xs) == len(ys) == len(zs)):
            raise ValueError(f"Mismatched XYZ lengths: {len(xs)}, {len(ys)}, {len(zs)}.")
        verts = np.column_stack([xs, ys, zs]).astype(np.float64, copy=True)
    else:
        verts = np.empty((0, 3), dtype=np.float64)

    if 4 in chunks and len(chunks[4]) > 0:
        if len(chunks[4]) % 12 != 0:
            raise ValueError(f"Triangle chunk length {len(chunks[4])} not divisible by 12.")
        tris = np.frombuffer(chunks[4], dtype="<u4").reshape(-1, 3).copy()
    else:
        tris = np.empty((0, 3), dtype=np.uint32)

    return verts, tris, guid, f"0x{version:08x}"


def read_tridb(path: Path | str) -> MicromineWireframeDB:
    """Read all 3D wireframes and metadata from a modern Micromine SQLite .TRIDB database."""
    p = Path(path)
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    try:
        cur = con.cursor()
        tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]

        # Load UserAttribute values if present
        user_attrs: dict[int, dict[str, Any]] = {}
        if "UserAttributeDefinition" in tables and "UserAttributeValue" in tables:
            adefs = {
                row[0]: row[1]
                for row in cur.execute("SELECT ID, Name FROM UserAttributeDefinition").fetchall()
            }
            for tid, aid, vtxt, vint, vreal in cur.execute(
                "SELECT TriangulationID, AttributeID, ValueText, ValueInteger, ValueReal FROM UserAttributeValue"
            ):
                aname = adefs.get(aid, f"attr_{aid}")
                val = vreal if vreal is not None else (vint if vint is not None else (vtxt or ""))
                if val != "":
                    user_attrs.setdefault(tid, {})[aname] = val

        wireframes: list[MicromineWireframe] = []
        if "Geometry" in tables:
            sql = (
                "SELECT g.ID, gi.Name, gi.Code, gi.Title, gi.Colour, "
                "gi.XMinimum, gi.XMaximum, gi.YMinimum, gi.YMaximum, gi.ZMinimum, gi.ZMaximum, "
                "gi.Volume, gi.SurfaceArea, g.Geometry "
                "FROM Geometry g LEFT JOIN GeneralInformation gi ON g.ID = gi.ID ORDER BY g.ID"
            )
            for row in cur.execute(sql).fetchall():
                rid, name, code, title, colour, x0, x1, y0, y1, z0, z1, vol, area, blob = row
                if not blob:
                    continue
                verts, tris, guid, ver_hex = decode_tridb_geometry_blob(blob)
                sbbox = (
                    (float(x0), float(x1), float(y0), float(y1), float(z0), float(z1))
                    if all(v is not None for v in (x0, x1, y0, y1, z0, z1))
                    else None
                )
                wireframes.append(
                    MicromineWireframe(
                        id=int(rid),
                        name=str(name or f"Wireframe_{rid}"),
                        vertices=verts,
                        triangles=tris,
                        code=str(code or ""),
                        title=str(title or ""),
                        colour=int(colour) if colour is not None else None,
                        guid=guid,
                        format_version=ver_hex,
                        stored_bbox=sbbox,
                        stored_volume=float(vol) if vol is not None else None,
                        stored_surface_area=float(area) if area is not None else None,
                        attributes=user_attrs.get(int(rid), {}),
                    )
                )

        return MicromineWireframeDB(path=p, container="sqlite_tridb", wireframes=wireframes, schema_tables=tables)
    finally:
        con.close()


# ---------------------------------------------------------------------------
# 4. Pure-Python MS Access Jet 3 / Jet 4 Reader (for legacy .TDB & .DHDB)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _JetFormat:
    is_jet4: bool
    page_size: int
    row_count_offset: int
    row_table_offset: int
    row_offset_mask: int


@dataclass(frozen=True)
class _JetColumn:
    name: str
    col_type: int
    col_num: int
    var_col_num: int
    flags: int
    fixed_offset: int
    col_size: int


_JET3_FMT = _JetFormat(is_jet4=False, page_size=0x800, row_count_offset=0x08, row_table_offset=0x0A, row_offset_mask=0x07FF)
_JET4_FMT = _JetFormat(is_jet4=True, page_size=0x1000, row_count_offset=0x0C, row_table_offset=0x0E, row_offset_mask=0x0FFF)


def _detect_jet_fmt(data: bytes) -> _JetFormat:
    if not data.startswith((JET_MAGIC, ACE_MAGIC)):
        raise ValueError("Not a Microsoft Access Jet/ACE database.")
    return _JET4_FMT if data[20] >= 1 else _JET3_FMT


def _jet_read_tdef_blob(data: bytes, start_page: int, fmt: _JetFormat) -> bytes:
    out = bytearray()
    pg = start_page
    seen: set[int] = set()
    first = True
    while pg != 0 and pg not in seen:
        seen.add(pg)
        off = pg * fmt.page_size
        page = data[off : off + fmt.page_size]
        nxt = struct.unpack_from("<I", page, 4)[0]
        out.extend(page if first else page[8:])
        first = False
        pg = nxt
    return bytes(out)


def _jet_parse_tdef(data: bytes, tdef_page: int, fmt: _JetFormat) -> list[_JetColumn]:
    blob = _jet_read_tdef_blob(data, tdef_page, fmt)
    if fmt.is_jet4:
        if len(blob) < 0x3F:
            return []
        _, _, num_cols = struct.unpack_from("<HHH", blob, 0x29)
        _, num_real_idx = struct.unpack_from("<II", blob, 0x2F)
        pos = 0x3F + num_real_idx * 12
        col_stride = 25
    else:
        if len(blob) < 0x2B:
            return []
        _, _, num_cols = struct.unpack_from("<HHH", blob, 0x15)
        _, num_real_idx = struct.unpack_from("<II", blob, 0x1B)
        pos = 0x2B + num_real_idx * 8
        col_stride = 18

    raw_cols = []
    for _ in range(num_cols):
        if pos + col_stride > len(blob):
            break
        ctype = blob[pos]
        if fmt.is_jet4:
            _col_id, var_col_num, col_num = struct.unpack_from("<HHH", blob, pos + 5)
            flags = blob[pos + 15]
            fixed_off, csize = struct.unpack_from("<HH", blob, pos + 21)
        else:
            _col_id, var_col_num, col_num = struct.unpack_from("<HHH", blob, pos + 1)
            flags = blob[pos + 13]
            fixed_off, csize = struct.unpack_from("<HH", blob, pos + 14)
        raw_cols.append((ctype, col_num, var_col_num, flags, fixed_off, csize))
        pos += col_stride

    cols: list[_JetColumn] = []
    for ctype, col_num, var_col_num, flags, fixed_off, csize in raw_cols:
        if fmt.is_jet4:
            if pos + 2 > len(blob):
                break
            nlen = struct.unpack_from("<H", blob, pos)[0]
            pos += 2
            name = blob[pos : pos + nlen].decode("utf-16le", errors="replace")
            pos += nlen
        else:
            if pos + 1 > len(blob):
                break
            nlen = blob[pos]
            pos += 1
            name = blob[pos : pos + nlen].decode("cp1252", errors="replace")
            pos += nlen
        cols.append(_JetColumn(name, ctype, col_num, var_col_num, flags, fixed_off, csize))
    return cols


def _jet_iter_page_rows(page: bytes, fmt: _JetFormat):
    n_rows = struct.unpack_from("<H", page, fmt.row_count_offset)[0]
    table_end = fmt.row_table_offset + n_rows * 2
    if n_rows == 0 or table_end > fmt.page_size:
        return
    prev_end = fmt.page_size
    for idx in range(n_rows):
        entry = struct.unpack_from("<H", page, fmt.row_table_offset + idx * 2)[0]
        is_ovf = bool(entry & 0x8000)
        is_del = bool(entry & 0x4000)
        start = entry & fmt.row_offset_mask
        if start >= prev_end or start < table_end:
            continue
        end = prev_end
        prev_end = start
        if is_del or is_ovf:
            continue
        yield idx, page[start:end]


def _jet_read_page_row(data: bytes, page_num: int, row_num: int, fmt: _JetFormat) -> bytes | None:
    off = page_num * fmt.page_size
    if off + fmt.page_size > len(data):
        return None
    page = data[off : off + fmt.page_size]
    n_rows = struct.unpack_from("<H", page, fmt.row_count_offset)[0]
    table_end = fmt.row_table_offset + n_rows * 2
    if row_num >= n_rows or table_end > fmt.page_size:
        return None
    prev_end = fmt.page_size
    for idx in range(row_num + 1):
        entry = struct.unpack_from("<H", page, fmt.row_table_offset + idx * 2)[0]
        start = entry & fmt.row_offset_mask
        if start >= prev_end or start < table_end:
            if idx == row_num:
                return None
            continue
        if idx == row_num:
            if entry & 0x4000:
                return None
            return page[start:prev_end]
        prev_end = start
    return None


def _jet_follow_lval(data: bytes, fmt: _JetFormat, desc: bytes) -> bytes:
    if len(desc) < 12:
        return b""
    raw_len, ptr, _ = struct.unpack_from("<III", desc, 0)
    flags = (raw_len >> 30) & 0x3
    total_len = raw_len & 0x3FFFFFFF
    if flags == 2:  # inline payload right after 12-byte header
        return desc[12 : 12 + total_len]
    cur_row = ptr & 0xFF
    cur_pg = ptr >> 8
    out = bytearray()
    seen: set[tuple[int, int]] = set()
    while cur_pg != 0 and (cur_pg, cur_row) not in seen and len(out) < total_len:
        seen.add((cur_pg, cur_row))
        chunk = _jet_read_page_row(data, cur_pg, cur_row, fmt)
        if not chunk:
            break
        if flags == 1:  # single LVAL page (no next pointer)
            out.extend(chunk)
            break
        nxt = struct.unpack_from("<I", chunk, 0)[0]
        out.extend(chunk[4:])
        cur_row = nxt & 0xFF
        cur_pg = nxt >> 8
    return bytes(out[:total_len])


def _jet_parse_row(data: bytes, row: bytes, cols: list[_JetColumn], fmt: _JetFormat) -> dict[str, Any]:
    if fmt.is_jet4:
        n_cols = struct.unpack_from("<H", row, 0)[0]
        fixed_start = 2
        null_len = (n_cols + 7) // 8
        null_start = len(row) - null_len
        var_vals: list[bytes] = []
        if null_start >= 4:
            n_var = struct.unpack_from("<H", row, null_start - 2)[0]
            tbl_start = null_start - 2 - (n_var + 1) * 2
            if tbl_start >= fixed_start:
                offs = [struct.unpack_from("<H", row, null_start - 4 - i * 2)[0] for i in range(n_var + 1)]
                for i in range(n_var):
                    s, e = offs[i], offs[i + 1]
                    var_vals.append(row[s:e] if 0 <= s <= e <= len(row) else b"")
    else:
        n_cols = row[0]
        fixed_start = 1
        null_len = (n_cols + 7) // 8
        null_start = len(row) - null_len
        var_vals = []
        if null_start >= 2:
            n_var = row[null_start - 1]
            # Jet 3 jump table: n_jumps = (len(row) - 1) // 256 (or stored bytes before n_var)
            n_jumps = (len(row) - 1) // 256
            offs_pos = null_start - 1 - n_jumps
            if offs_pos >= n_var + 1:
                jump_bytes = row[offs_pos : null_start - 1]
                raw_offs = [row[offs_pos - 1 - i] for i in range(n_var + 1)]
                # Apply Jet 3 jump offsets: each jump byte j marks the first var_col index where high byte increments
                hi = 0
                j_idx = 0
                full_offs = []
                for i, lo in enumerate(raw_offs):
                    while j_idx < len(jump_bytes) and i >= jump_bytes[j_idx]:
                        hi += 256
                        j_idx += 1
                    full_offs.append(hi + lo)
                # Ensure monotonic non-decreasing (fallback if high-byte jump lands at row start)
                if n_var > 0 and full_offs[0] > full_offs[-1]:
                    base = ((offs_pos - n_var - 1 - 12) // 256) * 256
                    full_offs = [base + lo for lo in raw_offs]
                for i in range(n_var):
                    s, e = full_offs[i], full_offs[i + 1]
                    var_vals.append(row[s:e] if 0 <= s <= e <= len(row) else b"")

    null_mask = row[null_start:]
    out: dict[str, Any] = {}
    for c in cols:
        is_fixed = bool(c.flags & 0x01)
        bit_idx = c.col_num
        is_non_null = bool(null_mask[bit_idx // 8] & (1 << (bit_idx % 8))) if (bit_idx // 8) < len(null_mask) else True
        if c.col_type == 0x01:  # BOOL stored in null bitmap
            out[c.name] = is_non_null
            continue
        if not is_non_null and c.col_type != 0x0B:
            out[c.name] = None
            continue
        if is_fixed:
            off = fixed_start + c.fixed_offset
            raw_v = row[off : off + c.col_size]
        else:
            raw_v = var_vals[c.var_col_num] if c.var_col_num < len(var_vals) else b""
            if not raw_v:
                out[c.name] = None
                continue
        if c.col_type == 0x02 and len(raw_v) >= 1:
            out[c.name] = raw_v[0]
        elif c.col_type == 0x03 and len(raw_v) >= 2:
            out[c.name] = struct.unpack_from("<h", raw_v, 0)[0]
        elif c.col_type == 0x04 and len(raw_v) >= 4:
            out[c.name] = struct.unpack_from("<i", raw_v, 0)[0]
        elif c.col_type == 0x06 and len(raw_v) >= 4:
            out[c.name] = struct.unpack_from("<f", raw_v, 0)[0]
        elif c.col_type == 0x07 and len(raw_v) >= 8:
            out[c.name] = struct.unpack_from("<d", raw_v, 0)[0]
        elif c.col_type == 0x0A:
            if fmt.is_jet4:
                if raw_v.startswith(b"\xff\xfe"):
                    out[c.name] = raw_v[2:].decode("cp1252", errors="replace").strip()
                else:
                    out[c.name] = raw_v.decode("utf-16le", errors="replace").strip()
            else:
                out[c.name] = raw_v.decode("cp1252", errors="replace").strip()
        elif c.col_type == 0x0B:  # OLE / LVAL BLOB
            out[c.name] = _jet_follow_lval(data, fmt, raw_v) if len(raw_v) >= 12 else raw_v
        else:
            out[c.name] = raw_v
    return out


# ---------------------------------------------------------------------------
# 5. Legacy .TDB Wireframe Reader (Jet 3 & Jet 4 LVAL Geometry BLOBs)
# ---------------------------------------------------------------------------


def decode_tdb_geometry_blob(blob: bytes) -> tuple[np.ndarray, np.ndarray, dict[str, list[Any]], dict[str, list[Any]]]:
    """Decode a legacy Micromine .TDB Geometry LVAL BLOB.

    Verified byte-for-byte with 0B remainder across Jet 3 & Jet 4 samples:
      [uint32 n_point_attrs][uint32 n_tri_attrs]
      For each point_attr & tri_attr:
        [uint32 name_len][name_len ASCII bytes][uint32 atype][uint32 width][uint32 decimals]
      [uint32 n_vertices]
      For each vertex:
        [float64 x][float64 y][float64 z] + inline point attributes
      [uint32 n_triangles]
      For each triangle:
        [uint32 v0][uint32 v1][uint32 v2] + inline triangle attributes
          (type 1 = string: [uint32 str_len][str_len bytes]; type 0/numeric = float64)
    """
    pos = 0
    if len(blob) < 12:
        raise ValueError(f"TDB Geometry BLOB too short ({len(blob)}B).")
    n_pattr, n_tattr = struct.unpack_from("<II", blob, pos)
    pos += 8

    def _read_attr_defs(count: int) -> list[tuple[str, int, int, int]]:
        nonlocal pos
        defs = []
        for _ in range(count):
            nlen = struct.unpack_from("<I", blob, pos)[0]
            pos += 4
            name = blob[pos : pos + nlen].decode("cp1252", errors="replace")
            pos += nlen
            atype, awidth, adec = struct.unpack_from("<III", blob, pos)
            pos += 12
            defs.append((name, atype, awidth, adec))
        return defs

    p_defs = _read_attr_defs(n_pattr)
    t_defs = _read_attr_defs(n_tattr)

    def _read_attr_val(atype: int) -> Any:
        nonlocal pos
        if atype == 1:  # length-prefixed ASCII string
            slen = struct.unpack_from("<I", blob, pos)[0]
            pos += 4
            val = blob[pos : pos + slen].decode("cp1252", errors="replace")
            pos += slen
            return val
        val = struct.unpack_from("<d", blob, pos)[0]
        pos += 8
        return val

    n_verts = struct.unpack_from("<I", blob, pos)[0]
    pos += 4
    p_attrs: dict[str, list[Any]] = {d[0]: [] for d in p_defs}
    if not p_defs:
        verts = np.frombuffer(blob, dtype="<f8", count=n_verts * 3, offset=pos).reshape(n_verts, 3).copy()
        pos += n_verts * 24
    else:
        verts = np.empty((n_verts, 3), dtype=np.float64)
        for i in range(n_verts):
            verts[i] = struct.unpack_from("<3d", blob, pos)
            pos += 24
            for name, atype, _, _ in p_defs:
                p_attrs[name].append(_read_attr_val(atype))

    n_tris = struct.unpack_from("<I", blob, pos)[0]
    pos += 4
    t_attrs: dict[str, list[Any]] = {d[0]: [] for d in t_defs}
    if not t_defs:
        tris = np.frombuffer(blob, dtype="<u4", count=n_tris * 3, offset=pos).reshape(n_tris, 3).copy()
        pos += n_tris * 12
    else:
        tris = np.empty((n_tris, 3), dtype=np.uint32)
        for i in range(n_tris):
            tris[i] = struct.unpack_from("<3I", blob, pos)
            pos += 12
            for name, atype, _, _ in t_defs:
                t_attrs[name].append(_read_attr_val(atype))

    if pos != len(blob):
        raise ValueError(f"TDB Geometry BLOB parse ended at {pos} != {len(blob)} bytes.")

    return verts, tris, p_attrs, t_attrs


def read_tdb(path: Path | str) -> MicromineWireframeDB:
    """Read all 3D wireframes from a legacy MS Access Jet 3/Jet 4 Micromine .TDB file."""
    p = Path(path)
    data = p.read_bytes()
    fmt = _detect_jet_fmt(data)
    n_pages = len(data) // fmt.page_size
    tdef_pages = [pg for pg in range(n_pages) if data[pg * fmt.page_size] == 0x02]
    data_pages = [pg for pg in range(n_pages) if data[pg * fmt.page_size] == 0x01]

    wireframes: list[MicromineWireframe] = []
    for pg in tdef_pages:
        if pg <= 5:
            continue
        cols = _jet_parse_tdef(data, pg, fmt)
        cnames = {c.name for c in cols}
        if "Geometry" not in cnames or "ObjectId" not in cnames:
            continue
        tp_pages = [dp for dp in data_pages if struct.unpack_from("<I", data, dp * fmt.page_size + 4)[0] == pg]
        for dp in tp_pages:
            page = data[dp * fmt.page_size : (dp + 1) * fmt.page_size]
            for _, row_bytes in _jet_iter_page_rows(page, fmt):
                rec = _jet_parse_row(data, row_bytes, cols, fmt)
                blob = rec.get("Geometry")
                if not isinstance(blob, (bytes, bytearray)) or len(blob) < 12:
                    continue
                verts, tris, p_attrs, t_attrs = decode_tdb_geometry_blob(bytes(blob))

                def _f(key: str, _rec: dict[str, Any] = rec) -> float | None:
                    v = _rec.get(key)
                    if v is None or v == "":
                        return None
                    try:
                        return float(str(v).strip())
                    except ValueError:
                        return None

                xs = (_f("XMIN"), _f("XMAX"), _f("YMIN"), _f("YMAX"), _f("ZMIN"), _f("ZMAX"))
                sbbox = tuple(xs) if all(v is not None for v in xs) else None  # type: ignore[assignment]
                oid = int(rec.get("ObjectId") or 0)
                col_str = str(rec.get("COLOUR") or "").strip()
                colour = int(col_str) if col_str.isdigit() else None
                wireframes.append(
                    MicromineWireframe(
                        id=oid,
                        name=str(rec.get("NAME") or f"Object_{oid}").strip(),
                        vertices=verts,
                        triangles=tris,
                        code=str(rec.get("CODE") or "").strip(),
                        title=str(rec.get("TITLE") or "").strip(),
                        colour=colour,
                        format_version="jet4_tdb" if fmt.is_jet4 else "jet3_tdb",
                        stored_bbox=sbbox,
                        point_attributes=p_attrs,
                        triangle_attributes=t_attrs,
                    )
                )

    return MicromineWireframeDB(
        path=p,
        container="jet4_tdb" if fmt.is_jet4 else "jet3_tdb",
        wireframes=wireframes,
    )


# ---------------------------------------------------------------------------
# 6. .DHDB Reader (Modern SQLite 3 & Legacy Jet 3/4 Drillhole DB)
# ---------------------------------------------------------------------------


def read_dhdb(path: Path | str) -> MicromineDrillholeDB:
    """Read drillhole collars, metadata, and 3D desurveyed traces from a .DHDB file."""
    p = Path(path)
    raw16 = p.read_bytes()[:24]

    if raw16.startswith(SQLITE_MAGIC):
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        try:
            cur = con.cursor()
            tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            holes: list[dict[str, Any]] = []
            if "HoleInfo" in tables:
                rows = cur.execute('SELECT * FROM "HoleInfo"').fetchall()
                cols = [d[0] for d in cur.description]
                holes = [dict(zip(cols, r)) for r in rows]

            traces_raw: dict[int, list[tuple[float, float, float, float]]] = {}
            if "HoleTraces" in tables:
                for hnum, north, east, rl, depth in cur.execute(
                    'SELECT "Unique Drill Hole Num", "Northing", "Easting", "RL", "Depth" FROM "HoleTraces" ORDER BY "Unique Drill Hole Num", "Depth"'
                ):
                    traces_raw.setdefault(int(hnum), []).append((float(east), float(north), float(rl), float(depth)))
            traces = {k: np.asarray(v, dtype=np.float64) for k, v in traces_raw.items()}

            linked: dict[str, list[dict[str, Any]]] = {}
            for tbl in ("CollarFiles", "SurveyFiles", "IntervalFiles", "EventFiles", "TrenchFiles"):
                if tbl in tables:
                    rows = cur.execute(f'SELECT * FROM "{tbl}"').fetchall()
                    cols = [d[0] for d in cur.description]
                    linked[tbl] = [dict(zip(cols, r)) for r in rows]

            return MicromineDrillholeDB(
                path=p, container="sqlite_dhdb", holes=holes, traces=traces, linked_files=linked
            )
        finally:
            con.close()

    # Legacy MS Access Jet 3 / Jet 4 .DHDB
    data = p.read_bytes()
    fmt = _detect_jet_fmt(data)
    n_pages = len(data) // fmt.page_size
    tdef_pages = [pg for pg in range(n_pages) if data[pg * fmt.page_size] == 0x02]
    data_pages = [pg for pg in range(n_pages) if data[pg * fmt.page_size] == 0x01]

    holes = []
    traces_raw = {}
    for pg in tdef_pages:
        if pg <= 5:
            continue
        cols = _jet_parse_tdef(data, pg, fmt)
        cnames = {c.name for c in cols}
        tp_pages = [dp for dp in data_pages if struct.unpack_from("<I", data, dp * fmt.page_size + 4)[0] == pg]
        if "CollarEast" in cnames and "Total Depth" in cnames:
            for dp in tp_pages:
                page = data[dp * fmt.page_size : (dp + 1) * fmt.page_size]
                for _, rb in _jet_iter_page_rows(page, fmt):
                    holes.append(_jet_parse_row(data, rb, cols, fmt))
        elif {"Unique Drill Hole Num", "Northing", "Easting", "RL", "Depth"}.issubset(cnames):
            for dp in tp_pages:
                page = data[dp * fmt.page_size : (dp + 1) * fmt.page_size]
                for _, rb in _jet_iter_page_rows(page, fmt):
                    r = _jet_parse_row(data, rb, cols, fmt)
                    hnum = int(r.get("Unique Drill Hole Num") or 0)
                    traces_raw.setdefault(hnum, []).append(
                        (float(r["Easting"]), float(r["Northing"]), float(r["RL"]), float(r["Depth"]))
                    )

    traces = {k: np.asarray(sorted(v, key=lambda t: t[3]), dtype=np.float64) for k, v in traces_raw.items()}
    return MicromineDrillholeDB(
        path=p,
        container="jet4_dhdb" if fmt.is_jet4 else "jet3_dhdb",
        holes=holes,
        traces=traces,
    )


# ---------------------------------------------------------------------------
# 7. .PEX (XML Plot Layout) & .PEL (Legacy ASCII Plot Layout)
# ---------------------------------------------------------------------------


def read_pex(path: Path | str) -> MicrominePlotLayout:
    """Read a Micromine .PEX XML PlotEditorDocument."""
    p = Path(path)
    text = p.read_bytes().decode("utf-8-sig", errors="replace")
    # Some .PEX files have <Version> sibling before <PlotEditorDocument>; wrap if needed
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        body = text[text.find("?>") + 2 :] if "?>" in text else text
        root = ET.fromstring(f"<PexRoot>{body}</PexRoot>")

    ver_el = root.find(".//Version")
    version = (ver_el.text or "").strip() if ver_el is not None else ""
    bounds: dict[str, float] = {}
    paper_b = root.find(".//Paper/Bounds")
    if paper_b is not None:
        for ch in paper_b:
            if ch.text:
                bounds[ch.tag.lower()] = float(ch.text.strip())

    frames: list[dict[str, Any]] = []
    for fr in root.findall(".//Frame"):
        nm = fr.find("Name")
        tp = fr.find("Content/type")
        frames.append({"name": (nm.text or "").strip() if nm is not None else "", "type": (tp.text or "").strip() if tp is not None else ""})

    return MicrominePlotLayout(path=p, format_kind="pex_xml", version=version, bounds=bounds, frames=frames)


def read_pel(path: Path | str) -> MicrominePlotLayout:
    """Read a legacy Micromine .PEL ASCII plot layout header."""
    p = Path(path)
    lines = p.read_text(encoding="cp1252", errors="replace").splitlines()
    version = lines[0].strip() if lines else ""
    bounds: dict[str, float] = {}
    for ln in lines[1:20]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            kl = k.strip().lower()
            if kl in ("xmin", "xmax", "ymin", "ymax"):
                try:
                    bounds[kl] = float(v.strip().split()[0])
                except ValueError:
                    pass
    return MicrominePlotLayout(path=p, format_kind="pel_ascii", version=version, bounds=bounds)
