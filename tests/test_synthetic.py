"""Synthetic unit tests for pymmread (runs cleanly in CI with zero downloaded samples)."""

from __future__ import annotations

import math
import sqlite3
import struct
from pathlib import Path

import numpy as np
import pytest

import pymmread
from pymmread.readers import (
    EXTENDED_DAT_MAGIC,
    GRD_HEADER_SIZE,
    GRD_NODATA,
    decode_tdb_geometry_blob,
    decode_tridb_geometry_blob,
)
from pymmread.unseen import scan_file


def _pack_tlv(tag: int, payload: bytes) -> bytes:
    return struct.pack("<QQ", len(payload), tag) + payload


def test_tridb_v4_and_v5_roundtrip(tmp_path: Path) -> None:
    verts = np.array([[0.0, 0.0, 0.0], [10.0, 0.0, 0.0], [0.0, 20.0, 0.0]], dtype="<f8")
    tris = np.array([[0, 1, 2]], dtype="<u4")
    guid = "12345678-1234-5678-1234-567812345678"

    blob_v4 = (
        struct.pack("<II", 0xFFFFFFFF, 0x00040000)
        + _pack_tlv(1, verts[:, 0].tobytes())
        + _pack_tlv(2, verts[:, 1].tobytes())
        + _pack_tlv(3, verts[:, 2].tobytes())
        + _pack_tlv(4, tris.tobytes())
    )
    blob_v5 = (
        struct.pack("<II", 0xFFFFFFFF, 0x00050000)
        + _pack_tlv(9, guid.encode("ascii"))
        + _pack_tlv(1, verts[:, 0].tobytes())
        + _pack_tlv(2, verts[:, 1].tobytes())
        + _pack_tlv(3, verts[:, 2].tobytes())
        + _pack_tlv(4, tris.tobytes())
    )

    p = tmp_path / "synthetic.tridb"
    con = sqlite3.connect(p)
    con.execute(
        "CREATE TABLE GeneralInformation (ID INTEGER PRIMARY KEY, Name TEXT, Code TEXT, Title TEXT, "
        "Colour INTEGER, XMinimum REAL, XMaximum REAL, YMinimum REAL, YMaximum REAL, ZMinimum REAL, ZMaximum REAL, "
        "Volume REAL, SurfaceArea REAL)"
    )
    con.execute("CREATE TABLE Geometry (ID INTEGER PRIMARY KEY, Geometry BLOB)")
    con.execute(
        "INSERT INTO GeneralInformation VALUES (1,'TriV4','ORE','T1',255,0,10,0,20,0,0,0,100.0)"
    )
    con.execute(
        "INSERT INTO GeneralInformation VALUES (2,'TriV5','FLT','T2',65280,0,10,0,20,0,0,0,100.0)"
    )
    con.execute("INSERT INTO Geometry VALUES (1, ?)", (blob_v4,))
    con.execute("INSERT INTO Geometry VALUES (2, ?)", (blob_v5,))
    con.commit()
    con.close()

    assert pymmread.detect_format(p) == "tridb_sqlite"
    db = pymmread.read_tridb(p)
    assert len(db.wireframes) == 2
    w4, w5 = db.wireframes
    assert w4.format_version == "0x00040000"
    assert w5.format_version == "0x00050000"
    assert w5.guid == guid
    assert math.isclose(w4.surface_area(), 100.0, rel_tol=1e-12)
    assert math.isclose(w5.surface_area(), 100.0, rel_tol=1e-12)
    np.testing.assert_allclose(w5.vertices, verts)
    np.testing.assert_array_equal(w5.triangles, tris)

    u = scan_file(p)
    assert u["unseen_flags"] == []
    assert u["tridb_tlv_tags"] == [1, 2, 3, 4, 9]


def test_tdb_geometry_blob_with_triangle_attr() -> None:
    verts = np.array([[1.0, 2.0, 3.0], [4.0, 2.0, 3.0], [1.0, 6.0, 3.0]], dtype="<f8")
    blob = bytearray()
    blob.extend(struct.pack("<II", 0, 1))  # 0 point attrs, 1 tri attr
    blob.extend(struct.pack("<I", 6) + b"COLOUR" + struct.pack("<III", 1, 20, 0))
    blob.extend(struct.pack("<I", 3) + verts.tobytes())
    blob.extend(struct.pack("<I", 1))
    blob.extend(struct.pack("<3I", 0, 1, 2))
    blob.extend(struct.pack("<I", 3) + b"RED")

    v, t, pa, ta = decode_tdb_geometry_blob(bytes(blob))
    np.testing.assert_allclose(v, verts)
    np.testing.assert_array_equal(t, np.array([[0, 1, 2]], dtype=np.uint32))
    assert pa == {}
    assert ta == {"COLOUR": ["RED"]}


def test_grd_with_stale_overwrite_tail_and_nodata(tmp_path: Path) -> None:
    nx, ny = 4, 3
    grid = np.arange(nx * ny, dtype="<f8").reshape(ny, nx)
    grid[0, 1] = GRD_NODATA
    hdr = struct.pack("<10d", float(nx), float(ny), 2.5, 5.0, 100.0, 107.5, 200.0, 210.0, 0.0, 11.0)
    hdr += b"\x00" * (GRD_HEADER_SIZE - len(hdr))
    stale_tail = np.full(7, 9999.0, dtype="<f8").tobytes()
    p = tmp_path / "test.grd"
    p.write_bytes(hdr + grid.tobytes() + stale_tail)

    assert pymmread.detect_format(p) == "grd_592"
    g = pymmread.read_grd(p)
    assert (g.nx, g.ny) == (4, 3)
    assert g.stale_tail_cells == 7
    assert math.isnan(g.data[0, 1])
    assert g.data[2, 3] == 11.0
    assert scan_file(p)["unseen_flags"] == []


def test_dat_standard_fixed_columns_and_spaces(tmp_path: Path) -> None:
    content = (
        "Synthetic Standard DAT                  \r\n"
        "3   VARIABLES\r\n"
        "Hole No   C  6  0\r\n"
        "CUM_TONNESN 10  2\r\n"
        "DescriptioC 10  0\r\n"
        "DH001     123.45Alpha     \r\n"
        "DH002           Beta      \r\n"
    ).encode("ascii")
    p = tmp_path / "std.dat"
    p.write_bytes(content)

    assert pymmread.detect_format(p) == "dat_standard"
    t = pymmread.read_dat(p)
    assert t.column_names == ["Hole No", "CUM_TONNES", "Descriptio"]
    assert t.n_rows == 2
    assert t.trailing_bytes == 0
    assert t.rows[0] == ["DH001", 123.45, "Alpha"]
    assert t.rows[1][0] == "DH002" and math.isnan(t.rows[1][1]) and t.rows[1][2] == "Beta"


def test_dat_extended_4096_with_binary_0x1a_and_long_names(tmp_path: Path) -> None:
    xml = (
        b'<?xml version="1.0" encoding="utf-8"?><metadata version="1.0">'
        b'<meta-object type="encoding"><data codepage="ibm-5348_P100-1997"/></meta-object></metadata>'
    )
    page0 = EXTENDED_DAT_MAGIC + b"\x07\x1a\x01\r\n" + xml
    page0 = page0.ljust(4096, b"\x00")
    vars_hdr = (
        "3   VARIABLES\r\n"
        "RowNo     S  2  0\r\n"
        "VeryLongNaR  8  3|VeryLongNameCoordinate\r\n"
        "Code      C  4  0\r\n"
    ).encode("ascii")
    # Row 0 has RowNo=26 (0x1A 0x00) to verify we do NOT stop on binary 0x1A!
    r0 = struct.pack("<hd", 26, 1234.5) + b"GOLD" + b"\r\n"
    r1 = struct.pack("<hd", 27, 5678.25) + b"IRON" + b"\r\n"
    p = tmp_path / "ext.dat"
    p.write_bytes(page0 + vars_hdr + r0 + r1)

    assert pymmread.detect_format(p) == "dat_extended_4096"
    t = pymmread.read_dat(p)
    assert t.column_names == ["RowNo", "VeryLongNameCoordinate", "Code"]
    assert t.n_rows == 2
    assert t.trailing_bytes == 0
    assert t.rows[0] == [26, 1234.5, "GOLD"]
    assert t.rows[1] == [27, 5678.25, "IRON"]
    assert scan_file(p)["has_pipe_long_names"] is True


def test_dhdb_sqlite_and_dbase3_rejection(tmp_path: Path) -> None:
    p = tmp_path / "holes.dhdb"
    con = sqlite3.connect(p)
    con.execute('CREATE TABLE HoleInfo ("Hole ID1" TEXT, "Unique Drill Hole Num" INTEGER, CollarEast REAL, CollarNorth REAL, CollarRL REAL, "Total Depth" REAL)')
    con.execute('CREATE TABLE HoleTraces ("Unique Drill Hole Num" INTEGER, Northing REAL, Easting REAL, RL REAL, Depth REAL)')
    con.execute("INSERT INTO HoleInfo VALUES ('H1', 0, 500.0, 6000.0, 100.0, 50.0)")
    con.execute("INSERT INTO HoleTraces VALUES (0, 6000.0, 500.0, 100.0, 0.0)")
    con.execute("INSERT INTO HoleTraces VALUES (0, 6000.0, 500.0, 50.0, 50.0)")
    con.commit()
    con.close()

    dh = pymmread.read_dhdb(p)
    assert dh.container == "sqlite_dhdb"
    assert len(dh.holes) == 1
    assert dh.traces[0].shape == (2, 4)

    # Synthetic dBase III header disguised as .dat
    dbf = bytearray(65)
    dbf[0], dbf[1], dbf[2], dbf[3] = 0x03, 98, 3, 19
    struct.pack_into("<H", dbf, 8, 65)
    dbf[64] = 0x0D
    p_dbf = tmp_path / "mapinfo.dat"
    p_dbf.write_bytes(bytes(dbf))
    assert pymmread.detect_format(p_dbf) == "dbase3_not_micromine"
    with pytest.raises(ValueError, match="dBase III"):
        pymmread.read_dat(p_dbf)


def test_decode_tridb_bad_marker() -> None:
    with pytest.raises(ValueError, match="Unexpected TRIDB Geometry marker"):
        decode_tridb_geometry_blob(b"\x00\x00\x00\x00\x00\x00\x05\x00")
