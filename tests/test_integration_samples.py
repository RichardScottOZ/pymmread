"""Integration tests against real public Australian government Micromine samples.

Automatically skipped if ./micromine_samples/ has not been fetched yet via:
    python fetch_micromine_samples.py
"""

from __future__ import annotations

import math
from pathlib import Path

import pytest

import pymmread
from pymmread.unseen import scan_file

SAMPLES = Path(__file__).resolve().parent.parent / "micromine_samples"
pytestmark = pytest.mark.skipif(not SAMPLES.exists(), reason="Run fetch_micromine_samples.py first")


def test_all_real_tridb_wireframes_exact_area() -> None:
    tridbs = sorted((SAMPLES / "tridb").glob("*.tridb"))
    assert len(tridbs) == 4
    total_wfs = 0
    for p in tridbs:
        db = pymmread.read_tridb(p)
        total_wfs += len(db.wireframes)
        assert scan_file(p)["unseen_flags"] == []
        for wf in db.wireframes:
            assert wf.n_vertices > 0 and wf.n_triangles > 0
            assert int(wf.triangles.max()) < wf.n_vertices
            if wf.stored_bbox:
                for a, b in zip(wf.bbox, wf.stored_bbox):
                    assert math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-6)
            if wf.stored_surface_area and wf.stored_surface_area > 0:
                assert math.isclose(wf.surface_area(), wf.stored_surface_area, rel_tol=1e-12)
    assert total_wfs == 144


def test_all_real_legacy_jet_tdb_wireframes() -> None:
    expected = {
        "wa_foliations.tdb": ("jet4_tdb", 3),
        "wa_marda_ore.tdb": ("jet3_tdb", 4),
        "wa_marda_rock_model.tdb": ("jet3_tdb", 3),
        "wa_reptem_paleochannel.tdb": ("jet4_tdb", 1),
    }
    for name, (exp_c, exp_n) in expected.items():
        db = pymmread.read_tdb(SAMPLES / "tdb" / name)
        assert db.container == exp_c
        assert len(db.wireframes) == exp_n
        for wf in db.wireframes:
            assert wf.n_vertices > 0 and wf.n_triangles > 0
            assert int(wf.triangles.max()) < wf.n_vertices
            if wf.stored_bbox:
                for a, b in zip(wf.bbox, wf.stored_bbox):
                    assert math.isclose(a, b, rel_tol=1e-6, abs_tol=1e-3)


def test_all_real_grd_surfaces_exact_extents() -> None:
    for p in sorted((SAMPLES / "grd").glob("*.grd")):
        g = pymmread.read_grd(p)
        assert g.data.shape == (g.ny, g.nx)
        assert math.isclose(g.xmax - g.xmin, (g.nx - 1) * g.dx, rel_tol=1e-6, abs_tol=1e-4)
        assert math.isclose(g.ymax - g.ymin, (g.ny - 1) * g.dy, rel_tol=1e-6, abs_tol=1e-4)
        valid = g.data[~(g.data != g.data)]
        assert math.isclose(float(valid.min()), g.zmin, rel_tol=1e-5, abs_tol=1e-5)
        assert math.isclose(float(valid.max()), g.zmax, rel_tol=1e-5, abs_tol=1e-5)


def test_real_extended_dat_cross_validates_with_dhdb() -> None:
    dh = pymmread.read_dhdb(SAMPLES / "dhdb" / "qld_fletchers_awl_drilling.dhdb")
    collars = pymmread.read_dat(SAMPLES / "dat" / "qld_fa_dhcollars.dat")
    geol = pymmread.read_dat(SAMPLES / "dat" / "qld_fa_dhgeology.dat")

    assert collars.format_kind == "extended_4096"
    assert collars.n_rows == len(dh.holes) == 58
    assert collars.trailing_bytes == 0
    assert geol.n_rows == 1534 and geol.trailing_bytes == 0
    assert "ModifiedDate" in collars.column_names
    assert "Description1" in geol.column_names

    # Cross-check collar easting/northing/RL of hole 0
    col_idx = {c: i for i, c in enumerate(collars.column_names)}
    dh_by_id = {h["Hole ID1"]: h for h in dh.holes}
    for row in collars.rows[:10]:
        hid = row[col_idx["HoleNumber"]]
        assert hid in dh_by_id
        assert math.isclose(row[col_idx["Easting"]], dh_by_id[hid]["CollarEast"], abs_tol=1e-6)
        assert math.isclose(row[col_idx["Northing"]], dh_by_id[hid]["CollarNorth"], abs_tol=1e-6)


def test_real_legacy_dhdb_and_block_model_and_str_and_svy() -> None:
    dh_jet = pymmread.read_dhdb(SAMPLES / "dhdb" / "wa_marda_hs_db.dhdb")
    assert dh_jet.container == "jet3_dhdb"
    assert len(dh_jet.holes) == 201 and len(dh_jet.traces) == 201

    bm = pymmread.read_dat(SAMPLES / "dat" / "wa_marda_block_model_du_krig.dat")
    assert bm.n_rows == 1620 and bm.trailing_bytes == 0
    assert {"X", "_X", "Y", "_Y", "Z", "_Z", "AU1_PPM"}.issubset(bm.column_names)

    st = pymmread.read_str(SAMPLES / "str" / "wa_marda_oxidation.str")
    assert st.n_rows == 158 and st.trailing_bytes == 0

    svy = pymmread.read_dat(SAMPLES / "svy" / "nt_mlnsur.svy")
    assert svy.n_rows == 2605 and svy.trailing_bytes == 0
    assert "Hole No" in svy.column_names

    assert pymmread.detect_format(SAMPLES / "dat" / "nt_pits.dat") == "dbase3_not_micromine"
    pex = pymmread.read_pex(SAMPLES / "other" / "wa_reptem.pex")
    assert pex.version == "12.0.0.865" and len(pex.frames) == 14
    pel = pymmread.read_pel(SAMPLES / "other" / "wa_marda_geolbase.pel")
    assert "Version 1001 PE" in pel.version
