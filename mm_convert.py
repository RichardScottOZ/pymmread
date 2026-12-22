#!/usr/bin/env python3
"""mm_convert.py — Open-format converter for Micromine binary files (.tridb, .tdb, .grd, .dat, .str, .dhdb).

Exports directly to PyVista/VTK (.vtp/.vtm/.vti/.vtr/.vtu), Geoscience Analyst (.geoh5),
Wavefront (.obj), PLY (.ply), Zarr (.zarr), Parquet (.parquet), or CSV (.csv) without any
Micromine software installed.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np

from geo_export import export_block_model, export_grid, export_mesh, export_strings, export_table_or_points
from pymmread import detect_format, read_dat, read_dhdb, read_grd, read_tdb, read_tridb


def wireframes_to_pyvista(path: Path | str):
    """Load all 3D wireframes from a .TRIDB or .TDB into a PyVista MultiBlock."""
    import pyvista as pv

    p = Path(path)
    db = read_tridb(p) if p.suffix.lower() == ".tridb" else read_tdb(p)
    mb = pv.MultiBlock()
    for wf in db.wireframes:
        if wf.n_vertices == 0 or wf.n_triangles == 0:
            continue
        faces = np.hstack([np.full((wf.n_triangles, 1), 3, dtype=np.int32), wf.triangles.astype(np.int32)]).ravel()
        mesh = pv.PolyData(wf.vertices, faces)
        if wf.colour is not None:
            mesh.field_data["colour"] = np.array([wf.colour], dtype=np.int64)
        mb[wf.name or f"wf_{wf.id}"] = mesh
    return mb


def convert_file(in_path: Path, out_path: Path, mode: str = "auto") -> None:
    fmt = detect_format(in_path)
    ext_out = out_path.suffix.lower()

    if fmt in ("tridb_sqlite", "tdb_jet3", "tdb_jet4"):
        db = read_tridb(in_path) if fmt == "tridb_sqlite" else read_tdb(in_path)
        if ext_out == ".vtm":
            mb = wireframes_to_pyvista(in_path)
            mb.save(out_path)
            print(f"Exported {len(db.wireframes)} wireframes -> {out_path}")
            return
        if ext_out == ".geoh5":
            from geoh5py.objects import Surface
            from geoh5py.workspace import Workspace

            with Workspace.create(out_path) as ws:
                for wf in db.wireframes:
                    if wf.n_vertices > 0 and wf.n_triangles > 0:
                        Surface.create(ws, name=wf.name or f"wf_{wf.id}", vertices=wf.vertices, cells=wf.triangles)
            print(f"Exported {len(db.wireframes)} wireframes -> {out_path}")
            return
        # Single-mesh or directory export (.vtp/.obj/.ply)
        if len(db.wireframes) == 1 and ext_out in (".vtp", ".vtk", ".obj", ".ply"):
            wf = db.wireframes[0]
            export_mesh(wf.vertices, wf.triangles, out_path, name=wf.name)
            print(f"Exported '{wf.name}' ({wf.n_vertices:,} verts, {wf.n_triangles:,} tris) -> {out_path}")
            return
        out_dir = out_path if not ext_out else out_path.with_suffix("")
        out_dir.mkdir(parents=True, exist_ok=True)
        mesh_ext = ext_out if ext_out in (".vtp", ".vtk", ".obj", ".ply") else ".vtp"
        for wf in db.wireframes:
            if wf.n_vertices == 0 or wf.n_triangles == 0:
                continue
            safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in (wf.name or f"wf_{wf.id}"))[:80]
            export_mesh(wf.vertices, wf.triangles, out_dir / f"{wf.id:03d}_{safe}{mesh_ext}", name=wf.name)
        print(f"Exported {len(db.wireframes)} wireframes -> {out_dir}/")
        return

    if fmt == "grd_592":
        g = read_grd(in_path)
        export_grid(g.data, g.xmin, g.ymin, g.dx, g.dy, out_path, name=in_path.stem)
        print(f"Exported .GRD ({g.nx}x{g.ny}) -> {out_path}")
        return

    if fmt in ("dat_standard", "dat_extended_4096"):
        tbl = read_dat(in_path)
        df = tbl.to_dataframe()
        cols = set(df.columns)
        # Detect XYZ & block size columns automatically
        if {"X", "Y", "Z"}.issubset(cols):
            xyz = ("X", "Y", "Z")
            sz = ("_X", "_Y", "_Z")
        elif {"EAST", "NORTH", "RL"}.issubset(cols):
            xyz = ("EAST", "NORTH", "RL")
            sz = ("_EAST", "_NORTH", "_RL")
        elif {"Easting", "Northing", "RL"}.issubset(cols):
            xyz = ("Easting", "Northing", "RL")
            sz = ("_Easting", "_Northing", "_RL")
        else:
            xyz = ("EAST", "NORTH", "RL")
            sz = ("_EAST", "_NORTH", "_RL")

        eff_mode = mode
        if eff_mode == "auto":
            if ext_out in (".csv", ".parquet"):
                eff_mode = "table"
            elif set(sz).issubset(cols) or ext_out in (".vtu", ".vtr", ".zarr"):
                eff_mode = "block-model"
            elif in_path.suffix.lower() == ".str" and "JOIN" in cols:
                eff_mode = "strings"
            else:
                eff_mode = "table"

        if eff_mode == "block-model":
            export_block_model(df, out_path, xyz_cols=xyz, size_cols=sz, name=in_path.stem)
        elif eff_mode == "strings":
            export_strings(df, out_path, xyz_cols=xyz, join_col="JOIN", name=in_path.stem)
        else:
            export_table_or_points(df, out_path, xyz_cols=xyz if ext_out not in (".csv", ".parquet") else None, name=in_path.stem)
        print(f"Exported {tbl.n_rows:,} rows ({eff_mode}) -> {out_path}")
        return

    if fmt in ("dhdb_sqlite", "dhdb_jet3", "dhdb_jet4"):
        dh = read_dhdb(in_path)
        if ext_out in (".csv", ".parquet"):
            import pandas as pd

            df = pd.DataFrame(dh.holes)
            export_table_or_points(df, out_path, xyz_cols=None, name=in_path.stem)
            print(f"Exported {len(dh.holes)} drillholes -> {out_path}")
            return
        if ext_out in (".vtp", ".vtk"):
            import pyvista as pv

            pts_list, line_chunks, depth_vals = [], [], []
            offset = 0
            for _, tr in sorted(dh.traces.items()):
                if len(tr) < 2:
                    continue
                pts_list.append(tr[:, :3])
                depth_vals.append(tr[:, 3])
                line_chunks.append(np.array([len(tr), *range(offset, offset + len(tr))], dtype=np.int64))
                offset += len(tr)
            pts = np.vstack(pts_list) if pts_list else np.empty((0, 3))
            lines = np.concatenate(line_chunks) if line_chunks else np.empty(0, dtype=np.int64)
            poly = pv.PolyData(pts, lines=lines)
            if depth_vals:
                poly.point_data["Depth"] = np.concatenate(depth_vals)
            poly.save(out_path)
            print(f"Exported {len(dh.traces)} 3D drillhole traces -> {out_path}")
            return
        raise ValueError(f"Unsupported output extension {ext_out} for .DHDB (use .vtp, .csv, or .parquet).")

    raise ValueError(f"Unsupported input format '{fmt}' for {in_path.name}.")


def main() -> None:
    ap = argparse.ArgumentParser(description="Convert Micromine binary files to open geoscience formats")
    ap.add_argument("input", type=Path)
    ap.add_argument("--out", "-o", type=Path, required=True)
    ap.add_argument("--mode", choices=["auto", "table", "block-model", "strings"], default="auto")
    args = ap.parse_args()
    convert_file(args.input, args.out, mode=args.mode)


if __name__ == "__main__":
    main()
