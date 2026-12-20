#!/usr/bin/env python3
"""
geo_export.py — Extension-dispatched exporters for Geoscience Analyst (.geoh5),
xarray/Zarr (.zarr), PyVista (.vti/.vtp/.vtr/.vtu), Parquet, and CSV.

Shared by lf_probe.py and mm_probe.py. Uses lazy imports so missing optional
dependencies only error if that specific output format is requested.
"""

from pathlib import Path
import numpy as np


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------

def _encode_referenced(series) -> tuple[np.ndarray, dict[int, str]] | None:
    """
    Encode a pandas Series of strings/categories into uint32 codes and a geoh5py
    value_map where 0 = 'Unknown' (blank/NaN) and 1..N = sorted unique labels.
    Returns None if the series has no non-empty values.
    """
    cleaned = series.fillna("").astype(str).str.strip().to_numpy()
    uniques = sorted(u for u in set(cleaned) if u != "")
    if not uniques:
        return None

    label_to_id = {label: idx for idx, label in enumerate(uniques, start=1)}
    value_map = {0: "Unknown", **{idx: label for label, idx in label_to_id.items()}}
    codes = np.fromiter(
        (label_to_id.get(s, 0) for s in cleaned),
        dtype=np.uint32,
        count=len(cleaned),
    )
    return codes, value_map


def _build_rectilinear_axes(
    df,
    xyz_cols: tuple[str, str, str],
    size_cols: tuple[str, str, str],
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """
    Reconstruct unique sorted cell edge arrays (x_edges, y_edges, z_edges) and
    0-based cell indices (ix, iy, iz) for a regular or rectilinear block model.
    Raises ValueError if the model is sub-blocked (overlapping/non-tensor edges).
    """
    edges = []
    indices = []
    for c_col, s_col in zip(xyz_cols, size_cols):
        centers = df[c_col].to_numpy(dtype=np.float64)
        sizes = df[s_col].to_numpy(dtype=np.float64)
        lo = np.round(centers - sizes / 2.0, 6)
        hi = np.round(centers + sizes / 2.0, 6)
        axis_edges = np.unique(np.concatenate([lo, hi]))

        i_lo = np.searchsorted(axis_edges, lo)
        i_hi = np.searchsorted(axis_edges, hi)
        if not np.all((i_hi - i_lo) == 1):
            raise ValueError(
                f"Axis '{c_col}' contains sub-blocks (variable intervals). "
                "Export to .vtu (PyVista UnstructuredGrid) to preserve sub-block geometry."
            )
        edges.append(axis_edges)
        indices.append(i_lo)

    return edges[0], edges[1], edges[2], indices[0], indices[1], indices[2]


# ---------------------------------------------------------------------------
# 1. 2D Grids (.GRD)
# ---------------------------------------------------------------------------

def export_grid(
    z_2d: np.ndarray,
    x0: float,
    y0: float,
    dx: float,
    dy: float,
    out_path: Path,
    name: str = "grid",
    crs: str | None = None,
) -> None:
    """
    Export a 2D (nrows, ncols) float64 grid (NaN for nodata) to:
      .zarr   -> xarray Dataset stored as Zarr
      .vti    -> PyVista ImageData
      .geoh5  -> Geoscience Analyst Grid2D
      .csv    -> XYZ CSV (for small grids)
    """
    ext = out_path.suffix.lower()
    nrows, ncols = z_2d.shape
    xs = x0 + np.arange(ncols) * dx
    ys = y0 + np.arange(nrows) * dy

    if ext == ".zarr":
        import xarray as xr

        ds = xr.Dataset(
            {name: (("y", "x"), z_2d)},
            coords={"x": xs, "y": ys},
            attrs={"dx": dx, "dy": dy, **({"crs": crs} if crs else {})},
        )
        ds.to_zarr(out_path, mode="w")

    elif ext in (".vti", ".vtk"):
        import pyvista as pv

        grid = pv.ImageData(
            dimensions=(ncols, nrows, 1),
            spacing=(dx, dy, 1.0),
            origin=(x0, y0, 0.0),
        )
        grid.point_data[name] = z_2d.T.ravel(order="F")
        grid.save(out_path)

    elif ext == ".geoh5":
        from geoh5py.objects import Grid2D
        from geoh5py.workspace import Workspace

        with Workspace.create(out_path) as ws:
            g2d = Grid2D.create(
                ws,
                name=name,
                origin=[x0, y0, 0.0],
                u_cell_size=dx,
                v_cell_size=dy,
                u_count=ncols,
                v_count=nrows,
            )
            g2d.add_data({name: {"values": z_2d.ravel()}})

    elif ext == ".csv":
        import pandas as pd

        xx, yy = np.meshgrid(xs, ys)
        mask = np.isfinite(z_2d)
        df = pd.DataFrame({"X": xx[mask], "Y": yy[mask], "Z": z_2d[mask]})
        df.to_csv(out_path, index=False)

    else:
        raise ValueError(f"Unsupported grid export extension: {ext} (use .zarr, .vti, .geoh5, or .csv)")


# ---------------------------------------------------------------------------
# 2. Triangulated Meshes (.msh, .TRIDB, .TDB)
# ---------------------------------------------------------------------------

def export_mesh(
    vertices: np.ndarray,
    triangles: np.ndarray,
    out_path: Path,
    name: str = "surface",
    point_data: dict[str, np.ndarray] | None = None,
    cell_data: dict[str, np.ndarray] | None = None,
) -> None:
    """
    Export a triangulated mesh (vertices: Nx3 float, triangles: Mx3 int) to:
      .geoh5                    -> Geoscience Analyst Surface
      .vtp / .vtk / .ply / .obj -> PyVista PolyData
    """
    ext = out_path.suffix.lower()
    verts = np.asarray(vertices, dtype=np.float64)
    tris = np.asarray(triangles, dtype=np.int32)

    if ext == ".geoh5":
        from geoh5py.objects import Surface
        from geoh5py.workspace import Workspace

        with Workspace.create(out_path) as ws:
            surf = Surface.create(ws, name=name, vertices=verts, cells=tris)
            if point_data:
                surf.add_data({k: {"values": np.asarray(v)} for k, v in point_data.items()})
            if cell_data:
                surf.add_data(
                    {k: {"values": np.asarray(v), "association": "CELL"} for k, v in cell_data.items()}
                )

    elif ext in (".vtp", ".vtk", ".ply", ".obj"):
        import pyvista as pv

        faces = np.hstack([np.full((len(tris), 1), 3, dtype=np.int32), tris]).ravel()
        mesh = pv.PolyData(verts, faces)
        for k, v in (point_data or {}).items():
            mesh.point_data[k] = np.asarray(v)
        for k, v in (cell_data or {}).items():
            mesh.cell_data[k] = np.asarray(v)
        mesh.save(out_path)

    else:
        raise ValueError(f"Unsupported mesh export extension: {ext} (use .geoh5, .vtp, .vtk, .ply, or .obj)")


# ---------------------------------------------------------------------------
# 3. Tables & Point Clouds (.DAT, .SVY, Collars/Assays)
# ---------------------------------------------------------------------------

def export_table_or_points(
    df,
    out_path: Path,
    xyz_cols: tuple[str, str, str] | None = None,
    name: str = "points",
    numeric_only: bool = False,
) -> None:
    """
    Export a pandas DataFrame to:
      .parquet -> Apache Parquet (ideal for large tables)
      .csv     -> CSV (for small tables)
      .vtp     -> PyVista PolyData point cloud (requires xyz_cols)
      .geoh5   -> Geoscience Analyst Points (requires xyz_cols; strings -> ReferencedData)
    """
    ext = out_path.suffix.lower()

    if ext == ".parquet":
        df.to_parquet(out_path, index=False)
        return
    if ext == ".csv":
        df.to_csv(out_path, index=False)
        return

    if not xyz_cols:
        raise ValueError(f"Exporting to {ext} requires xyz_cols=(x_col, y_col, z_col).")

    coords = df[list(xyz_cols)].to_numpy(dtype=np.float64)
    attr_cols = [c for c in df.columns if c not in xyz_cols]
    if numeric_only:
        attr_cols = [c for c in attr_cols if np.issubdtype(df[c].dtype, np.number)]

    if ext in (".vtp", ".vtk"):
        import pyvista as pv

        cloud = pv.PolyData(coords)
        for col in attr_cols:
            cloud.point_data[col] = df[col].to_numpy()
        cloud.save(out_path)

    elif ext == ".geoh5":
        from geoh5py.objects import Points
        from geoh5py.workspace import Workspace

        with Workspace.create(out_path) as ws:
            pts = Points.create(ws, name=name, vertices=coords)
            for col in attr_cols:
                vals = df[col].to_numpy()
                if np.issubdtype(vals.dtype, np.number):
                    pts.add_data({col: {"values": vals.astype(np.float64)}})
                else:
                    encoded = _encode_referenced(df[col])
                    if encoded is not None:
                        codes, value_map = encoded
                        pts.add_data(
                            {
                                col: {
                                    "type": "referenced",
                                    "values": codes,
                                    "value_map": value_map,
                                }
                            }
                        )
    else:
        raise ValueError(f"Unsupported table/point export extension: {ext}")


# ---------------------------------------------------------------------------
# 4. 3D Block Models (Regular, Rectilinear & Sub-blocked .DAT)
# ---------------------------------------------------------------------------

def export_block_model(
    df,
    out_path: Path,
    xyz_cols: tuple[str, str, str] = ("EAST", "NORTH", "RL"),
    size_cols: tuple[str, str, str] = ("_EAST", "_NORTH", "_RL"),
    name: str = "block_model",
    numeric_only: bool = False,
) -> None:
    """
    Export a Micromine .DAT block model DataFrame to:
      .vtu   -> PyVista UnstructuredGrid (VTK_HEXAHEDRON; supports sub-blocked models)
      .vtr   -> PyVista RectilinearGrid (regular/rectilinear models)
      .geoh5 -> Geoscience Analyst BlockModel (regular/rectilinear; strings -> ReferencedData)
      .zarr  -> 3D xarray Dataset stored as Zarr (regular/rectilinear models)
    """
    ext = out_path.suffix.lower()
    geom_cols = set(xyz_cols) | set(size_cols)
    attr_cols = [c for c in df.columns if c not in geom_cols]
    if numeric_only:
        attr_cols = [c for c in attr_cols if np.issubdtype(df[c].dtype, np.number)]

    # Arbitrary / sub-blocked hexahedral UnstructuredGrid (.vtu)
    if ext == ".vtu":
        import pyvista as pv

        n = len(df)
        x = df[xyz_cols[0]].to_numpy(dtype=np.float64)
        y = df[xyz_cols[1]].to_numpy(dtype=np.float64)
        z = df[xyz_cols[2]].to_numpy(dtype=np.float64)
        hx = df[size_cols[0]].to_numpy(dtype=np.float64) * 0.5
        hy = df[size_cols[1]].to_numpy(dtype=np.float64) * 0.5
        hz = df[size_cols[2]].to_numpy(dtype=np.float64) * 0.5

        ox = np.array([-1, 1, 1, -1, -1, 1, 1, -1], dtype=np.float64)
        oy = np.array([-1, -1, 1, 1, -1, -1, 1, 1], dtype=np.float64)
        oz = np.array([-1, -1, -1, -1, 1, 1, 1, 1], dtype=np.float64)

        pts = np.empty((n, 8, 3), dtype=np.float64)
        pts[:, :, 0] = x[:, None] + hx[:, None] * ox[None, :]
        pts[:, :, 1] = y[:, None] + hy[:, None] * oy[None, :]
        pts[:, :, 2] = z[:, None] + hz[:, None] * oz[None, :]
        pts = pts.reshape(-1, 3)

        conn = np.arange(n * 8, dtype=np.int64).reshape(n, 8)
        cells = np.hstack([np.full((n, 1), 8, dtype=np.int64), conn]).ravel()
        celltypes = np.full(n, pv.CellType.HEXAHEDRON, dtype=np.uint8)

        grid = pv.UnstructuredGrid(cells, celltypes, pts)
        for col in attr_cols:
            grid.cell_data[col] = df[col].to_numpy()
        grid.save(out_path)
        return

    # Regular / rectilinear formats (.vtr, .geoh5, .zarr)
    x_edges, y_edges, z_edges, ix, iy, iz = _build_rectilinear_axes(df, xyz_cols, size_cols)
    nx, ny, nz = len(x_edges) - 1, len(y_edges) - 1, len(z_edges) - 1

    def _to_3d_array(series):
        vals = series.to_numpy()
        if np.issubdtype(vals.dtype, np.number):
            arr = np.full((nx, ny, nz), np.nan, dtype=np.float64)
            arr[ix, iy, iz] = vals.astype(np.float64)
            return arr
        arr = np.full((nx, ny, nz), "", dtype=object)
        arr[ix, iy, iz] = vals.astype(str)
        return arr

    if ext == ".vtr":
        import pyvista as pv

        grid = pv.RectilinearGrid(x_edges, y_edges, z_edges)
        for col in attr_cols:
            grid.cell_data[col] = _to_3d_array(df[col]).ravel(order="F")
        grid.save(out_path)

    elif ext == ".geoh5":
        from geoh5py.objects import BlockModel
        from geoh5py.workspace import Workspace

        origin = [float(x_edges[0]), float(y_edges[0]), float(z_edges[0])]
        u_delim = x_edges - x_edges[0]
        v_delim = y_edges - y_edges[0]
        z_delim = z_edges - z_edges[0]

        with Workspace.create(out_path) as ws:
            bm = BlockModel.create(
                ws,
                name=name,
                origin=origin,
                u_cell_delimiters=u_delim,
                v_cell_delimiters=v_delim,
                z_cell_delimiters=z_delim,
            )
            c = bm.centroids
            bx = np.clip(np.searchsorted(x_edges, c[:, 0]) - 1, 0, nx - 1)
            by = np.clip(np.searchsorted(y_edges, c[:, 1]) - 1, 0, ny - 1)
            bz = np.clip(np.searchsorted(z_edges, c[:, 2]) - 1, 0, nz - 1)

            for col in attr_cols:
                vals = df[col].to_numpy()
                if np.issubdtype(vals.dtype, np.number):
                    arr = _to_3d_array(df[col])
                    bm.add_data({col: {"values": arr[bx, by, bz]}})
                else:
                    encoded = _encode_referenced(df[col])
                    if encoded is not None:
                        codes_1d, value_map = encoded
                        arr_codes = np.zeros((nx, ny, nz), dtype=np.uint32)
                        arr_codes[ix, iy, iz] = codes_1d
                        bm.add_data(
                            {
                                col: {
                                    "type": "referenced",
                                    "values": arr_codes[bx, by, bz],
                                    "value_map": value_map,
                                }
                            }
                        )

    elif ext == ".zarr":
        import xarray as xr

        xc = 0.5 * (x_edges[:-1] + x_edges[1:])
        yc = 0.5 * (y_edges[:-1] + y_edges[1:])
        zc = 0.5 * (z_edges[:-1] + z_edges[1:])
        data_vars = {col: (("x", "y", "z"), _to_3d_array(df[col])) for col in attr_cols}
        ds = xr.Dataset(data_vars, coords={"x": xc, "y": yc, "z": zc})
        ds.to_zarr(out_path, mode="w")

    else:
        raise ValueError(f"Unsupported block model extension: {ext} (use .vtu, .vtr, .geoh5, or .zarr)")


# ---------------------------------------------------------------------------
# 5. Polylines / Strings (.STR)
# ---------------------------------------------------------------------------

def export_strings(
    df,
    out_path: Path,
    xyz_cols: tuple[str, str, str] = ("EAST", "NORTH", "RL"),
    join_col: str = "JOIN",
    name: str = "strings",
    numeric_only: bool = False,
    closed: bool = False,
) -> None:
    """
    Export a Micromine .STR DataFrame grouped by consecutive runs of `join_col` to:
      .geoh5       -> Geoscience Analyst Curve (distinct parts + ReferencedData for strings)
      .vtp / .vtk  -> PyVista PolyData polylines
    """
    ext = out_path.suffix.lower()
    if join_col not in df.columns:
        raise ValueError(f"Join column '{join_col}' not found in DataFrame columns: {list(df.columns)}")

    coords = df[list(xyz_cols)].to_numpy(dtype=np.float64)
    attr_cols = [c for c in df.columns if c not in xyz_cols]
    if numeric_only:
        attr_cols = [c for c in attr_cols if np.issubdtype(df[c].dtype, np.number)]

    run_ids = (df[join_col] != df[join_col].shift()).cumsum().to_numpy()
    runs = [np.flatnonzero(run_ids == r) for r in np.unique(run_ids)]

    if ext in (".vtp", ".vtk"):
        import pyvista as pv

        line_chunks = []
        for idxs in runs:
            if len(idxs) < 2:
                continue
            pts_idx = list(idxs)
            if closed and len(pts_idx) >= 3 and pts_idx[0] != pts_idx[-1]:
                pts_idx.append(pts_idx[0])
            line_chunks.append(np.array([len(pts_idx), *pts_idx], dtype=np.int64))

        lines = np.concatenate(line_chunks) if line_chunks else np.empty(0, dtype=np.int64)
        poly = pv.PolyData(coords, lines=lines)
        for col in attr_cols:
            poly.point_data[col] = df[col].to_numpy()
        poly.save(out_path)

    elif ext == ".geoh5":
        from geoh5py.objects import Curve
        from geoh5py.workspace import Workspace

        seg_chunks = []
        parts = np.zeros(len(coords), dtype=np.int32)

        for part_id, idxs in enumerate(runs):
            parts[idxs] = part_id
            if len(idxs) < 2:
                continue
            seg = np.column_stack([idxs[:-1], idxs[1:]])
            if closed and len(idxs) >= 3 and idxs[0] != idxs[-1]:
                seg = np.vstack([seg, [idxs[-1], idxs[0]]])
            seg_chunks.append(seg)

        cells = np.vstack(seg_chunks).astype(np.uint32) if seg_chunks else np.empty((0, 2), dtype=np.uint32)

        with Workspace.create(out_path) as ws:
            curve = Curve.create(
                ws,
                name=name,
                vertices=coords,
                cells=cells,
                parts=parts,
            )
            for col in attr_cols:
                vals = df[col].to_numpy()
                if np.issubdtype(vals.dtype, np.number):
                    curve.add_data({col: {"values": vals.astype(np.float64)}})
                else:
                    encoded = _encode_referenced(df[col])
                    if encoded is not None:
                        codes, value_map = encoded
                        curve.add_data(
                            {
                                col: {
                                    "type": "referenced",
                                    "values": codes,
                                    "value_map": value_map,
                                }
                            }
                        )
    else:
        raise ValueError(f"Unsupported string export extension: {ext} (use .geoh5, .vtp, or .vtk)")