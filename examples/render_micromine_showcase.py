#!/usr/bin/env python3
"""Generate clean-room showcase figures directly from public Australian Micromine files
without any Micromine software installed.

Outputs:
  examples/figures/fletchers_awl_3d.png            (QLD .TRIDB v5 77 faults + .DHDB 58 drillholes)
  examples/figures/wa_wireframes_multi_era.png     (WA .TRIDB v4 63 ore bodies + Jet 3/4 legacy .TDB)
  examples/figures/marda_blockmodel_grd_val.png    (WA .DAT 3D kriging block model + .GRD + .TRIDB area validation)
"""

from __future__ import annotations

import pathlib
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from mpl_toolkits.mplot3d.art3d import Poly3DCollection

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import pymmread

MM = REPO / "micromine_samples"
OUT = REPO / "examples" / "figures"
OUT.mkdir(parents=True, exist_ok=True)


def _plot_wireframes_mpl(ax, wireframes, cmap_name: str = "tab20", alpha: float = 0.65, max_tris_per_wf: int = 800):
    cmap = plt.get_cmap(cmap_name)
    all_pts = []
    for idx, wf in enumerate(wireframes):
        if wf.n_vertices == 0 or wf.n_triangles == 0:
            continue
        tris = wf.triangles
        if len(tris) > max_tris_per_wf:
            step = max(1, len(tris) // max_tris_per_wf)
            tris = tris[::step]
        polys = wf.vertices[tris]
        color = cmap((idx % 20) / 20.0)
        coll = Poly3DCollection(polys, facecolor=color, edgecolor=(0.15, 0.15, 0.15, 0.18), linewidth=0.25, alpha=alpha)
        ax.add_collection3d(coll)
        all_pts.append(wf.vertices)
    if all_pts:
        pts = np.vstack(all_pts)
        ax.set_xlim(pts[:, 0].min(), pts[:, 0].max())
        ax.set_ylim(pts[:, 1].min(), pts[:, 1].max())
        ax.set_zlim(pts[:, 2].min(), pts[:, 2].max())


def render_fletchers_awl() -> None:
    """Figure 1: QLD GSQ CR126601 Fletchers Awl (.TRIDB v5 77 faults + SQLite .DHDB 58 drillholes)."""
    db = pymmread.read_tridb(MM / "tridb" / "qld_fa_faults.tridb")
    dh = pymmread.read_dhdb(MM / "dhdb" / "qld_fletchers_awl_drilling.dhdb")

    fig = plt.figure(figsize=(13, 6.2), dpi=160)
    fig.patch.set_facecolor("#0f172a")

    # Left: 3D Faults + Drillholes
    ax1 = fig.add_subplot(121, projection="3d")
    ax1.set_facecolor("#0f172a")
    _plot_wireframes_mpl(ax1, db.wireframes, cmap_name="turbo", alpha=0.55, max_tris_per_wf=250)
    for tr in dh.traces.values():
        ax1.plot(tr[:, 0], tr[:, 1], tr[:, 2], color="#facc15", linewidth=1.2, alpha=0.95)
    ax1.set_title(
        f"QLD GSQ CR126601 Fletchers Awl\n{len(db.wireframes)} Faults (.TRIDB v5) + {len(dh.traces)} Drillholes (.DHDB)",
        color="white",
        fontsize=11,
        pad=10,
    )
    ax1.set_xlabel("Easting (m)", color="#cbd5e1", fontsize=8)
    ax1.set_ylabel("Northing (m)", color="#cbd5e1", fontsize=8)
    ax1.set_zlabel("RL (m)", color="#cbd5e1", fontsize=8)
    ax1.tick_params(colors="#94a3b8", labelsize=7)
    ax1.view_init(elev=24, azim=-55)

    # Right: Plan view of faults + collars colored by drillhole total depth
    ax2 = fig.add_subplot(122)
    ax2.set_facecolor("#0f172a")
    for idx, wf in enumerate(db.wireframes):
        if wf.n_vertices == 0:
            continue
        ax2.scatter(wf.vertices[::4, 0], wf.vertices[::4, 1], s=1.2, alpha=0.35, color=plt.get_cmap("turbo")(idx / max(1, len(db.wireframes))))
    ce = [h["CollarEast"] for h in dh.holes]
    cn = [h["CollarNorth"] for h in dh.holes]
    cd = [h["Total Depth"] for h in dh.holes]
    sc = ax2.scatter(ce, cn, c=cd, cmap="plasma", s=28, edgecolors="white", linewidths=0.4, zorder=5)
    cb = fig.colorbar(sc, ax=ax2, fraction=0.046, pad=0.04)
    cb.set_label("Drillhole Total Depth (m)", color="#cbd5e1", fontsize=8)
    cb.ax.yaxis.set_tick_params(color="#cbd5e1", labelcolor="#cbd5e1", labelsize=7)
    ax2.set_title("Plan View: Fault Traces (.TRIDB) & Collars (.DHDB / Extended .DAT)", color="white", fontsize=11)
    ax2.set_xlabel("MGA55 Easting (m)", color="#cbd5e1", fontsize=8)
    ax2.set_ylabel("MGA55 Northing (m)", color="#cbd5e1", fontsize=8)
    ax2.tick_params(colors="#94a3b8", labelsize=7)
    ax2.set_aspect("equal", adjustable="datalim")
    ax2.grid(color="#334155", linestyle="--", linewidth=0.4, alpha=0.5)

    fig.tight_layout()
    fig.savefig(OUT / "fletchers_awl_3d.png", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Wrote {OUT / 'fletchers_awl_3d.png'}")


def render_multi_era_wireframes() -> None:
    """Figure 2: Multi-era WA WAMEX 3D Wireframes (.TRIDB v4 + Jet 3 .TDB + Jet 4 .TDB)."""
    tridb_v4 = pymmread.read_tridb(MM / "tridb" / "wa_ore_wn_2018.tridb")
    tdb_jet3 = pymmread.read_tdb(MM / "tdb" / "wa_marda_rock_model.tdb")
    tdb_jet4 = pymmread.read_tdb(MM / "tdb" / "wa_reptem_paleochannel.tdb")

    fig = plt.figure(figsize=(16.5, 5.4), dpi=160)
    fig.patch.set_facecolor("#0f172a")

    panels = [
        (131, tridb_v4.wireframes, f"WA WAMEX ORE_WN_2018.tridb\nSQLite .TRIDB v4 ({len(tridb_v4.wireframes)} Ore Solids)", "viridis", 22, -45),
        (132, tdb_jet3.wireframes, f"WA Marda Rock Model.tdb\nLegacy Jet 3 .TDB ({len(tdb_jet3.wireframes)} BIF Solids)", "Set2", 25, -60),
        (133, tdb_jet4.wireframes, f"WA REPTEM_Paleochannel.TDB\nLegacy Jet 4 .TDB ({tdb_jet4.wireframes[0].n_triangles:,} Tris)", "coolwarm", 30, -50),
    ]
    for sub, wfs, title, cmap, elev, azim in panels:
        ax = fig.add_subplot(sub, projection="3d")
        ax.set_facecolor("#0f172a")
        _plot_wireframes_mpl(ax, wfs, cmap_name=cmap, alpha=0.72, max_tris_per_wf=900)
        ax.set_title(title, color="white", fontsize=10, pad=10)
        ax.set_xlabel("X", color="#cbd5e1", fontsize=8, labelpad=6)
        ax.set_ylabel("Y", color="#cbd5e1", fontsize=8, labelpad=6)
        ax.set_zlabel("Z", color="#cbd5e1", fontsize=8, labelpad=4)
        ax.tick_params(colors="#94a3b8", labelsize=7)
        ax.view_init(elev=elev, azim=azim)

    fig.subplots_adjust(left=0.02, right=0.96, bottom=0.06, top=0.88, wspace=0.18)
    fig.savefig(OUT / "wa_wireframes_multi_era.png", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Wrote {OUT / 'wa_wireframes_multi_era.png'}")


def render_blockmodel_grd_validation() -> None:
    """Figure 3: WA Marda 3D Block Model (.DAT) + 2D Grid (.GRD) + Quantitative Validation."""
    bm = pymmread.read_dat(MM / "dat" / "wa_marda_block_model_du_krig.dat").to_dataframe()
    grd = pymmread.read_grd(MM / "grd" / "wa_marda_horisontal_fan.grd")

    # Collect surface-area residuals across ALL 4 .TRIDB files
    areas_stored, areas_calc, rel_errs = [], [], []
    for p in sorted((MM / "tridb").glob("*.tridb")):
        db = pymmread.read_tridb(p)
        for wf in db.wireframes:
            if wf.stored_surface_area and wf.stored_surface_area > 0:
                ca = wf.surface_area()
                areas_stored.append(wf.stored_surface_area)
                areas_calc.append(ca)
                rel_errs.append(abs(ca - wf.stored_surface_area) / wf.stored_surface_area)

    fig = plt.figure(figsize=(15, 4.9), dpi=160)
    fig.patch.set_facecolor("#0f172a")

    # Panel 1: 3D Block Model colored by AU1_PPM
    ax1 = fig.add_subplot(131, projection="3d")
    ax1.set_facecolor("#0f172a")
    sub = bm.dropna(subset=["X", "Y", "Z", "AU1_PPM"])
    sc1 = ax1.scatter(sub["X"], sub["Y"], sub["Z"], c=sub["AU1_PPM"], cmap="inferno", s=8, alpha=0.8)
    cb1 = fig.colorbar(sc1, ax=ax1, fraction=0.04, pad=0.08)
    cb1.set_label("Au (ppm)", color="#cbd5e1", fontsize=8)
    cb1.ax.yaxis.set_tick_params(color="#cbd5e1", labelcolor="#cbd5e1", labelsize=7)
    ax1.set_title(f"WA Marda 3D Kriging Block Model\n(.DAT, {len(bm):,} blocks, 0B tail)", color="white", fontsize=10)
    ax1.tick_params(colors="#94a3b8", labelsize=7)
    ax1.view_init(elev=22, azim=-50)

    # Panel 2: .GRD 2D surface
    ax2 = fig.add_subplot(132)
    ax2.set_facecolor("#0f172a")
    im = ax2.imshow(
        grd.data,
        extent=[grd.xmin, grd.xmax, grd.ymin, grd.ymax],
        origin="lower",
        cmap="viridis",
        aspect="auto",
    )
    cb2 = fig.colorbar(im, ax=ax2, fraction=0.046, pad=0.04)
    cb2.set_label("Grid Value", color="#cbd5e1", fontsize=8)
    cb2.ax.yaxis.set_tick_params(color="#cbd5e1", labelcolor="#cbd5e1", labelsize=7)
    ax2.set_title(f"WA Marda .GRD Surface ({grd.nx}x{grd.ny})\n592B float64 header ({grd.stale_tail_cells:,} stale tail ignored)", color="white", fontsize=10)
    ax2.set_xlabel("Local X", color="#cbd5e1", fontsize=8)
    ax2.set_ylabel("Local Y", color="#cbd5e1", fontsize=8)
    ax2.tick_params(colors="#94a3b8", labelsize=7)

    # Panel 3: Quantitative SurfaceArea validation
    ax3 = fig.add_subplot(133)
    ax3.set_facecolor("#0f172a")
    ax3.loglog(areas_stored, areas_calc, "o", color="#38bdf8", markersize=5, alpha=0.85, label=f"n = {len(areas_calc)} wireframes")
    lo, hi = min(areas_stored) * 0.5, max(areas_stored) * 2.0
    ax3.loglog([lo, hi], [lo, hi], "--", color="#facc15", linewidth=1.2, label="1:1 exact match")
    ax3.set_title(f".TRIDB Surface Area Validation (v4 & v5)\nMax rel. error = {max(rel_errs):.2e}", color="white", fontsize=10)
    ax3.set_xlabel("Stored GeneralInformation.SurfaceArea (m²)", color="#cbd5e1", fontsize=8)
    ax3.set_ylabel("Decoded Mesh Surface Area (m²)", color="#cbd5e1", fontsize=8)
    ax3.tick_params(colors="#94a3b8", labelsize=7)
    ax3.grid(color="#334155", linestyle="--", linewidth=0.4, alpha=0.5)
    leg = ax3.legend(facecolor="#1e293b", edgecolor="#475569", fontsize=8)
    for t in leg.get_texts():
        t.set_color("white")

    fig.tight_layout()
    fig.savefig(OUT / "marda_blockmodel_grd_validation.png", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"Wrote {OUT / 'marda_blockmodel_grd_validation.png'}")


if __name__ == "__main__":
    render_fletchers_awl()
    render_multi_era_wireframes()
    render_blockmodel_grd_validation()
