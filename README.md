# `pymmread` — Clean-Room Micromine Binary Format Reader & Converter

[![CI](https://github.com/RichardScottOZ/pymmread/actions/workflows/ci.yml/badge.svg)](https://github.com/RichardScottOZ/pymmread/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A clean-room Python reader, triage toolkit, and open-format converter (**PyVista / VTK**, **GeoH5**, **Zarr**, **Parquet**, **OBJ / PLY**, **CSV**) for Micromine binary and structured formats (`.tridb` v4/v5, legacy Jet 3/Jet 4 `.tdb`, `.grd`, Standard & Extended 4096-byte XML `.dat` / `.str` / `.svy`, SQLite & Jet `.dhdb`, `.pex`, and `.pel`).

> [!IMPORTANT]
> **Clean-Room & Non-Affiliation Notice:** This project has **no affiliation with, and is not endorsed, sponsored, or certified by, Micromine, Weir Group, AspenTech, or any of their subsidiaries or successors.** All format specifications and parsers were derived solely by clean-room byte-level analysis of publicly downloadable statutory government exploration datasets — no Micromine software was installed, imported, executed, decompiled, or disassembled. Reading proprietary formats only; writing proprietary Micromine formats is out of scope. See [docs/provenance.md](docs/provenance.md) for the full dataset & validation trail.

---

## Showcase: Clean-Room Extraction & Verification (Public Australian Government Datasets)

All figures below were generated **without any Micromine software** directly from public Australian statutory exploration archives ([`examples/render_micromine_showcase.py`](examples/render_micromine_showcase.py)):

### 1. QLD GSQ `CR126601` Fletchers Awl — `.TRIDB` v5 (`77` 3D Fault Wireframes) + SQLite `.DHDB` (`58` Drillholes) + Extended 4096B `.DAT`
![QLD GSQ CR126601 Fletchers Awl 3D faults and drillholes extracted cleanly with pymmread](examples/figures/fletchers_awl_3d.png)

### 2. Multi-Era WA WAMEX 3D Wireframes — Modern `.TRIDB` v4 (`63` Ore Solids) & Legacy Jet 3 / Jet 4 `.TDB`
![Multi-era WA WAMEX 3D wireframes from .TRIDB v4, Jet 3 .TDB, and Jet 4 .TDB](examples/figures/wa_wireframes_multi_era.png)

### 3. WA Marda 3D Kriging Block Model (`.DAT`), 2D Grid Surface (`.GRD`), & `.TRIDB` Surface-Area Validation (`≤ 8.43 × 10⁻¹⁶` Relative Error)
![WA Marda 3D kriging block model, .GRD surface, and .TRIDB surface-area validation](examples/figures/marda_blockmodel_grd_validation.png)

---

## 1. Format Support Matrix

| Extension | Status | Container & Binary Layout |
| :--- | :--- | :--- |
| **`.tridb`** | **Decoded (v4 & v5)** | SQLite 3 database (`GeneralInformation`, `Geometry`, `UserAttribute*`, `GeometryProperties`). `Geometry` BLOB uses `<II` (`0xFFFFFFFF`, `0x00040000` / `0x00050000`) + 16-byte TLV chunks (`tag 9` = 36B GUID, `tag 1/2/3` = SoA `float64` `X[]/Y[]/Z[]`, `tag 4` = `uint32[T,3]` triangles). Verified to `8.43e-16` relative surface-area error across 144 wireframes (`0B` remainder). |
| **`.tdb`** | **Decoded (Jet 3 & Jet 4)** | Legacy pre-2014 MS Access Jet 3 (2 KB pages) & Jet 4 (4 KB pages) read in **pure Python** (zero Access/ODBC drivers). Chained LVAL `Geometry` BLOBs store point/triangle attribute definitions, interleaved `float64` XYZ vertices, and `uint32[3]` triangles with inline attributes (`COLOUR`, etc.). Verified with `0B` remainder across 11 wireframes. |
| **`.grd`** | **Decoded** | Fixed 592-byte header (`0x00..0x50` = 10 `<f8` values: `nx, ny, dx, dy, xmin, xmax, ymin, ymax, zmin, zmax`) + row-major `(ny, nx)` `float64` cells (`nodata = -1e8`). Safely handles Micromine's untruncated in-place overwrite tail quirk. |
| **`.dat` / `.str` / `.svy`** | **Decoded (Standard & Extended 4096B)** | Standard ASCII (`40B` description + `<N> VARIABLES` + fixed-column field lines) **and** Extended 4096-byte paged XML (`THIS IS MICROMINE EXTENDED DATA FILE!` + XML `<metadata>` codepage + `0x1000` `<N> VARIABLES` + `|LongFieldName` suffix + mixed binary `R`/`F`/`L`/`S`/`B` and ASCII `C`/`N` records). Distinguishes and rejects MapInfo dBase III `.DAT` files automatically. |
| **`.dhdb`** | **Decoded (SQLite & Jet 3/4)** | Relational drillhole databases (`HoleInfo` collars/depths/azimuth/dip + pre-computed 3D desurveyed `HoleTraces` + linked `.DAT` file references). |
| **`.pex` / `.pel`** | **Decoded (Metadata)** | `.pex` = UTF-8 XML `<PlotEditorDocument>` plot layouts; `.pel` = legacy ASCII `Version 1001 PE` plot headers. |
| **`.bdb`** | **Triaged** | `FldVal81.bdb` / `FLDVAL90.BDB` = Jet 3 field-validation DBs; `MINMAX.BDB` = binary field min/max statistics cache. |

Full byte-level specifications: **[FORMATS.md](FORMATS.md)**.

---

## 2. Installation

```bash
# Core pure-Python + NumPy reader
pip install -e .

# With Pandas, Parquet, PyVista/VTK, GeoH5, Zarr, Matplotlib, and pytest
pip install -e ".[all,dev]"
```

---

## 3. Quick Start (Python API)

```python
import pymmread

# 1. Read modern .TRIDB or legacy Jet 3/4 .TDB 3D wireframes
db = pymmread.read_tridb("micromine_samples/tridb/qld_fa_faults.tridb")
for wf in db.wireframes[:3]:
    print(wf.name, wf.n_vertices, wf.n_triangles, f"area={wf.surface_area():.2f}")

legacy = pymmread.read_tdb("micromine_samples/tdb/wa_marda_ore.tdb")
print([w.name for w in legacy.wireframes])

# 2. Read 2D .GRD surface (handles untruncated stale tails automatically)
grd = pymmread.read_grd("micromine_samples/grd/wa_marda_horisontal_fan.grd")
print(grd.nx, grd.ny, grd.dx, grd.dy, grd.data.shape)

# 3. Read Standard or Extended 4096B XML .DAT / .STR / .SVY
tbl = pymmread.read_dat("micromine_samples/dat/qld_fa_dhcollars.dat")
df = tbl.to_dataframe()

# 4. Read SQLite or Legacy Jet .DHDB drillhole database & 3D traces
dh = pymmread.read_dhdb("micromine_samples/dhdb/qld_fletchers_awl_drilling.dhdb")
print(len(dh.holes), "holes,", len(dh.traces), "3D traces")
```

---

## 4. CLI Runbook

### Step 1: Fetch Public Australian Government Samples (~10 MB via HTTP-206)
```bash
python fetch_micromine_samples.py
```

### Step 2: Convert to Open Formats (`mm_convert.py` / `mm-convert`)
```bash
# 3D wireframes (.tridb or legacy .tdb) -> PyVista MultiBlock (.vtm), GeoH5 (.geoh5), or .vtp/.obj/.ply
python mm_convert.py micromine_samples/tridb/qld_fa_faults.tridb -o exported/faults.vtm
python mm_convert.py micromine_samples/tdb/wa_marda_ore.tdb -o exported/marda_ore.geoh5

# 2D .GRD surface -> PyVista ImageData (.vti), Zarr (.zarr), GeoH5 (.geoh5), or CSV
python mm_convert.py micromine_samples/grd/wa_marda_horisontal_fan.grd -o exported/horisontal.vti

# 3D Block Model .DAT -> PyVista UnstructuredGrid (.vtu) / RectilinearGrid (.vtr) / Parquet / CSV
python mm_convert.py micromine_samples/dat/wa_marda_block_model_du_krig.dat -o exported/marda_bm.vtu
python mm_convert.py micromine_samples/dat/qld_fa_dhcollars.dat -o exported/collars.parquet

# 3D Drillhole Traces (.dhdb) -> PyVista PolyData (.vtp) or CSV/Parquet
python mm_convert.py micromine_samples/dhdb/qld_fletchers_awl_drilling.dhdb -o exported/traces.vtp
```

### Step 3: Reproduce Showcase Figures & Run Tests
```bash
python examples/render_micromine_showcase.py
pytest -v
```

### Reporting Unseen Formats / Versions (Privacy-Safe)
Have a newer `.tridb` (v6+?), compressed/attribute-rich `.tridb`, `.mmrdf`, `.mmstruct`, or unusual `.dat`/`.grd` file? Run the **data-free structural scanner** and open an issue — it never prints coordinates, grades, hole IDs, wireframe names, or filenames:
```bash
python -m pymmread.unseen path/to/file.tridb
# or: mm-unseen path/to/file.dat
```

---

## 5. License & Acknowledgments

Released under the [MIT License](LICENSE). Clean-room Jet 3 / Jet 4 page parsing is informed by the MIT-licensed [Microsoft-Access-Reverse-Engineering](https://github.com/RichardScottOZ/Microsoft-Access-Reverse-Engineering) project.

---

## Related Open-Source Geological Format Readers

- [`pylfread`](https://github.com/RichardScottOZ/pylfread) — Clean-room reader for Leapfrog Geo / Viewer formats
- [`pysrread`](https://github.com/RichardScottOZ/pysrread) — Clean-room reader for GEOVIA Surpac formats (`.str`, `.dtm`, `.mdl` v3.0 & v4.0)
- [`pygocad`](https://github.com/RichardScottOZ/pygocad) — Pure-Python reader & open-format converter for GOCAD formats (`.ts`, `.vo`, `.sg`, `.vs`, `.pl`)
- [`gmchicot/ryan-tools`](https://github.com/gmchicot/ryan-tools) — Surpac binary `.dtm` / `.str` format notes & tooling
- [`matthew-nimmo/mining-ds-toolkit`](https://github.com/matthew-nimmo/mining-ds-toolkit) — Datamine binary `.dm` converter ([Python conversion fork](https://github.com/RichardScottOZ/mining-ds-toolkit))
- [`ObjectivitySRC/PVGPlugins`](https://github.com/ObjectivitySRC/PVGPlugins) — Legacy C++ Datamine `.dm` reader (`DataMineReader`)
- [`pyvnread`](https://github.com/RichardScottOZ/pyvnread) — Clean-room reader for Maptek Vulcan formats (`.00t`, `.bmf`, `.isis`, `.dgd.isis`, `.arch_d`, `vulZ`)
- [`jcapriot/pygdb`](https://github.com/jcapriot/pygdb) — Clean-room Geosoft `.gdb` / `.grd` reader in Rust & Python ([HTTP-206 remote-scan fork](https://github.com/RichardScottOZ/pygdb))
