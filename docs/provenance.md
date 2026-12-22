# Clean-Room Provenance & Public Validation Datasets

## Clean-Room Methodology

`pymmread` was developed strictly via **clean-room byte-level analysis** of publicly downloadable statutory exploration datasets published by Australian state and territory geological surveys:

* No Micromine, Weir Group, or third-party commercial mining software was installed, imported, executed, decompiled, or disassembled.
* Every file parser (`pymmread/readers.py`) and format specification (`FORMATS.md`) was derived exclusively from empirical byte inspection and geometric/relational cross-validation against metadata stored inside the public files themselves (e.g., `GeneralInformation.SurfaceArea`, bounding boxes, `.DHDB` ↔ `.DAT` collar equality, and `.GRD` `zmin`/`zmax` invariants).
* **Read-only scope:** `pymmread` reads proprietary Micromine formats and exports to open standards (VTK/PyVista, GeoH5, Zarr, Parquet, CSV, OBJ, PLY). Writing proprietary Micromine binary formats is explicitly out of scope.

---

## Public Test Datasets (Reproducible via `fetch_micromine_samples.py`)

All test samples are fetched directly via HTTP-206 Range extraction from open statutory exploration archives cataloged in [Public-Geophysics-Data](https://github.com/RichardScottOZ/Public-Geophysics-Data):

| Jurisdiction | Portal / Archive | Public Files Used for Validation | Formats Verified |
| :--- | :--- | :--- | :--- |
| **Queensland** | GSQ Open Data Portal (`CR126601`, Fletchers Awl 3D Geological Model) | `FA_Faults.tridb` (77 faults), `FletchersAwl_Drilling.dhdb` (58 holes / 116 traces), `FA_DHCollars.DAT` (58 rows), `FA_DHGeology.DAT` (1,534 rows) | `.TRIDB` v5 (`0x00050000`), SQLite `.DHDB`, Extended 4096B XML `.DAT` (`|LongName` + binary `S`/`L`/`R`) |
| **Western Australia** | DMIRS WAMEX (`Marda C324_1996 AR 08 Appendix 1`) | `Ore.tdb` (4 ore solids w/ `COLOUR` attr), `Rock Model.tdb` (3 BIF solids), `H&S_DB.dhdb` (201 holes / 402 traces), `Hor fan.GRD`, `Horis fan.GRD`, `Horisontal fan.GRD`, `Model_DU_Krig_Reg.DAT` (1,620-block 3D kriging model), `Report_IDW2.DAT`, `Oxidation.STR`, `FldVal81.bdb`, `MINMAX.BDB`, `geolbase.PEL` | Legacy Jet 3 `.TDB` & `.DHDB`, `.GRD` (incl. untruncated overwrite tail), Standard `.DAT` block model, `.STR`, `.BDB`, `.PEL` |
| **Western Australia** | DMIRS WAMEX (Public JORC / Resource Reports) | `ORE_WN_2018.tridb` (63 wireframes), `Downey - Ore.tridb` (3 wireframes), `Mineralisation.tridb` (1 wireframe) | `.TRIDB` v4 (`0x00040000`) & v5 (`0x00050000`) |
| **Western Australia** | DMIRS WAMEX (`3D Regolith Interp` & `Foliations`) | `REPTEM_Paleochannel.TDB` (712 verts / 1,015 tris), `Foliations.TDB` (3 solids), `BOUNDARY.STR`, `Perm_Boundary_1.DAT`, `REPTEM.PEX` | Legacy Jet 4 `.TDB` (multi-page LVAL chain), `.STR`, `.DAT`, `.PEX` XML |
| **Northern Territory** | NTGS GEMIS (`MM_Data`) | `MLNSUR.SVY` (2,605 rows), `pits.DAT` (dBase III negative test) | Standard `.SVY` (space-containing field names), dBase III rejection |

## Quantitative Validation Summary

| Check | Sample(s) | Result |
| :--- | :--- | :--- |
| `.TRIDB` computed mesh surface area vs `GeneralInformation.SurfaceArea` | 71 wireframes across 4 `.tridb` files (v4 & v5) | Max relative error **`8.43 × 10⁻¹⁶`** (exact IEEE-754 double precision) |
| `.TRIDB` TLV chunk parsing remainder | 144 / 144 wireframes | **`0` trailing bytes** |
| `.TDB` Jet 3 & Jet 4 LVAL wireframe decoding + bbox vs `XMIN..ZMAX` | 11 / 11 wireframes across 4 `.tdb` files | **`0` trailing bytes**, exact bbox match |
| `.GRD` `arr[:nx*ny]` min/max vs header `zmin`/`zmax` | 3 / 3 `.grd` files | Exact match (incl. files with 3,244 and 6,060 stale tail cells) |
| Extended `.DAT` `FA_DHCollars.DAT` vs SQLite `.DHDB` `HoleInfo` | 58 / 58 drillhole collars | Exact row count (`58 == 58`), exact Easting/Northing/RL match, **`0` trailing bytes** |
| Legacy Jet 3 `.DHDB` `H&S_DB.dhdb` | 201 holes, 402 trace points | All 201 holes & 201 traces decoded cleanly without Access/ODBC |
