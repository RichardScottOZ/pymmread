# Micromine Binary & Structured Format Specifications (Clean-Room Findings)

This document records verified clean-room binary specifications derived solely by byte-level analysis of publicly downloadable Australian government statutory exploration datasets spanning **2002–2021** (WA DMIRS WAMEX, QLD GSQ, NT GEMIS):

* **WA WAMEX Marda `C324_1996` (2002–2008):** Legacy Jet 3 `.TDB` wireframes (`Ore.tdb` with triangle `COLOUR` attributes, `Rock Model.tdb`), Jet 3 `.DHDB` (`H&S_DB.dhdb`, 201 holes / 402 traces), `.GRD` 2D surfaces (`Hor fan.GRD`, `Horis fan.GRD`, `Horisontal fan.GRD`), Standard `.DAT` 3D kriging block model (`Model_DU_Krig_Reg.DAT`), `.STR` strings, `.BDB` (`FldVal81.bdb`, `MINMAX.BDB`), and `.PEL` plot layout.
* **WA WAMEX 3D Regolith Interp & Foliations (2008–2013):** Legacy Jet 4 `.TDB` wireframes (`REPTEM_Paleochannel.TDB`, `Foliations.TDB`), `.STR`, `.DAT`, and `.PEX` XML plot document (v12.0.0.865).
* **WA WAMEX Resource Models (2016–2018):** Modern SQLite `.TRIDB` format **v4 (`0x00040000`)** (`ORE_WN_2018.tridb` — 63 ore wireframes; `Downey - Ore.tridb` — 3 ore wireframes) and **v5 (`0x00050000`)** (`Mineralisation.tridb`).
* **QLD GSQ CR126601 — Fletchers Awl 3D Geological Model (2020–2021):** Modern SQLite `.TRIDB` **v5 (`0x00050000`)** (`FA_Faults.tridb` — 77 fault wireframes), SQLite `.DHDB` (`FletchersAwl_Drilling.dhdb` — 58 drillholes, 116 3D traces), and Extended 4096-byte XML `.DAT` files (`FA_DHCollars.DAT`, `FA_DHGeology.DAT` — mixed binary `S`/`L`/`R` + ASCII `C` + `|LongFieldName`).
* **NT GEMIS `MM_Data`:** Standard `.SVY` (`MLNSUR.SVY`, 2,605 rows with space-containing field names).

---

## 1. `.TRIDB` — Modern Micromine Triangulation Database (SQLite 3, Format v4 & v5)

A `.tridb` file is a **standard SQLite 3 database** storing one or more 3D triangulated wireframes (solids, surfaces, faults, DTMs).

### 1.1 SQLite Schema
Core tables present across both v4 and v5:
```sql
GeneralInformation (
    ID INTEGER PRIMARY KEY, Name TEXT UNIQUE, Code TEXT, Title TEXT, Colour INTEGER,
    CreateDateTime INTEGER, CreateBy TEXT, EditDateTime INTEGER, EditBy TEXT,
    Accuracy INTEGER, XMinimum REAL, XMaximum REAL, YMinimum REAL, YMaximum REAL,
    ZMinimum REAL, ZMaximum REAL, DTMPlane INTEGER, Volume REAL, SurfaceArea REAL,
    Validated INTEGER, IsLocked INTEGER, ...
)
Geometry (ID INTEGER PRIMARY KEY, Geometry BLOB)
UserAttributeDefinition (ID INTEGER PRIMARY KEY, Name TEXT, Type INTEGER, Precision INTEGER, ...)
UserAttributeValue (TriangulationID INTEGER, AttributeID INTEGER, ValueText TEXT, ValueInteger INTEGER, ValueReal REAL)
PointAttributeDefinition / PointAttributeValue
TriangleAttributeDefinition / TriangleAttributeValue
```
Format v5 (`0x00050000`) additionally includes `DisplayProperties` and `GeometryProperties` (`TriangulationID, GUID, Property, TextValue, RealValue` storing `PointCount` and `TriangleCount`).

### 1.2 `Geometry.Geometry` Binary BLOB Layout
All integers and floats are **little-endian**. Coordinates are stored in **Structure-of-Arrays (SoA)** order inside 16-byte-framed TLV chunks:

```text
+----------------------------------------------------------------+ 0x00
| uint32 marker  = 0xFFFFFFFF                                    |
| uint32 version = 0x00040000 (v4) or 0x00050000 (v5)            |
+----------------------------------------------------------------+ 0x08
| Repeated TLV Chunks until EOF (0 remainder bytes):             |
|   uint64 byte_len                                              |
|   uint64 tag                                                   |
|   uint8[byte_len] payload                                      |
+----------------------------------------------------------------+ EOF
```

| TLV Tag | Presence | Payload Layout | Description |
| ---: | :--- | :--- | :--- |
| **`9`** | v5+ (`0x00050000`) | `36` ASCII bytes | Wireframe UUID string matching `GeometryProperties.GUID` |
| **`1`** | All | `N × float64` (`<f8`) | Vertex **X** (Easting) coordinate array (`byte_len = 8N`) |
| **`2`** | All | `N × float64` (`<f8`) | Vertex **Y** (Northing) coordinate array (`byte_len = 8N`) |
| **`3`** | All | `N × float64` (`<f8`) | Vertex **Z** (RL / Elevation) coordinate array (`byte_len = 8N`) |
| **`4`** | All | `T × 3 × uint32` (`<u4`) | 0-based triangle vertex index triplets (`byte_len = 12T`) |

### 1.3 Cross-Validation
Across all **144 wireframes** in 4 independent public `.tridb` files (both v4 and v5):
* Every BLOB parses with **0 trailing bytes**.
* Computed bounding boxes match `GeneralInformation.(X|Y|Z)(Minimum|Maximum)` to machine precision.
* Computed mesh surface areas match `GeneralInformation.SurfaceArea` to **`≤ 8.43 × 10⁻¹⁶` relative error** (IEEE-754 double machine epsilon).

---

## 2. `.TDB` — Legacy Micromine Triangulation Database (MS Access Jet 3 & Jet 4)

Pre-2014 Micromine `.tdb` files are **Microsoft Access Jet 3 (`2 KB` pages, magic byte `0x14 == 0x00`)** or **Jet 4 (`4 KB` pages, magic byte `0x14 == 0x01`)** databases.

### 2.1 Tables
User tables contain a metadata table (`ObjectId`, `NAME`, `CODE`, `TITLE`, `COLOUR`, `XMIN..ZMAX`, `Geometry [OLE/LVAL]`, plus custom attributes) alongside empty legacy `Points` and `Triangles` tables. All 3D geometry is stored in the `Geometry` OLE column via Jet single-page or multi-page chained `LVAL` pages.

### 2.2 `Geometry` LVAL BLOB Layout (Little-Endian)
Unlike modern `.tridb` (SoA), legacy `.tdb` stores vertices **interleaved** `(X, Y, Z)` and interleaves per-triangle attributes directly after each triangle's 3 vertex indices:

```text
uint32  n_point_attrs
uint32  n_tri_attrs
for each attribute in (n_point_attrs + n_tri_attrs):
    uint32  name_len
    char[name_len]  name        (ASCII / cp1252, e.g. "COLOUR")
    uint32  attr_type           (1 = length-prefixed string; numeric = float64)
    uint32  width               (e.g. 20)
    uint32  decimals

uint32  n_vertices
for each vertex in n_vertices:
    float64 x, y, z             (24 bytes)
    [inline point attribute values, if n_point_attrs > 0]

uint32  n_triangles
for each triangle in n_triangles:
    uint32 v0, v1, v2           (12 bytes, 0-based)
    [inline triangle attribute values, if n_tri_attrs > 0:
     for type == 1 (string): uint32 str_len + char[str_len]]
```

Verified with **0 trailing bytes** and exact bounding-box match across **11 / 11 wireframes** in 4 public Jet 3 and Jet 4 `.tdb` files (both with `n_tri_attrs = 0` and with `n_tri_attrs = 1` `"COLOUR"`).

---

## 3. `.GRD` — Micromine 2D Grid Surface

A `.grd` file consists of a **fixed 592-byte (`0x250`) header** followed by little-endian IEEE-754 `float64` grid elevations/values.

### 3.1 592-Byte Header Layout
Bytes `0x00..0x50` contain **10 consecutive `<f8` (`float64`) fields** (grid dimensions `nx`, `ny` are stored as `float64`, **not** `int32`):

| Offset | Type | Field | Invariant |
| ---: | :--- | :--- | :--- |
| `0x00` | `<f8` | `nx` (columns) | Integer stored as `float64` |
| `0x08` | `<f8` | `ny` (rows) | Integer stored as `float64` |
| `0x10` | `<f8` | `dx` | Column cell spacing |
| `0x18` | `<f8` | `dy` | Row cell spacing |
| `0x20` | `<f8` | `xmin` | Western grid center/origin |
| `0x28` | `<f8` | `xmax` | `xmax - xmin == (nx - 1) * dx` |
| `0x30` | `<f8` | `ymin` | Southern grid center/origin |
| `0x38` | `<f8` | `ymax` | `ymax - ymin == (ny - 1) * dy` |
| `0x40` | `<f8` | `zmin` | Minimum valid cell value |
| `0x48` | `<f8` | `zmax` | Maximum valid cell value |
| `0x50..0x24F` | `512B` | Reserved | Zero-filled in all observed samples |

### 3.2 Body Layout & In-Place Overwrite Quirk
* Body starts at byte `592` (`0x250`), stored **row-major** with shape `(ny, nx)` (`float64`).
* Nodata sentinel: **`-100000000.0` (`-1e8`)**.
* **Untruncated Overwrite Quirk:** Legacy Micromine sometimes overwrote an existing `.GRD` file with a smaller grid in-place without truncating the file (e.g., `wa_marda_hor_fan.grd` has header `83 × 79 = 6,557` cells but `9,801` total `float64`s in the file; `wa_marda_horisontal_fan.grd` has `145 × 102 = 14,790` cells but `20,850` total `float64`s). Always read **exactly `int(nx) * int(ny)`** values from offset `592` — never infer dimensions from `(file_size - 592) // 8`.

---

## 4. `.DAT` / `.STR` / `.SVY` — Tabular Data, 3D Strings & Block Models

Micromine uses the same tabular format for general tables (`.dat`), 3D strings/polylines (`.str`, grouped by consecutive `JOIN` values), surveys (`.svy`), and 3D block models (`.dat` with center `X/Y/Z` or `EAST/NORTH/RL` and block size `_X/_Y/_Z` or `_EAST/_NORTH/_RL` columns).

### 4.1 Two Header Variants
1. **Standard Header (Legacy ASCII):**
   * Line 1: 40-character fixed-width description + `\r\n`.
   * Line 2: `<N>   VARIABLES\r\n`.
   * Lines `3 .. N+2`: Fixed-column field definitions.
2. **Extended Header (`4096`-Byte Paged XML):**
   * Bytes `0..42`: Exact 42-byte magic `b"THIS IS MICROMINE EXTENDED DATA FILE!\x07\x1a\x01\r\n"`.
   * Bytes `42..4096`: NUL-padded UTF-8 XML `<metadata>` declaring title and encoding (e.g., `<data codepage="ibm-5348_P100-1997"/>`). **The XML does not replace the field table.**
   * Offset `0x1000` (`4096`, or `ceil(xml_end / 4096) * 4096`): Starts directly with `<N>   VARIABLES\r\n` followed by `N` fixed-column field definitions.

### 4.2 Fixed-Column Field Definition Grammar
Each variable definition line is **fixed-column**, NOT whitespace-delimited:
```text
Cols  0..9  : 10-char short field name (right-padded with spaces; may contain spaces e.g. "Hole No   ")
Col  10     : 1-char type code:
                C = Character (ASCII / codepage, fixed width)
                N = ASCII Numeric (fixed width)
                R = Binary float64 (<d, 8B)
                F = Binary float32 (<f, 4B)
                L = Binary int32   (<i, 4B; blank = -2147483648)
                S = Binary int16   (<h, 2B; blank = -32768)
                B = Binary uint8   (<B, 1B)
Cols 11..13 : 3-char width (may touch type char, e.g. "CUM_TONNESN 13  2", "DescriptioC236  0")
Cols 14..16 : Decimals
Optional    : "|<LongFieldName>" suffix (padded to 255 chars) in Extended .DAT for names >10 chars
```

### 4.3 Record Layout & Binary `0x1A` Caveat
* Records start immediately after the `N`-th field line with stride `sum(widths) + sep_len` (`\r\n` = 2 bytes in observed Standard and Extended files).
* **Binary `0x1A` Caveat:** Standard ASCII files may terminate with DOS EOF `0x1A` (`Ctrl+Z`), but **Extended binary files can legitimately contain `0x1A` as byte 0 of a record** (e.g., `RowNo = 26` stored as `<h` = `0x1A 0x00` in `FA_DHCollars.DAT`). Never stop on `0x1A` in binary records.
* **dBase III Disambiguation:** MapInfo `.DAT` files are actually dBase III `.DBF` tables (`raw[0] == 0x03`, header ending in `\r`) and are automatically rejected by `detect_format()`.

---

## 5. `.DHDB` — Micromine Drillhole Database (SQLite 3 & Legacy Jet 3/4)

* **Modern `.dhdb`:** Standard SQLite 3 database with relational tables:
  * `HoleInfo`: Collar coordinates (`CollarEast`, `CollarNorth`, `CollarRL`, `CollarAz`, `CollarDip`, `Total Depth`, `Unique Drill Hole Num`, `Hole ID1..3`, bounding box, attributes).
  * `HoleTraces`: Pre-computed 3D desurveyed drillhole trace points (`Unique Drill Hole Num`, `Northing`, `Easting`, `RL`, `Depth`).
  * `CollarFiles`, `SurveyFiles`, `IntervalFiles`, `EventFiles`, `TrenchFiles`, `GenInfo`: Link definitions referencing external `.DAT` files.
* **Legacy `.dhdb`:** MS Access Jet 3/4 database carrying the exact same `HoleInfo` and `HoleTraces` table structure.

---

## 6. Auxiliary Formats (`.PEX`, `.PEL`, `.BDB`)

* **`.PEX`:** UTF-8 (with BOM) XML `<PlotEditorDocument>` storing plot paper bounds, frame hierarchy, and layout parameters.
* **`.PEL`:** Legacy ASCII plot layout beginning with `Version 1001 PE ** WARNING - DO NOT EDIT HEADER LINES **` followed by `XMIN`/`YMIN`/`XMAX`/`YMAX` bounds.
* **`.BDB`:** Two distinct uses observed in the wild: `FldVal81.bdb` / `FLDVAL90.BDB` are MS Access Jet 3 field-validation databases; `MINMAX.BDB` is a binary field min/max statistics cache (`fileName`, `varName`, `timer`, `filterId`, `precision`, `validRec`).
