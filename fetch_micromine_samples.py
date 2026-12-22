#!/usr/bin/env python3
"""Fetch a diverse, 100%-public corpus of real Micromine files (.tridb, .tdb, .grd, .dat, .str,
.svy, .dhdb, .bdb, .pex, .pel) from open Australian government statutory exploration archives
(WA DMIRS WAMEX, QLD GSQ, NT GEMIS) via HTTP-206 ZIP64 single-member Range extraction.

Downloads ~10 MB total into ./micromine_samples/ (gitignored) without fetching multi-GB parent ZIPs.
"""
from __future__ import annotations

import pathlib
import ssl
import struct
import urllib.parse
import urllib.request
import zlib

try:
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

CTX = ssl.create_default_context()
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) pymmread-sample-fetcher/1.0"
OUT_ROOT = pathlib.Path(__file__).resolve().parent / "micromine_samples"

# (local_relpath, zip_url, inner_member_substring_or_exact, provenance_note)
SAMPLES: list[tuple[str, str, str, str]] = [
    # --- .TRIDB (Modern Micromine SQLite 3D Wireframes) ---
    (
        "tridb/wa_mineralisation.tridb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=9af46b0d-c808-4596-9c68-e1150b62e40d-08hlwko9mmg1tme1iyqnh6m7l8fr11iuanjurlis",
        "Mineralisation.tridb",
        "WA WAMEX public exploration report (77 KB .tridb)",
    ),
    (
        "tridb/wa_downey_ore.tridb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=0e89dffc-3e62-4de2-a662-d04122ff7f47-6iybz60n3an0gy8uviz18wya6f2qxhax9e2ot5f9",
        "Downey - Ore.tridb",
        "WA WAMEX public exploration report (1.05 MB .tridb)",
    ),
    (
        "tridb/wa_ore_wn_2018.tridb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=2a956bba-f75b-4a70-8b75-369d4130afc8-6ex31wf8b9jvam7c0t783ta7ur0dfyyhf45iqana",
        "ORE_WN_2018.tridb",
        "WA WAMEX public exploration report (1.11 MB .tridb)",
    ),
    (
        "tridb/qld_fa_faults.tridb",
        "https://geoscience.data.qld.gov.au/data/dataset/8c7b9e0c-f9f2-447c-bd74-13620670c955/resource/geo-doc1311294-mg100140/download/%252FReport%25252f126601%25252fDocument%25252f1311294%25252f3DGeologicalModel-ZIP.zip",
        "3DGeologicalModel/FA_Faults.tridb",
        "QLD GSQ CR126601 Fletchers Awl 3D Geological Model (.tridb)",
    ),
    # --- .TDB (Legacy Micromine Binary Wireframes) ---
    (
        "tdb/wa_marda_ore.tdb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Goldstream/Micromine Data/Ore.tdb",
        "WA WAMEX Marda C324_1996 (116 KB legacy .tdb)",
    ),
    (
        "tdb/wa_marda_rock_model.tdb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Python/Micromine Data/Rock Model.tdb",
        "WA WAMEX Marda C324_1996 (264 KB legacy .tdb)",
    ),
    (
        "tdb/wa_foliations.tdb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=78881a85-c736-4a2e-a041-646c71282d01-uo2gd3l8azz931kfl64704yk4ewk0kfp6gqhbxbi",
        "Digital Data/Foliations.TDB",
        "WA WAMEX public report (106 KB .TDB)",
    ),
    (
        "tdb/wa_reptem_paleochannel.tdb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=611858d8-f5de-44b8-b234-fff6c1c45681-5cvcjs6zkrn37eemey23s4c3b87m79n6k12ef7ej",
        "Micromine/REPTEM_Paleochannel.TDB",
        "WA WAMEX 3D Regolith Interp (163 KB .TDB)",
    ),
    # --- .GRD (Micromine 2D Grid Surfaces) ---
    (
        "grd/wa_marda_hor_fan.grd",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Goldstream/Micromine Data/Hor fan.GRD",
        "WA WAMEX Marda Goldstream (79,000B = 592 + 99x99 float64 .GRD)",
    ),
    (
        "grd/wa_marda_horis_fan.grd",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Python/Micromine Data/Horis fan.GRD",
        "WA WAMEX Marda Python (83,824B = 592 + 102x102 float64 .GRD)",
    ),
    (
        "grd/wa_marda_horisontal_fan.grd",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Dolly_Pot/Micromine Data/Horisontal fan.GRD",
        "WA WAMEX Marda Dolly Pot (167,392B = 592 + 20,850 float64 .GRD)",
    ),
    # --- .DAT (Standard & Extended 4096B XML Tables / Block Models) ---
    (
        "dat/wa_marda_block_model_du_krig.dat",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Dugite/Micromine Data/Model_DU_Krig_Reg.DAT",
        "WA WAMEX Marda Dugite 3D Kriging Block Model (.DAT, 1,620 blocks)",
    ),
    (
        "dat/wa_marda_report_idw2.dat",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Goldstream/Micromine Data/Report_IDW2.DAT",
        "WA WAMEX Marda Goldstream (.DAT)",
    ),
    (
        "dat/wa_perm_boundary_1.dat",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=611858d8-f5de-44b8-b234-fff6c1c45681-5cvcjs6zkrn37eemey23s4c3b87m79n6k12ef7ej",
        "Micromine/Perm_Boundary_1.DAT",
        "WA WAMEX 3D Regolith Interp (.DAT)",
    ),
    (
        "dat/qld_fa_dhcollars.dat",
        "https://geoscience.data.qld.gov.au/data/dataset/8c7b9e0c-f9f2-447c-bd74-13620670c955/resource/geo-doc1311294-mg100140/download/%252FReport%25252f126601%25252fDocument%25252f1311294%25252f3DGeologicalModel-ZIP.zip",
        "3DGeologicalModel/FA_DHCollars.DAT",
        "QLD GSQ CR126601 Extended 4096B XML drillhole collars (.DAT)",
    ),
    (
        "dat/qld_fa_dhgeology.dat",
        "https://geoscience.data.qld.gov.au/data/dataset/8c7b9e0c-f9f2-447c-bd74-13620670c955/resource/geo-doc1311294-mg100140/download/%252FReport%25252f126601%25252fDocument%25252f1311294%25252f3DGeologicalModel-ZIP.zip",
        "3DGeologicalModel/FA_DHGeology.DAT",
        "QLD GSQ CR126601 Extended 4096B XML drillhole geology (.DAT)",
    ),
    (
        "dat/nt_pits.dat",
        "https://geoscience.nt.gov.au/gemis/server/api/core/bitstreams/fcb32ad1-25de-41dc-8222-66ab91f72623/content",
        "MM_Data/pits.DAT",
        "NT GEMIS MM_Data MapInfo dBase III .DAT (negative-test file)",
    ),
    # --- .STR (Micromine 3D Strings) ---
    (
        "str/wa_boundary.str",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=611858d8-f5de-44b8-b234-fff6c1c45681-5cvcjs6zkrn37eemey23s4c3b87m79n6k12ef7ej",
        "Micromine/BOUNDARY.STR",
        "WA WAMEX 3D Regolith Interp (.STR)",
    ),
    (
        "str/wa_marda_oxidation.str",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Dolly_Pot/Micromine Data/Oxidation.STR",
        "WA WAMEX Marda Dolly Pot (.STR)",
    ),
    # --- .SVY / .DHDB / .BDB / .PEX / .PEL ---
    (
        "svy/nt_mlnsur.svy",
        "https://geoscience.nt.gov.au/gemis/server/api/core/bitstreams/fcb32ad1-25de-41dc-8222-66ab91f72623/content",
        "MM_Data/MLNSUR.SVY",
        "NT GEMIS MM_Data survey (.SVY)",
    ),
    (
        "dhdb/qld_fletchers_awl_drilling.dhdb",
        "https://geoscience.data.qld.gov.au/data/dataset/8c7b9e0c-f9f2-447c-bd74-13620670c955/resource/geo-doc1311294-mg100140/download/%252FReport%25252f126601%25252fDocument%25252f1311294%25252f3DGeologicalModel-ZIP.zip",
        "3DGeologicalModel/FletchersAwl_Drilling.dhdb",
        "QLD GSQ CR126601 drillhole DB (.dhdb)",
    ),
    (
        "dhdb/wa_marda_hs_db.dhdb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Python/Micromine Data/H&S_DB.dhdb",
        "WA WAMEX Marda drillhole DB (.dhdb)",
    ),
    (
        "bdb/wa_marda_minmax.bdb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Python/Micromine Data/MINMAX.BDB",
        "WA WAMEX Marda MINMAX (.BDB)",
    ),
    (
        "bdb/wa_marda_fldval81.bdb",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Python/Micromine Data/FldVal81.bdb",
        "WA WAMEX Marda FldVal81 (.BDB)",
    ),
    (
        "other/wa_reptem.pex",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=611858d8-f5de-44b8-b234-fff6c1c45681-5cvcjs6zkrn37eemey23s4c3b87m79n6k12ef7ej",
        "Micromine/REPTEM.PEX",
        "WA WAMEX Micromine plot/export (.PEX)",
    ),
    (
        "other/wa_marda_geolbase.pel",
        "https://geodocsget.dmirs.wa.gov.au/api/GeoDocsGet?filekey=ff7311b9-4cef-4cb1-9b88-619bfef99610-mb7k4d1qb1wtf68m6y5wrmowl5hr25v5h5gb9o9w",
        "Python/Micromine Data/geolbase.PEL",
        "WA WAMEX Micromine plot/expression (.PEL)",
    ),
]


def _rget(url: str, start: int, end: int, timeout: int = 35) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Range": f"bytes={start}-{end}"})
    with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
        return r.read()


def _list_zip_cd(url: str) -> list[dict]:
    req0 = urllib.request.Request(url, headers={"User-Agent": UA, "Range": "bytes=0-0"})
    with urllib.request.urlopen(req0, context=CTX, timeout=25) as r0:
        cr = r0.headers.get("Content-Range", "")
        if "/" in cr and cr.rsplit("/", 1)[-1].isdigit():
            cl = int(cr.rsplit("/", 1)[-1])
        else:
            reqh = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
            with urllib.request.urlopen(reqh, context=CTX, timeout=20) as rh:
                cl = int(rh.headers.get("Content-Length", "0"))
    tail = min(cl, 65536 + 22)
    data = _rget(url, cl - tail, cl - 1)
    ep = data.rfind(b"PK\x05\x06")
    cd_sz, cd_off = struct.unpack_from("<II", data[ep:], 12)
    if cd_off == 0xFFFFFFFF or cd_sz == 0xFFFFFFFF:
        lp = data.rfind(b"PK\x06\x07", 0, ep)
        z64_off = struct.unpack_from("<Q", data, lp + 8)[0]
        z64 = _rget(url, z64_off, z64_off + 55)
        cd_sz, cd_off = struct.unpack_from("<QQ", z64, 40)
    cd = _rget(url, cd_off, min(cl - 1, cd_off + cd_sz + 64), timeout=45)
    members = []
    pos = 0
    while pos + 46 <= len(cd) and cd[pos : pos + 4] == b"PK\x01\x02":
        method = struct.unpack_from("<H", cd, pos + 10)[0]
        csz, usz = struct.unpack_from("<II", cd, pos + 20)
        fn_len, ex_len, cm_len = struct.unpack_from("<HHH", cd, pos + 28)
        lh_off = struct.unpack_from("<I", cd, pos + 42)[0]
        fn = cd[pos + 46 : pos + 46 + fn_len].decode("utf-8", "replace")
        extra = cd[pos + 46 + fn_len : pos + 46 + fn_len + ex_len]
        if csz == 0xFFFFFFFF or usz == 0xFFFFFFFF or lh_off == 0xFFFFFFFF:
            ep2 = 0
            while ep2 + 4 <= len(extra):
                hid, hsz = struct.unpack_from("<HH", extra, ep2)
                ep2 += 4
                if hid == 0x0001:
                    off = ep2
                    if usz == 0xFFFFFFFF:
                        usz = struct.unpack_from("<Q", extra, off)[0]
                        off += 8
                    if csz == 0xFFFFFFFF:
                        csz = struct.unpack_from("<Q", extra, off)[0]
                        off += 8
                    if lh_off == 0xFFFFFFFF:
                        lh_off = struct.unpack_from("<Q", extra, off)[0]
                    break
                ep2 += hsz
        members.append({"name": fn, "method": method, "csz": csz, "usz": usz, "lh_off": lh_off})
        pos += 46 + fn_len + ex_len + cm_len
    return members


def _extract_member(url: str, m: dict, out_path: pathlib.Path) -> None:
    lh = _rget(url, m["lh_off"], m["lh_off"] + 29)
    fn_len, ex_len = struct.unpack_from("<HH", lh, 26)
    ds = m["lh_off"] + 30 + fn_len + ex_len
    de = ds + m["csz"] - 1
    raw = _rget(url, ds, de, timeout=120)
    data = zlib.decompress(raw, -15) if m["method"] == 8 else raw
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)


def main() -> None:
    cd_cache: dict[str, list[dict]] = {}
    ok = 0
    for rel, url, match_str, note in SAMPLES:
        dest = OUT_ROOT / rel
        if dest.exists() and dest.stat().st_size > 0:
            print(f"  [CACHED] {rel} ({dest.stat().st_size:,} B)")
            ok += 1
            continue
        try:
            if url not in cd_cache:
                cd_cache[url] = _list_zip_cd(url)
            m_low = match_str.lower().replace("\\", "/")
            hit = next((m for m in cd_cache[url] if m["name"].lower().replace("\\", "/").endswith(m_low)), None)
            if hit is None:
                hit = next((m for m in cd_cache[url] if m_low in m["name"].lower().replace("\\", "/")), None)
            if hit is None:
                print(f"  [MISS] {rel}: '{match_str}' not found in ZIP")
                continue
            _extract_member(url, hit, dest)
            print(f"  [OK]   {rel} ({dest.stat().st_size:,} B) <- {hit['name']}")
            ok += 1
        except (OSError, ValueError, struct.error, zlib.error) as e:
            print(f"  [ERR]  {rel}: {type(e).__name__}: {e}")
    print(f"\nFetched {ok}/{len(SAMPLES)} public Micromine samples into {OUT_ROOT}")


if __name__ == "__main__":
    main()
