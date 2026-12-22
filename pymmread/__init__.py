"""pymmread — Clean-room Python readers for Micromine binary & structured formats.

No affiliation with, and not endorsed by, Micromine, Weir Group, or any successor.
Reading proprietary formats only; writing proprietary Micromine formats is out of scope.
"""

from __future__ import annotations

from .readers import (
    GRD_HEADER_SIZE,
    GRD_NODATA,
    MicromineDrillholeDB,
    MicromineField,
    MicromineGrid,
    MicrominePlotLayout,
    MicromineTable,
    MicromineWireframe,
    MicromineWireframeDB,
    detect_format,
    read_dat,
    read_dhdb,
    read_grd,
    read_pel,
    read_pex,
    read_str,
    read_tdb,
    read_tridb,
)

__version__ = "0.2.0"

__all__ = [
    "GRD_HEADER_SIZE",
    "GRD_NODATA",
    "MicromineDrillholeDB",
    "MicromineField",
    "MicromineGrid",
    "MicrominePlotLayout",
    "MicromineTable",
    "MicromineWireframe",
    "MicromineWireframeDB",
    "__version__",
    "detect_format",
    "read_dat",
    "read_dhdb",
    "read_grd",
    "read_pel",
    "read_pex",
    "read_str",
    "read_tdb",
    "read_tridb",
]
