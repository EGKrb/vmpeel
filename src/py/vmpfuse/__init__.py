"""vmp-fusion's Python side: the dynamic engine (Unicorn + Triton) and the driver that picks an engine per VM.

    vmpfuse.pe        PE32 / PE32+ reader (sections, exports, imports, .pdata)
    vmpfuse.emu       Unicorn: loads the image, runs a function, streams an instruction trace
    vmpfuse.symbolic  Triton: replays a trace symbolically (arguments as variables), finds the virtual branches
    vmpfuse.dyn       the dynamic engine: path exploration, handler trace, merged expression, LLVM IR
    vmpfuse.driver    `vmpfuse devirt`: scan, then NoVmp / MogVMP / the dynamic engine with automatic fallback
    vmpfuse.hyperion  Hyperion (Byfron): identification, band dispatch map, page layout (map only, no lifting yet)
"""

__version__ = "0.2.0"
