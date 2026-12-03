#!/usr/bin/env python3
"""vmp-fusion's command line (Python side): the dynamic engine and the driver with automatic fallback.

    python vmpfuse.py devirt <image> [...]   scan + the right engine per VM, falling back automatically
    python vmpfuse.py dyn <image> [...]      the dynamic engine (Unicorn + Triton) alone
    python vmpfuse.py replay <trace>...      the symbolic half on vmp-devirt traces

Run it with the project's virtual environment (.venv: unicorn, triton-library). See README.md.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "py"))

from vmpfuse.driver import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
