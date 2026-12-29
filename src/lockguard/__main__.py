"""Allow running ``python3 -m lockguard``."""

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
