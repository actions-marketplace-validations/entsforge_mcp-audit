"""Entry point for `python -m mcp_audit`."""

from __future__ import annotations

import sys

from mcp_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
