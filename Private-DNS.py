#!/usr/bin/env python3
"""Entrypoint for Dns-Private v2.0 CLI and Live Web Control Panel."""

from __future__ import annotations

import sys

from dns_private.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
