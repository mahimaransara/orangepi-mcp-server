#!/bin/sh
# Entry point for MCP clients:  ssh -T orangepi@<pi> ~/labs/mcp/run.sh
cd "$(dirname "$0")" && exec ./venv/bin/python opi_mcp.py 2>>mcp-stderr.log
