# protocols/__init__.py
# Author: 4f4d
# Protocol engine package for MIRAGE honeypot framework.
# Exposes the router as the primary entry point.

from protocols.router import ProtocolRouter, ProtocolDecision

__all__ = ["ProtocolRouter", "ProtocolDecision"]
