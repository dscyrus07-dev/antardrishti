"""Antardrishti: a self-contained reverse engineering engine for people and agents."""

import importlib.metadata

try:
    __version__ = importlib.metadata.version("antardrishti")
except importlib.metadata.PackageNotFoundError:  # running from a checkout without installation
    __version__ = "0.1.0"

# Bump when analysis output changes shape or semantics; cached results from
# another engine version are discarded and recomputed.
ENGINE_VERSION = 5
