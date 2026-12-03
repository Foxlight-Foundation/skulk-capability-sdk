"""Pytest fixtures for cross-platform capability SDK qualification."""

import itertools
import sys
from pathlib import Path

import pytest

if sys.platform == "win32":
    from skulk_capability_sdk.storage import secure_directory

    _short_names = itertools.count()

    @pytest.fixture
    def tmp_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
        """Give each test a short, owner-only temporary directory on Windows.

        On POSIX pytest creates temporary directories mode 0o700 so tests can pass
        ``tmp_path`` straight to owner-only storage primitives. On Windows pytest
        creates directories with ACLs inherited from ``%TEMP%``, which lack
        ``SE_DACL_PROTECTED`` and fail owner-only custody checks by design.
        """
        private = tmp_path_factory.getbasetemp() / f"w{next(_short_names)}"
        secure_directory(private)
        return private
