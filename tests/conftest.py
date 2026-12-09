"""Project-local temporary test workspace."""

from collections.abc import Iterator
from pathlib import Path
import shutil
from uuid import uuid4

import pytest


@pytest.fixture
def project_scratch() -> Iterator[Path]:
    """Keep every test artifact inside the project root and clean it afterward."""
    project_root = Path(__file__).resolve().parents[1]
    scratch_root = project_root / "tests" / ".test-tmp"
    scratch = scratch_root / uuid4().hex
    scratch.mkdir(parents=True)
    try:
        yield scratch
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)
        if scratch_root.exists() and not any(scratch_root.iterdir()):
            scratch_root.rmdir()
