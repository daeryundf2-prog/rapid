import os
import sys

import rapidtriage

__all__ = ["rename", "ingest"]
__version__ = "0.1.0"


def module_command(name: str) -> list[str]:
    """Command line of ``python -m dashcam_tools.<name>``, importing from the installation only."""
    # WHY: -P (Python 3.11) leaves the working folder, which may hold evidence, off the import path.
    safe = ["-P"] if sys.version_info >= (3, 11) else []
    return [sys.executable, *safe, "-m", f"dashcam_tools.{name}"]


def module_environment() -> dict[str, str]:
    root = os.path.dirname(os.path.dirname(os.path.abspath(rapidtriage.__file__)))
    return {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, (root, os.environ.get("PYTHONPATH"))))}
