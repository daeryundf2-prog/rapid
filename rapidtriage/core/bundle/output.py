"""File records shared by the bundle's exhibit, audit and readiness checks."""

from pathlib import Path

from ..hash_cache import hash_stream


def output_record(label: str, path: Path) -> dict[str, object]:
    if not path.is_file():
        raise FileNotFoundError(f"Missing bundle output: {path}")
    with path.open("rb") as stream:
        hashes = hash_stream(stream)
        return {"label": label, "path": str(path), "hashes": hashes, "size_bytes": stream.tell()}
