"""MAM (Xpress Huffman) Prefetch decompression."""

from __future__ import annotations

import binascii

from ..xpress_huffman import MAX_OUTPUT_BYTES, XpressHuffmanError
from ..xpress_huffman import decompress as python_xpress_huffman_decompress
from .constants import MAM_ALGORITHM_XPRESS_HUFFMAN, MAM_RUN_OUTPUT_BUDGET


class MamRunBudget:
    """Output bytes the XPRESS decoder may still produce in this provider run."""

    def __init__(self) -> None:
        self.used = 0

    def reset(self) -> None:
        self.used = 0

    def take(self, size: int) -> bool:
        if self.used + size > MAM_RUN_OUTPUT_BUDGET:
            return False
        self.used += size
        return True


MAM_RUN_BUDGET = MamRunBudget()


def xpress_huffman_decompress(compressed: bytes, declared_size: int) -> bytes:
    """Decode a bounded MAM payload with the selected memscan kernel."""
    from ....core.collection_scope import record_decoder_execution
    from ....core.memscan import is_engine_failure, resolve_memscan_engine
    from ....core.native_engines import RUST, warn_fallback_notice

    engine = resolve_memscan_engine()
    reason = ""
    if engine.active == RUST:
        try:
            decoded = engine.module.xpress_huffman_decompress(compressed, declared_size)
        except ValueError as exc:
            # WHY: the Rust kernel raises ValueError with the reference message for corrupt input,
            # so the artifact keeps the reference error classification.
            record_decoder_execution("memscan", RUST, operation="prefetch_xpress")
            raise XpressHuffmanError(str(exc)) from exc
        except BaseException as exc:
            if not is_engine_failure(exc):
                raise
            reason = f"xpress_huffman_decompress: {type(exc).__name__}"
            warn_fallback_notice(f"Prefetch XPRESS Rust 엔진 오류로 Python 엔진을 사용합니다({exc}).")
        else:
            record_decoder_execution("memscan", RUST, operation="prefetch_xpress")
            return decoded
    record_decoder_execution("memscan", "python", reason, operation="prefetch_xpress")
    return python_xpress_huffman_decompress(compressed, declared_size)


def decompress_mam_prefetch(blob: bytes, *, budget: MamRunBudget | None = None) -> tuple[bytes, dict[str, object]]:
    """MAM container: u32 signature ("MAM" + compression-algorithm nibble + CRC flag), u32
    declared uncompressed size, optional u32 CRC32, then the compressed stream. Algorithm 4
    (XPRESS Huffman, the Windows 8+ Prefetch format) uses the bounded XPRESS decoder; other
    ids are reported. ``budget`` defaults to the Prefetch provider's run budget."""
    status: dict[str, object] = {"attempted": bool(blob[:3] == b"MAM" and len(blob) >= 8)}
    if not status["attempted"]:
        status["status"] = "not-mam"
        return b"", status
    signature = int.from_bytes(blob[:4], "little")
    declared_size = int.from_bytes(blob[4:8], "little")
    algorithm_id = (signature & 0x0F000000) >> 24
    compressed = blob[8:]
    status["algorithm_id"] = algorithm_id
    status["declared_uncompressed_size"] = declared_size
    if signature & 0xF0000000 and len(compressed) >= 4:
        declared_crc = int.from_bytes(compressed[:4], "little")
        crc = binascii.crc32(blob[:8])
        crc = binascii.crc32(b"\x00\x00\x00\x00", crc)
        crc = binascii.crc32(compressed[4:], crc)
        status["crc32_ok"] = crc == declared_crc
        compressed = compressed[4:]
        if not status["crc32_ok"]:
            status["status"] = "crc-mismatch"
            return b"", status
    if algorithm_id != MAM_ALGORITHM_XPRESS_HUFFMAN:
        status["status"] = f"unsupported-algorithm-{algorithm_id}"
        return b"", status
    if not 0 < declared_size <= MAX_OUTPUT_BYTES:
        status["status"] = "declared-size-out-of-bounds"
        status["max_uncompressed_size"] = MAX_OUTPUT_BYTES
        return b"", status
    blocks = -(-declared_size // 65536)
    if len(compressed) < blocks * 256:
        # Every 64 KiB output block starts with its 256-byte Huffman table.
        status["status"] = "declared-size-exceeds-stream"
        return b"", status
    if not (MAM_RUN_BUDGET if budget is None else budget).take(declared_size):
        # Pure-Python decoding costs ~0.2 s per MiB in the worst case (1-bit literal codes):
        # a run decodes at most MAM_RUN_OUTPUT_BUDGET bytes in total (real images: ~60 MiB).
        status["status"] = "run-budget-exhausted"
        status["run_output_budget_bytes"] = MAM_RUN_OUTPUT_BUDGET
        return b"", status
    try:
        target = xpress_huffman_decompress(compressed, declared_size)
    except XpressHuffmanError as exc:
        status["status"] = "decompress-error"
        status["error"] = str(exc)
        return b"", status
    status.update(
        {
            "status": "decompressed",
            # WHY: legacy artifact row contract. Engine selection and build provenance are in
            # tool_build.native_engines.
            "method": "pure-python-xpress-huffman",
            "compressed_size": len(compressed),
        }
    )
    return target, status
