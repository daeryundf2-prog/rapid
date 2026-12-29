"""Collector of image, video and audio files below an evidence root."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ...core.collection_index.checked_read import ChangedDuringCollectionError
from ...core.models import ArtifactRecord
from .._shared import changed_source_record, unreadable_source_record
from .._walk import sorted_evidence_files
from .av_sidecars import media_preview_candidates
from .constants import (
    AV_EXTENSIONS,
    IMAGE_EXTENSIONS,
    MEDIA_EXTENSIONS,
    MEDIA_HASH_PROFILES,
    PROVIDER_NAME,
    VIDEO_EXTENSIONS,
)
from .hashing import _media_hash_queue
from .records import build_image_record, build_media_av_record
from .text_sidecars import clear_sibling_stems_cache


class MediaImageProvider:
    collector_kind = "media-image"
    name = PROVIDER_NAME
    description = "Image inventory with dimensions, hashes, perceptual hash, OCR queue hints, and similarity buckets"
    target_platform = "any"

    def __init__(self, media_hash_profile: str = "evidence") -> None:
        if media_hash_profile not in MEDIA_HASH_PROFILES:
            raise ValueError(f"Unknown media hash profile: {media_hash_profile}")
        self.media_hash_profile = media_hash_profile
        self.options_key = f"media-hash-profile={media_hash_profile}"
        self.collection_notes: list[str] = []

    def with_options(self, *, media_hash_profile: str) -> MediaImageProvider:
        return MediaImageProvider(media_hash_profile)

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        clear_sibling_stems_cache()  # folder listings never outlive one collection run
        self.collection_notes = []
        paths = [path for path in sorted_evidence_files(root.absolute()) if path.suffix.lower() in MEDIA_EXTENSIONS]
        if self.media_hash_profile != "full":
            paths.sort(key=lambda path: (str(path).lower(), str(path)))
        # WHY: A poster that also has an image row needs both digest sets from a single read.
        images = {str(path) for path in paths if path.suffix.lower() in IMAGE_EXTENSIONS}
        posters = {
            str(candidate)
            for path in paths if path.suffix.lower() in AV_EXTENSIONS
            for candidate in media_preview_candidates(path) if str(candidate) in images
        }
        with _media_hash_queue(self.media_hash_profile) as queue:
            for path in queue.ordered_paths(paths, posters):
                try:
                    record = self._record(path, queue)
                except ChangedDuringCollectionError:
                    record = changed_source_record(self.name, path)
                except OSError as exc:
                    record = unreadable_source_record(self.name, path, exc)
                except Exception as exc:  # WHY: one evidence file the readers cannot take never drops the files after it
                    self.collection_notes.append(f"{path}: {type(exc).__name__}: {exc} — 이 파일의 행을 만들지 못했습니다."[:500])
                    continue
                yield record

    def _record(self, path: Path, queue) -> ArtifactRecord:
        suffix = path.suffix.lower()
        if suffix in AV_EXTENSIONS:
            kind = "video" if suffix in VIDEO_EXTENSIONS else "audio"
            return build_media_av_record(
                path,
                media_kind=kind,
                # WHY: The listed alias determines digest policy; cache accesses must stay serial.
                source_hashes=lambda _, source=path: queue.hashes(source),
                preview_hashes=lambda poster: queue.hashes(poster, sidecar=True),
                media_hash_profile=self.media_hash_profile,
            )
        return build_image_record(path, hashes=queue.hashes(path), media_hash_profile=self.media_hash_profile)
