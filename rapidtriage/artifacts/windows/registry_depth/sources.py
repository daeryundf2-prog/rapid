"""Key sources the decoders read: a native hive or a .reg export."""

from __future__ import annotations

from dataclasses import dataclass

from .constants import MAX_DEPTH_KEYS_PER_DECODER, MAX_SUBKEYS_PER_LIST


class RegistryValueMap(dict[str, object]):
    """Value name -> data. Keys keep the stored spelling for display; lookups follow Windows'
    case-insensitive value-name semantics (``Current`` finds a value stored as ``CURRENT``)."""

    def stored_name(self, name: object) -> object:
        if not isinstance(name, str) or dict.__contains__(self, name):
            return name
        wanted = name.casefold()
        return next((stored for stored in self if stored.casefold() == wanted), name)

    def __getitem__(self, name: object) -> object:
        return dict.__getitem__(self, self.stored_name(name))

    def __contains__(self, name: object) -> bool:
        return dict.__contains__(self, self.stored_name(name))

    def get(self, name: object, default: object = None) -> object:  # type: ignore[override]
        return dict.get(self, self.stored_name(name), default)


@dataclass
class KeyView:
    """One key as the decoders see it: root-relative path, values, LastWrite (hive only)."""

    rel: str
    name: str
    values: dict[str, object]
    last_written: str = ""
    native: object = None
    line: int = 0
    ancestry: frozenset[int] = frozenset()

    @property
    def last_written_filetime(self) -> str | None:
        # Preserve all 64 bits in JSON consumers with binary64 number semantics.
        ticks = getattr(self.native, "last_written_filetime", None)
        return str(ticks) if ticks is not None else None


class KeySource:
    """``key(rel)`` and ``subkeys(view)`` over a hive or an export (one hive kind, one user)."""

    hive_kind = ""
    user = ""
    keys_visited = 0
    budget_exhausted = False

    def reset_budget(self) -> None:
        self.keys_visited = 0
        self.budget_exhausted = False

    def charge(self, count: int) -> int:
        """How many of ``count`` keys may still be expanded under :data:`MAX_DEPTH_KEYS_PER_DECODER`."""
        allowed = max(0, min(count, MAX_DEPTH_KEYS_PER_DECODER - self.keys_visited))
        self.keys_visited += allowed
        if allowed < count:
            self.budget_exhausted = True
        return allowed

    def key(self, rel: str) -> KeyView | None:  # pragma: no cover - interface
        raise NotImplementedError

    def subkeys(self, view: KeyView) -> list[KeyView]:  # pragma: no cover - interface
        raise NotImplementedError

    def control_set(self) -> str:  # pragma: no cover - interface
        raise NotImplementedError


class HiveKeySource(KeySource):
    def __init__(self, hive: object, hive_kind: str, user: str = "") -> None:
        self.hive = hive
        self.user = user
        self.hive_kind = hive_kind
        self._ccs: str | None = None

    def _view(self, rel: str, key: object) -> KeyView:
        hive = self.hive
        return KeyView(
            rel=rel,
            name=str(key.name),  # type: ignore[attr-defined]
            values=hive.values_dict(key),  # type: ignore[attr-defined]
            last_written=key.last_written_at,  # type: ignore[attr-defined]
            native=key,
        )

    def key(self, rel: str) -> KeyView | None:
        key = self.hive.open_key(rel)  # type: ignore[attr-defined]
        return self._view(rel, key) if key is not None else None

    def subkeys(self, view: KeyView) -> list[KeyView]:
        """Children of ``view``: each cell once, never the key itself or one of its ancestors."""
        if view.native is None or self.budget_exhausted:
            return []
        own = int(getattr(view.native, "offset", 0) or 0)
        ancestry = view.ancestry | {own}
        seen: set[int] = set()
        unique = []
        for child in self.hive.subkeys(view.native)[:MAX_SUBKEYS_PER_LIST]:  # type: ignore[attr-defined]
            offset = int(getattr(child, "offset", 0) or 0)
            if offset in seen or offset in ancestry:
                continue  # duplicate or cyclic subkey-list entry
            seen.add(offset)
            unique.append(child)
        views = []
        for child in unique[: self.charge(len(unique))]:
            child_view = self._view(f"{view.rel}\\{child.name}", child)
            child_view.ancestry = ancestry
            views.append(child_view)
        return views

    def control_set(self) -> str:
        if self._ccs is None:
            from ..registry import resolve_current_control_set

            self._ccs = resolve_current_control_set(self.hive)[0]  # type: ignore[arg-type]
        return self._ccs


class ExportKeySource(KeySource):
    """Keys of one hive (and one user) of a ``.reg`` export; parents are implied."""

    def __init__(self, hive_kind: str, mount: str, user_sid: str) -> None:
        self.hive_kind = hive_kind
        self.mount = mount
        self.user_sid = user_sid
        self.user = user_sid
        self.keys: dict[str, KeyView] = {}
        self.children: dict[str, dict[str, str]] = {}

    def add(self, rel: str, values: dict[str, object], line: int) -> None:
        parts = [part for part in rel.split("\\") if part]
        rel = "\\".join(parts)
        lowered = rel.casefold()
        existing = self.keys.get(lowered)
        if existing is not None:
            for name, data in values.items():
                existing.values[existing.values.stored_name(name)] = data
        else:
            self.keys[lowered] = KeyView(rel=rel, name=parts[-1] if parts else "", values=RegistryValueMap(values), line=line)
        for index in range(1, len(parts) + 1):
            parent = "\\".join(parts[: index - 1]).casefold()
            child = "\\".join(parts[:index])
            self.children.setdefault(parent, {}).setdefault(child.casefold(), child)

    def key(self, rel: str) -> KeyView | None:
        lowered = "\\".join(part for part in rel.split("\\") if part).casefold()
        view = self.keys.get(lowered)
        if view is None and lowered in self.children:
            original = rel.strip("\\")
            view = KeyView(rel=original, name=original.rsplit("\\", 1)[-1], values=RegistryValueMap())
        return view

    def subkeys(self, view: KeyView) -> list[KeyView]:
        found: list[KeyView] = []
        if self.budget_exhausted:
            return found
        children = sorted(self.children.get(view.rel.casefold(), {}).items())[:MAX_SUBKEYS_PER_LIST]
        for lowered, original in children[: self.charge(len(children))]:
            child = self.keys.get(lowered) or KeyView(rel=original, name=original.rsplit("\\", 1)[-1], values=RegistryValueMap())
            found.append(child)
        return found

    def control_set(self) -> str:
        """``CurrentControlSet``, else the set named by ``Select\\Current``, else the first one exported."""
        select = self.key("Select")
        current = select.values.get("Current") if select is not None else None
        numbered = f"ControlSet{current:03d}" if isinstance(current, int) else ""
        for candidate in ("CurrentControlSet", numbered, "ControlSet001", "ControlSet002"):
            if candidate.casefold() in self.children.get("", {}):
                return candidate
        return "CurrentControlSet"
