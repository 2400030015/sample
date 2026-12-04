"""Read-only, path-traversal-safe repository snapshot loader."""

from __future__ import annotations

from pathlib import Path


class SnapshotLoader:
    def __init__(self, allowed_roots: list[Path]) -> None:
        self.allowed_roots = [p.resolve() for p in allowed_roots]

    def resolve_folder(self, source_code_folder: str) -> Path:
        raw_path = Path(source_code_folder)
        if raw_path.is_absolute():
            candidate = raw_path.resolve()
            if self._is_under_allowed(candidate) and candidate.is_dir():
                return candidate
            raise ValueError(f"Snapshot path outside allowed roots: {source_code_folder}")

        for root in self.allowed_roots:
            candidate = (root / raw_path).resolve()
            if self._is_under_root(candidate, root) and candidate.is_dir():
                return candidate
        raise FileNotFoundError(f"Snapshot folder not found: {source_code_folder}")

    def list_java_files(self, snapshot_dir: Path) -> list[Path]:
        resolved_dir = snapshot_dir.resolve()
        if not self._is_under_allowed(resolved_dir):
            raise ValueError(f"Snapshot directory outside allowed roots: {snapshot_dir}")
        files = [p for p in resolved_dir.rglob("*.java") if p.is_file()]
        return sorted(files, key=lambda p: p.relative_to(resolved_dir).as_posix())

    def read_file_safe(self, snapshot_dir: Path, filename: str) -> str:
        resolved_dir = snapshot_dir.resolve()
        if not self._is_under_allowed(resolved_dir):
            raise ValueError(f"Snapshot directory outside allowed roots: {snapshot_dir}")

        target = (resolved_dir / filename).resolve()
        if not self._is_under_root(target, resolved_dir):
            raise ValueError(f"Path traversal blocked for file: {filename}")
        if not target.is_file():
            raise FileNotFoundError(f"File not found in snapshot: {filename}")
        return target.read_text(encoding="utf-8")

    def _is_under_allowed(self, candidate: Path) -> bool:
        return any(self._is_under_root(candidate, root) for root in self.allowed_roots)

    @staticmethod
    def _is_under_root(candidate: Path, root: Path) -> bool:
        try:
            candidate.relative_to(root)
            return True
        except ValueError:
            return False
