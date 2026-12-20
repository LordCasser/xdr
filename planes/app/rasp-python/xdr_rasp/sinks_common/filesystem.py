"""Filesystem access & archive extraction (`zipfile`/`tarfile`) traversal / Zip-Slip guards."""

from __future__ import annotations

import builtins
import errno
import os
import stat
import tarfile
import zipfile
from pathlib import Path
from typing import Any, IO, Iterable, Optional

from xdr_rasp.bridge.native import RaspAgent, RaspSecurityBlocked, resolve_agent
from xdr_rasp.bridge.tlv import Verdict, VerdictAction
from xdr_rasp.context.scope import RequestContext, current_request

_WRITE_MODE_CHARS = frozenset("wax+")

DEFAULT_MAX_ARCHIVE_ENTRIES = 1024
DEFAULT_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024  # 64 MiB

_SYMLINK_FILE_ERRNOS = frozenset(
    code
    for name in ("ELOOP", "EMLINK")
    if (code := getattr(errno, name, None)) is not None
)
_SYMLINK_DIR_ERRNOS = _SYMLINK_FILE_ERRNOS | frozenset(
    code
    for name in ("ENOTDIR",)
    if (code := getattr(errno, name, None)) is not None
)


def check_file_access(
    path: str | bytes | os.PathLike[Any],
    *,
    write: bool = False,
    archive_root: Optional[str | bytes | os.PathLike[Any]] = None,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Verdict:
    """Evaluates a filesystem path against traversal, double-encoding, Zip-Slip, and sensitive files."""
    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()
    path_str = os.fsdecode(path)
    root_str = os.fsdecode(archive_root) if archive_root is not None else None
    active_req = req if req is not None else current_request()
    return active_agent.eval_file_access(
        path_str,
        write=write,
        archive_root=root_str,
        req=active_req,
        raise_on_block=True,
    )


def safe_open(
    file: str | bytes | os.PathLike[Any],
    mode: str = "r",
    *args: Any,
    agent: Optional[RaspAgent] = None,
    **kwargs: Any,
) -> IO[Any]:
    """Protected drop-in wrapper for `builtins.open`."""
    is_write = any(ch in _WRITE_MODE_CHARS for ch in mode)
    check_file_access(file, write=is_write, agent=agent)
    return builtins.open(file, mode, *args, **kwargs)


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _report_or_block_archive(
    active_agent: Optional[RaspAgent],
    req: Optional[RequestContext],
    *,
    detector_id: str,
    summary: str,
    evidence: str,
    ioa_id: str = "IOA-APP-PATH-003",
) -> None:
    if active_agent is not None:
        active_agent.report_vm_detection(
            detector_id=detector_id,
            category="path_traversal",
            high_confidence=True,
            summary=summary,
            evidence=evidence[:180],
            req=req,
            raise_on_block=True,
        )
    else:
        raise RaspSecurityBlocked(
            Verdict(
                action=VerdictAction.BLOCK_REQUEST,
                http_status=403,
                flags=1,
                rule_id=detector_id,
                ioa_id=ioa_id,
                detail_code=0,
                class_uid=6002,
            )
        )


def _normalize_archive_rel_parts(entry_name: str) -> Optional[tuple[str, ...]]:
    """Splits a relative archive entry name into safe path components, or returns None if escaping."""
    if "\x00" in entry_name:
        return None
    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/"):
        return None
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return None

    parts: list[str] = []
    for segment in normalized.split("/"):
        if not segment or segment == ".":
            continue
        if segment == "..":
            return None
        parts.append(segment)
    return tuple(parts)


def _has_symlink_component(dest_root: Path, rel_parts: tuple[str, ...]) -> bool:
    cur = dest_root
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _supports_dir_fd() -> bool:
    return (
        os.open in os.supports_dir_fd
        and os.mkdir in os.supports_dir_fd
        and hasattr(os, "O_DIRECTORY")
    )


def _ensure_safe_dir_fd(dest_root: Path, dir_parts: tuple[str, ...]) -> int:
    """Traverses and creates directory components under `dest_root` with `O_DIRECTORY | O_NOFOLLOW`."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cur_fd = os.open(dest_root, dir_flags)
    try:
        for part in dir_parts:
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = os.open(part, dir_flags | nofollow, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _create_safe_extract_dir(
    dest_root: Path,
    dir_parts: tuple[str, ...],
    active_agent: Optional[RaspAgent],
    req: Optional[RequestContext],
    entry_name: str,
) -> bool:
    if not dir_parts:
        return True
    if _supports_dir_fd():
        try:
            fd = _ensure_safe_dir_fd(dest_root, dir_parts)
            os.close(fd)
            return True
        except OSError as exc:
            if exc.errno in _SYMLINK_DIR_ERRNOS:
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.symlink_toctou",
                    summary=f"archive extraction refused symlink directory `{entry_name}`",
                    evidence=entry_name,
                )
                return False
            raise

    cur = dest_root
    for part in dir_parts:
        cur = cur / part
        if cur.is_symlink():
            _report_or_block_archive(
                active_agent,
                req,
                detector_id="python.archive.symlink_toctou",
                summary=f"archive extraction refused symlink directory `{entry_name}`",
                evidence=entry_name,
            )
            return False
        cur.mkdir(mode=0o700, exist_ok=True)
    return True


def _open_safe_extract_file(
    dest_root: Path,
    rel_parts: tuple[str, ...],
    active_agent: Optional[RaspAgent],
    req: Optional[RequestContext],
    entry_name: str,
) -> Optional[IO[bytes]]:
    """Opens an archive extraction target file atomically with `O_NOFOLLOW` and `0o600`."""
    if not rel_parts:
        return None
    file_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
    )

    if _supports_dir_fd():
        parent_fd: Optional[int] = None
        try:
            parent_fd = _ensure_safe_dir_fd(dest_root, rel_parts[:-1])
            fd = os.open(rel_parts[-1], file_flags, 0o600, dir_fd=parent_fd)
        except OSError as exc:
            is_dir_err = parent_fd is None and exc.errno in _SYMLINK_DIR_ERRNOS
            is_file_err = parent_fd is not None and exc.errno in _SYMLINK_FILE_ERRNOS
            if is_dir_err or is_file_err:
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.symlink_toctou",
                    summary=f"archive extraction refused symlink target `{entry_name}`",
                    evidence=entry_name,
                )
                return None
            raise
        finally:
            if parent_fd is not None:
                os.close(parent_fd)
    else:
        if not _create_safe_extract_dir(
            dest_root, rel_parts[:-1], active_agent, req, entry_name
        ):
            return None
        target = dest_root.joinpath(*rel_parts)
        if target.is_symlink() or not _is_within_root(dest_root, target.parent.resolve()):
            _report_or_block_archive(
                active_agent,
                req,
                detector_id="python.archive.symlink_toctou",
                summary=f"archive extraction refused symlink target `{entry_name}`",
                evidence=entry_name,
            )
            return None
        try:
            fd = os.open(target, file_flags, 0o600)
        except OSError as exc:
            if exc.errno in _SYMLINK_FILE_ERRNOS:
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.symlink_toctou",
                    summary=f"archive extraction refused symlink target `{entry_name}`",
                    evidence=entry_name,
                )
                return None
            raise

    try:
        return os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        raise


def safe_extract_zip(
    archive: zipfile.ZipFile | str | os.PathLike[str] | IO[bytes],
    dest_dir: str | os.PathLike[str],
    *,
    agent: Optional[RaspAgent] = None,
    members: Optional[Iterable[str | zipfile.ZipInfo]] = None,
    max_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> list[Path]:
    """Safely extracts a ZIP archive with Zip-Slip, archive-bomb, and symlink-TOCTOU guards."""
    dest_root = Path(dest_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    active_agent = resolve_agent(agent)
    req = current_request()
    entry_limit = max(0, int(max_entries))
    byte_limit = max(0, int(max_total_bytes))

    owns_zip = not isinstance(archive, zipfile.ZipFile)
    zf = archive if isinstance(archive, zipfile.ZipFile) else zipfile.ZipFile(archive, "r")
    try:
        if members is None:
            infos = zf.infolist()
        else:
            infos = [
                m if isinstance(m, zipfile.ZipInfo) else zf.getinfo(m)
                for m in members
            ]

        if len(infos) > entry_limit:
            _report_or_block_archive(
                active_agent,
                req,
                detector_id="python.archive.bomb_entry_limit",
                summary=f"ZIP archive entry count {len(infos)} exceeds limit {entry_limit}",
                evidence=f"entries={len(infos)} max_entries={entry_limit}",
            )
            return []

        declared_bytes = 0
        validated_targets: list[tuple[zipfile.ZipInfo, tuple[str, ...], Path]] = []
        for info in infos:
            entry_name = info.filename
            if active_agent is not None:
                active_agent.eval_file_access(
                    entry_name,
                    write=True,
                    archive_root=str(dest_root),
                    req=req,
                    raise_on_block=True,
                )

            # Reject symlinks inside ZIP archives (`S_IFLNK`).
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.zip_symlink",
                    summary=f"ZIP archive contains symbolic link `{entry_name}`",
                    evidence=entry_name,
                )
                continue

            if not info.is_dir():
                declared_bytes += max(0, int(info.file_size))
                if declared_bytes > byte_limit:
                    _report_or_block_archive(
                        active_agent,
                        req,
                        detector_id="python.archive.bomb_size_limit",
                        summary=(
                            f"ZIP archive declared size {declared_bytes} exceeds limit {byte_limit}"
                        ),
                        evidence=f"bytes={declared_bytes} max_bytes={byte_limit} entry={entry_name}",
                    )
                    return []

            rel_parts = _normalize_archive_rel_parts(entry_name)
            if rel_parts is None:
                if active_agent is None:
                    raise ValueError(f"ZIP entry escapes destination root: {entry_name}")
                continue

            if _has_symlink_component(dest_root, rel_parts):
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.symlink_toctou",
                    summary=f"ZIP extraction target traverses existing symlink `{entry_name}`",
                    evidence=entry_name,
                )
                continue

            target = dest_root.joinpath(*rel_parts) if rel_parts else dest_root
            resolved_target = target.resolve()
            if not _is_within_root(dest_root, resolved_target):
                if active_agent is None:
                    raise ValueError(f"ZIP entry escapes destination root: {entry_name}")
                continue
            validated_targets.append((info, rel_parts, target))

        extracted: list[Path] = []
        written_total = 0
        for info, rel_parts, target in validated_targets:
            if info.is_dir():
                _create_safe_extract_dir(
                    dest_root, rel_parts, active_agent, req, info.filename
                )
                continue
            dst = _open_safe_extract_file(
                dest_root, rel_parts, active_agent, req, info.filename
            )
            if dst is None:
                continue
            exceeded = False
            completed = False
            try:
                with dst, zf.open(info, "r") as src:
                    while True:
                        remaining = byte_limit - written_total
                        read_size = min(65536, remaining + 1)
                        chunk = src.read(read_size)
                        if not chunk:
                            break
                        written_total += len(chunk)
                        if written_total > byte_limit:
                            exceeded = True
                            break
                        dst.write(chunk)
                completed = not exceeded
            finally:
                if not completed:
                    try:
                        target.unlink(missing_ok=True)
                    except OSError:
                        pass
            if exceeded:
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.bomb_size_limit",
                    summary=(
                        f"ZIP archive decompressed size exceeds limit {byte_limit} bytes"
                    ),
                    evidence=f"bytes={written_total} max_bytes={byte_limit} entry={info.filename}",
                )
                return extracted
            extracted.append(target)
        return extracted
    finally:
        if owns_zip:
            zf.close()


def safe_extract_tar(
    archive: tarfile.TarFile | str | os.PathLike[str] | IO[bytes],
    dest_dir: str | os.PathLike[str],
    *,
    agent: Optional[RaspAgent] = None,
    members: Optional[Iterable[tarfile.TarInfo]] = None,
    max_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
) -> list[Path]:
    """Safely extracts a TAR archive with Zip-Slip, archive-bomb, and symlink-TOCTOU guards."""
    dest_root = Path(dest_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    active_agent = resolve_agent(agent)
    req = current_request()
    entry_limit = max(0, int(max_entries))
    byte_limit = max(0, int(max_total_bytes))

    owns_tar = not isinstance(archive, tarfile.TarFile)
    if isinstance(archive, tarfile.TarFile):
        tf = archive
    elif isinstance(archive, (str, os.PathLike)):
        tf = tarfile.open(archive, "r:*")
    else:
        tf = tarfile.open(fileobj=archive, mode="r:*")

    try:
        tar_members = list(tf.getmembers() if members is None else members)
        if len(tar_members) > entry_limit:
            _report_or_block_archive(
                active_agent,
                req,
                detector_id="python.archive.bomb_entry_limit",
                summary=f"TAR archive entry count {len(tar_members)} exceeds limit {entry_limit}",
                evidence=f"entries={len(tar_members)} max_entries={entry_limit}",
            )
            return []

        declared_bytes = 0
        validated: list[tuple[tarfile.TarInfo, tuple[str, ...], Path]] = []

        for member in tar_members:
            if active_agent is not None:
                active_agent.eval_file_access(
                    member.name,
                    write=True,
                    archive_root=str(dest_root),
                    req=req,
                    raise_on_block=True,
                )

            if member.isdev() or member.isfifo():
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.tar_special_node",
                    summary=f"TAR archive contains device/FIFO node `{member.name}`",
                    evidence=member.name,
                )
                continue

            if member.issym() or member.islnk():
                link_target = member.linkname
                if not os.path.isabs(link_target):
                    rel_parent = os.path.dirname(member.name)
                    link_check_path = os.path.normpath(
                        os.path.join(rel_parent, link_target)
                    )
                else:
                    link_check_path = link_target
                if active_agent is not None:
                    active_agent.eval_file_access(
                        link_check_path,
                        write=True,
                        archive_root=str(dest_root),
                        req=req,
                        raise_on_block=True,
                    )
                # Do not materialize symlinks/hardlinks from untrusted archives.
                continue

            if member.isfile():
                declared_bytes += max(0, int(member.size))
                if declared_bytes > byte_limit:
                    _report_or_block_archive(
                        active_agent,
                        req,
                        detector_id="python.archive.bomb_size_limit",
                        summary=(
                            f"TAR archive declared size {declared_bytes} exceeds limit {byte_limit}"
                        ),
                        evidence=f"bytes={declared_bytes} max_bytes={byte_limit} entry={member.name}",
                    )
                    return []

            rel_parts = _normalize_archive_rel_parts(member.name)
            if rel_parts is None:
                if active_agent is None:
                    raise ValueError(f"TAR entry escapes destination root: {member.name}")
                continue

            if _has_symlink_component(dest_root, rel_parts):
                _report_or_block_archive(
                    active_agent,
                    req,
                    detector_id="python.archive.symlink_toctou",
                    summary=f"TAR extraction target traverses existing symlink `{member.name}`",
                    evidence=member.name,
                )
                continue

            target = dest_root.joinpath(*rel_parts) if rel_parts else dest_root
            resolved_target = target.resolve()
            if not _is_within_root(dest_root, resolved_target):
                if active_agent is None:
                    raise ValueError(f"TAR entry escapes destination root: {member.name}")
                continue
            validated.append((member, rel_parts, target))

        extracted: list[Path] = []
        written_total = 0
        for member, rel_parts, target in validated:
            if member.isdir():
                _create_safe_extract_dir(
                    dest_root, rel_parts, active_agent, req, member.name
                )
            elif member.isfile():
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src:
                    dst = _open_safe_extract_file(
                        dest_root, rel_parts, active_agent, req, member.name
                    )
                    if dst is None:
                        continue
                    exceeded = False
                    completed = False
                    try:
                        with dst:
                            while True:
                                remaining = byte_limit - written_total
                                read_size = min(65536, remaining + 1)
                                chunk = src.read(read_size)
                                if not chunk:
                                    break
                                written_total += len(chunk)
                                if written_total > byte_limit:
                                    exceeded = True
                                    break
                                dst.write(chunk)
                        completed = not exceeded
                    finally:
                        if not completed:
                            try:
                                target.unlink(missing_ok=True)
                            except OSError:
                                pass
                if exceeded:
                    _report_or_block_archive(
                        active_agent,
                        req,
                        detector_id="python.archive.bomb_size_limit",
                        summary=(
                            f"TAR archive decompressed size exceeds limit {byte_limit} bytes"
                        ),
                        evidence=f"bytes={written_total} max_bytes={byte_limit} entry={member.name}",
                    )
                    return extracted
                extracted.append(target)
        return extracted
    finally:
        if owns_tar:
            tf.close()
