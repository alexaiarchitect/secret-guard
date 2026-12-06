"""Read and write files without following a link into a secret, and without leaving debris.

Reading (`read_text`): every file the audit or setup reads goes through here.
The given path and the path it resolves to are both checked: a name that is a
secret path, a resolved target that is a secret path, a target outside the
directory the file is expected in (`root`), a hard-linked file, or anything that
is not a regular file is refused with `UnsafePath`, before a byte is read. The
file is opened by its resolved path with `O_NOFOLLOW | O_NONBLOCK`, and after
opening, `fstat` must show the same device and inode as the path that was
checked, so a swap between the check and the open is detected rather than read.

Residual race: a process that can rename directories inside `root` could swap
an intermediate directory between the check and the open, and swap it back
before the post-open comparison. The comparison narrows that window to the
two system calls; it does not close it. Such a process can already read the
secret itself.

Writing (`write_atomic`): the target and every directory between `root` and the
target must be real directories and files, not symlinks; otherwise the write is
refused with `UnsafePath`. The backup is created with `O_CREAT | O_EXCL |
O_NOFOLLOW` (so a pre-planted, even dangling, link at the backup path is never
written through), the new content goes to an `O_EXCL` temporary file, and
`os.replace` swaps it in; `rename` replaces a link rather than following it. A
`verify` callback re-reads the written file; if it disagrees, the original is
restored and the backup removed. Any failure removes the temporary file, the
backup and any directory this call created, then raises `WriteFailed`.

Following a link (`check_follow_target`, opt-in through setup's `--follow-symlink`
for the user settings file only): the link is resolved once and the real file
must be a regular file owned by the current user with one hard link, not group-
or other-writable and not a secret path, in a directory owned by the user that
is not group- or other-writable. The file is then read and written by its real
path (backup and temporary file next to it), and `write_atomic`'s
`before_replace` callback re-resolves the link and re-checks the file's device
and inode right before `os.replace`, so a link or file swapped in between is
refused, not written. The link itself is left in place.
"""

from __future__ import annotations

import os
import stat
import tempfile
import time
from pathlib import Path

from .shapes import is_secret_path

LIMIT = 2 * 1024 * 1024


class UnsafePath(PermissionError):
    """A file secret-guard will not read or write: secret, linked out, or not a regular file."""

    def __init__(self, path, reason: str, secret: bool = False):
        super().__init__(f"{path}: {reason}")
        self.path = str(path)
        self.reason = reason
        self.secret = secret


class WriteFailed(OSError):
    """A file could not be written; nothing partial was left behind."""


def _within(path: str, root: str) -> bool:
    root = root.rstrip(os.sep) or os.sep
    return path == root or path.startswith(root + os.sep)


def _on_disk_spelling(real: str, root_real: str) -> str:
    """`real` with each component below `root_real` spelled as the directory stores it.

    On a case-insensitive filesystem a link to `.ENV` resolves to a path spelled
    `.ENV`; the stored entry may be `.env`. Each component is matched against the
    directory listing, falling back to `os.path.samefile`, so the secret check
    sees the name the file really has. On a case-sensitive filesystem the
    spelling is already exact and this returns `real` unchanged.
    """
    if not _within(real, root_real) or real == root_real:
        return real
    current = root_real
    for part in os.path.relpath(real, root_real).split(os.sep):
        candidate = os.path.join(current, part)
        try:
            names = os.listdir(current)
        except OSError:
            return real
        if part not in names:
            for name in names:
                other = os.path.join(current, name)
                try:
                    if name.lower() == part.lower() or os.path.samefile(other, candidate):
                        candidate = other
                        break
                except OSError:
                    continue
        current = candidate
    return current


def check_readable(path, root) -> str:
    """The resolved path of `path` if it is safe to read; raise `UnsafePath` otherwise."""
    given = Path(path)
    root_real = os.path.realpath(str(root))
    if is_secret_path(given, base=root) or is_secret_path(given, base=root_real):
        raise UnsafePath(given, "is a secret file; not read", secret=True)
    real = os.path.realpath(str(given))
    linked = real != os.path.join(os.path.realpath(str(given.parent)), given.name)
    real_rel_base = root_real if _within(real, root_real) else None
    stored = _on_disk_spelling(real, root_real)
    if (
        is_secret_path(real, base=real_rel_base)
        or is_secret_path(stored, base=real_rel_base)
        or (real_rel_base is None and is_secret_path(real))
    ):
        raise UnsafePath(given, "is a symlink to a secret file; not read", secret=True)
    if not _within(real, root_real):
        what = "a symlink to a location outside" if linked else "outside"
        raise UnsafePath(given, f"is {what} {root_real}; not read")
    return real


def read_bytes(path, root, limit: int = LIMIT) -> bytes:
    """The bytes of a small regular file under `root`, refusing anything unsafe."""
    real = check_readable(path, root)
    before = os.stat(real)
    if not stat.S_ISREG(before.st_mode):
        raise UnsafePath(path, "is not a regular file; not read")
    if before.st_nlink > 1:
        raise UnsafePath(path, "has more than one hard link, so its real location is unknown; not read")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(real, flags)
    except OSError as exc:
        if getattr(exc, "errno", None) in (40, 62):  # ELOOP on Linux, macOS
            raise UnsafePath(path, "changed into a symlink while being read; not read") from None
        raise
    try:
        after = os.fstat(fd)
        if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(after.st_mode):
            raise UnsafePath(path, "changed while being read; not read")
        if os.path.realpath(str(path)) != real:
            raise UnsafePath(path, "changed while being read; not read")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError(f"{path} is larger than {limit} bytes")
    finally:
        os.close(fd)
    return b"".join(chunks)


def read_text(path, root, strict: bool = False, limit: int = LIMIT) -> str:
    """Read a small text file that lives under `root`, refusing anything unsafe.

    `strict` decodes UTF-8 strictly (settings files); otherwise invalid bytes
    are replaced (prose such as CLAUDE.md).
    """
    data = read_bytes(path, root, limit)
    if strict:
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(f"{path} is not valid UTF-8") from None
    return data.decode("utf-8", errors="replace")


def lexists(path) -> bool:
    return os.path.lexists(str(path))


def link_problem(path, root) -> str:
    """A message when `path`, or a directory between `root` and it, is a symlink; "" otherwise."""
    target = Path(path)
    try:
        rel = target.relative_to(Path(root))
    except ValueError:
        return f"{target} is outside {root}"
    current = Path(root)
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            return f"{current} is a symlink; secret-guard does not read or write settings through links"
    return ""


def check_writable_path(path, root) -> str:
    """Why `path` must not or cannot be written, or "" when it can.

    Refuses a symlinked target or a symlinked directory between `root` and the
    target, a target that is not a regular file, and directories without write
    permission.
    """
    target = Path(path)
    root = Path(root)
    try:
        rel = target.relative_to(root)
    except ValueError:
        return f"{target} is outside {root}"
    current = root
    for part in rel.parts[:-1]:
        current = current / part
        if current.is_symlink():
            return f"{current} is a symlink; secret-guard does not write through links"
        if lexists(current) and not current.is_dir():
            return f"{current} is not a directory"
    if target.is_symlink():
        return f"{target} is a symlink; secret-guard does not write through links"
    if lexists(target) and not target.is_file():
        return f"{target} is not a regular file"
    if lexists(target) and not os.access(str(target), os.W_OK):
        return f"{target} is not writable"
    parent = target.parent
    while not lexists(parent):
        parent = parent.parent
    if not os.access(str(parent), os.W_OK | os.X_OK):
        return f"cannot create files in {parent}"
    return ""


_GROUP_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH


class FollowTarget:
    """A checked symlink and the real file it points to (`real`, with its device and inode)."""

    def __init__(self, link: Path, real: Path, ident: tuple):
        self.link = link
        self.real = real
        self.ident = ident

    def recheck(self) -> None:
        """Raise `UnsafePath` if the link now resolves elsewhere or the file was replaced."""
        if os.path.realpath(str(self.link)) != str(self.real):
            raise UnsafePath(self.link, "now points somewhere else than when it was checked; not written")
        try:
            st = os.lstat(str(self.real))
        except OSError:
            raise UnsafePath(self.link, f"its target {self.real} disappeared; not written") from None
        if (st.st_dev, st.st_ino) != self.ident or not stat.S_ISREG(st.st_mode):
            raise UnsafePath(self.link, f"its target {self.real} was replaced; not written")


def check_follow_target(link) -> FollowTarget:
    """Check that the symlink `link` may be written through; raise `UnsafePath` otherwise.

    The real file must be a regular file owned by this user, with one hard link, not writable by group or
    others and not a secret path; its directory must be owned by this user and not writable by group or others.
    """
    link = Path(link)
    if not link.is_symlink():
        raise UnsafePath(link, "is not a symlink")
    real = Path(os.path.realpath(str(link)))
    uid = os.getuid()
    if is_secret_path(real) or is_secret_path(link):
        raise UnsafePath(link, f"is a symlink to {real}, a secret file; not followed", secret=True)
    try:
        st = os.lstat(str(real))
    except OSError:
        raise UnsafePath(link, f"is a symlink to {real}, which does not exist; not followed") from None
    if not stat.S_ISREG(st.st_mode):
        raise UnsafePath(link, f"is a symlink to {real}, which is not a regular file; not followed")
    if st.st_uid != uid:
        raise UnsafePath(link, f"is a symlink to {real}, which another user owns; not followed")
    if st.st_nlink != 1:
        raise UnsafePath(link, f"is a symlink to {real}, which has more than one hard link; not followed")
    if st.st_mode & _GROUP_OTHER_WRITE:
        raise UnsafePath(link, f"is a symlink to {real}, which group or others can write; not followed")
    parent = real.parent
    try:
        pst = os.stat(str(parent))
    except OSError:
        raise UnsafePath(link, f"the folder of its target {parent} cannot be checked; not followed") from None
    if pst.st_uid != uid:
        raise UnsafePath(link, f"the folder of its target, {parent}, is owned by another user; not followed")
    if pst.st_mode & _GROUP_OTHER_WRITE:
        raise UnsafePath(link, f"the folder of its target, {parent}, is writable by group or others; not followed")
    return FollowTarget(link, real, (st.st_dev, st.st_ino))


def backup_path(path: Path, stamp=None) -> Path:
    stamp = stamp or time.strftime("%Y%m%d-%H%M%S")
    candidate = path.with_name(f"{path.name}.bak-{stamp}")
    counter = 1
    while lexists(candidate):
        candidate = path.with_name(f"{path.name}.bak-{stamp}-{counter}")
        counter += 1
    return candidate


def _create_exclusive(path: Path, data: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def write_atomic(path, text: str, root, verify=None, before_replace=None) -> str:
    """Write `text` to `path` (under `root`) atomically, after an exclusive backup.

    Returns the backup path ("" for a new file). Raises `UnsafePath` for a link
    and `WriteFailed` for any other failure, leaving no partial file behind.
    `before_replace`, when given, is called right before each `os.replace` and
    may raise `UnsafePath` to stop the write (see `FollowTarget.recheck`).
    """
    target = Path(path)
    problem = check_writable_path(target, root)
    if problem:
        if "symlink" in problem:
            raise UnsafePath(target, problem)
        raise WriteFailed(problem)
    data = text.encode("utf-8")
    backup = ""
    tmp = ""
    created_dirs = []
    original = None
    mode = 0o600
    replaced = False

    def put(content: bytes) -> None:
        nonlocal tmp
        fd, tmp = tempfile.mkstemp(prefix="." + target.name + ".", suffix=".tmp", dir=str(target.parent))
        try:
            os.write(fd, content)
            os.fsync(fd)
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
        if target.is_symlink():
            raise UnsafePath(target, "became a symlink during the write; not written")
        if before_replace is not None:
            before_replace()
        os.replace(tmp, str(target))
        tmp = ""

    def restore() -> None:
        if original is None:
            if lexists(target) and not target.is_symlink():
                os.unlink(str(target))
        else:
            put(original)

    try:
        missing = []
        parent = target.parent
        while not lexists(parent):
            missing.append(parent)
            parent = parent.parent
        for directory in reversed(missing):
            directory.mkdir()
            created_dirs.append(directory)
        if lexists(target):
            original = read_bytes(target, root)
            mode = stat.S_IMODE(os.lstat(str(target)).st_mode)
            bak = backup_path(target)
            _create_exclusive(bak, original, mode)
            backup = str(bak)
        put(data)
        replaced = True
        if verify is not None and not verify(read_text(target, root, strict=True)):
            raise WriteFailed(f"{target} did not read back as intended; the original was restored")
    except BaseException as exc:
        if replaced:
            try:
                restore()
            except BaseException:
                # The original could not be put back: keep the backup so nothing is lost.
                backup = ""
        for leftover in (tmp, backup):
            if leftover and lexists(leftover):
                os.unlink(leftover)
        for directory in reversed(created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass
        if isinstance(exc, (UnsafePath, WriteFailed)):
            raise
        if isinstance(exc, OSError):
            raise WriteFailed(f"could not write {target}: {exc.strerror or exc}") from exc
        raise
    return backup
