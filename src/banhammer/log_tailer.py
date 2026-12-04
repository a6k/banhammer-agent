import glob
import ipaddress
import os
import re
from datetime import datetime, timezone
from typing import Iterator

BAN_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\d+\s+"
    r"fail2ban\.actions\s+\[\d+\]:\s+NOTICE\s+"
    r"\[(\w[\w-]*)\]\s+(Ban|Unban)\s+(\S+)"
)

# Number of bytes to use for content fingerprinting
_FINGERPRINT_BYTES = 64


def parse_fail2ban_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None
    match = BAN_PATTERN.match(line)
    if not match:
        return None
    timestamp_str, jail, action, ip = match.groups()

    # MED-4: Validate IP before returning event
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None

    # fail2ban writes the local time of the server, not UTC. astimezone() on a naive
    # datetime assumes local time; the result is stored and sent as UTC.
    timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S").astimezone(timezone.utc)
    return {
        "type": action.lower(),
        "jail": jail,
        "ip": ip,
        "timestamp": timestamp,
    }


def _read_fingerprint(path: str, position: int) -> bytes | None:
    """Read a fingerprint of the file content ending at *position*.

    Returns up to _FINGERPRINT_BYTES bytes ending at *position*, or None if
    the file cannot be read or *position* is 0.
    """
    if position == 0:
        return None
    try:
        start = max(0, position - _FINGERPRINT_BYTES)
        with open(path, "rb") as f:
            f.seek(start)
            return f.read(position - start)
    except OSError:
        return None


_COMPRESSED = (".gz", ".bz2", ".xz", ".zst", ".z")


class LogTailer:
    """Follows fail2ban.log and yields ban and unban events.

    *state* is what `state()` returned when the agent last stopped: log path, inode, read
    position and a fingerprint of what was read last. With it the tailer continues where it
    stopped, also when the log was rotated in the meantime: then the end of the rotated file
    is read first. Without it the tailer starts at the end of the file.
    """

    def __init__(self, log_path: str, state: dict | None = None):
        self.log_path = log_path
        self._inode: int | None = None
        self._position: int = 0
        self._fingerprint: bytes | None = None
        if state and state.get("log_path") == log_path and state.get("inode") is not None:
            # poll() checks this against the file as it is now (same file, rotated,
            # truncated) and decides where to read.
            self._inode = state["inode"]
            self._position = max(0, int(state["position"]))
            self._fingerprint = state.get("fingerprint")
        else:
            self._init_position()

    def state(self) -> dict:
        return {
            "log_path": self.log_path,
            "inode": self._inode,
            "position": self._position,
            "fingerprint": self._fingerprint,
        }

    def _init_position(self):
        try:
            stat = os.stat(self.log_path)
            self._inode = stat.st_ino
            self._position = stat.st_size
            self._fingerprint = _read_fingerprint(self.log_path, self._position)
        except FileNotFoundError:
            self._inode = None
            self._position = 0
            self._fingerprint = None

    def _detect_rotation(self) -> bool:
        try:
            stat = os.stat(self.log_path)
        except FileNotFoundError:
            return False

        # Different inode: classic log rotation (rename + new file)
        if self._inode is not None and stat.st_ino != self._inode:
            return True

        # File is smaller than our stored read position: truncation
        if stat.st_size < self._position:
            return True

        # Same inode, same or larger size: verify content continuity.
        # If the file was truncated to 0 then rewritten (e.g. via write_text),
        # the fingerprint of the bytes we last read will no longer match the
        # content at the same offset.
        if self._position > 0 and self._fingerprint is not None:
            current_fp = _read_fingerprint(self.log_path, self._position)
            if current_fp is not None and current_fp != self._fingerprint:
                return True

        return False

    def _find_rotated(self, inode: int) -> str | None:
        """The file the log was renamed to (fail2ban.log.1, fail2ban.log-20261204): the
        uncompressed neighbour with the inode we were reading."""
        for path in glob.glob(self.log_path + ".*") + glob.glob(self.log_path + "-*"):
            if path.endswith(_COMPRESSED):
                continue
            try:
                stat = os.stat(path)
            except OSError:
                continue
            if stat.st_ino == inode and os.path.isfile(path):
                return path
        return None

    def poll(self) -> Iterator[dict]:
        if self._detect_rotation():
            rotated = self._find_rotated(self._inode) if self._inode is not None else None
            if rotated is not None:
                # What was written to the old file after the last poll is read first.
                yield from self._read(rotated)
            self._position = 0
            self._fingerprint = None
            try:
                self._inode = os.stat(self.log_path).st_ino
            except FileNotFoundError:
                return
        yield from self._read(self.log_path)

    def _read(self, path: str) -> Iterator[dict]:
        try:
            with open(path, "rb") as f:
                f.seek(self._position)
                try:
                    for raw in f:
                        if not raw.endswith(b"\n"):
                            # A line still being written. Taking it now would cut the IP
                            # short (1.2.3.4 of 1.2.3.45) and lose the rest, so the
                            # position stays before it and the next poll reads it whole.
                            break
                        event = parse_fail2ban_line(raw.decode("utf-8", errors="replace"))
                        if event is not None:
                            yield event
                        # Only after the consumer has dealt with the event: if it fails
                        # on it, the line is read again (duplicates are ignored).
                        self._position += len(raw)
                finally:
                    # Keep the fingerprint in step with the position, also when the
                    # consumer stops early, or the next poll would see a rotation.
                    self._fingerprint = _read_fingerprint(path, self._position)
        except FileNotFoundError:
            return
