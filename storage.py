"""Read and write lists of records in JSON files, safely.

Two problems this solves:
1. A crash halfway through writing would leave a half-written, broken file.
   Fix: write to a temporary file first, then os.replace() it over the real one.
   os.replace is atomic: other code sees either the old file or the new one, never half.
2. Two requests at the same time could both read the list, both add a record,
   and the second write would erase the first one's record.
   Fix: a lock, so only one read-modify-write runs at a time.
   (Limit: threading.Lock only works inside one process. That is fine for
   `flask run`, which is a single process.)
"""

import json
import os
import tempfile
import threading

_lock = threading.Lock()


class StorageError(Exception):
    """The data file exists but is not a valid JSON list."""


def _read(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError as e:
            # Do NOT return [] here: the next save would overwrite (and wipe)
            # every record in the damaged file.
            raise StorageError(f"{path} is not valid JSON") from e
    if not isinstance(data, list):
        raise StorageError(f"{path} should contain a JSON list")
    return data


def _write(path, items):
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    # The temp file must be in the same folder so os.replace stays atomic.
    fd, tmp_path = tempfile.mkstemp(dir=folder, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=2)
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def read_list(path):
    """Return every record in the file (an empty list if the file doesn't exist yet)."""
    with _lock:
        return _read(path)


def update_list(path, change):
    """Read the list, let `change(items)` modify it in place, then save it.

    Everything happens while holding the lock. Whatever `change` returns is
    returned to the caller (handy for returning the new record).
    """
    with _lock:
        items = _read(path)
        result = change(items)
        _write(path, items)
        return result
