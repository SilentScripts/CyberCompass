"""Read and write lists of records in JSON files, safely.

What this file does:
  - read every record in a JSON file 
  - read the records, change them, and save them back

"""

import json
import os
import tempfile
import threading

_lock = threading.Lock()  # only one read-modify-write at a time

#Custom exception for a corrupted data file
class StorageError(Exception):
    """The data file exists but is not a valid JSON list."""


def _read(path):
    """Load the list from the file. Call this only while holding _lock."""
    if not os.path.exists(path):
        return []  # no data saved yet

    with open(path, "r", encoding = "utf-8") as f:
        try:
            data = json.load(f)
            
        except json.JSONDecodeError as e:
            # Do NOT return [] here: the next save would overwrite (and wipe)
            # every record in the damaged file.
            raise StorageError(f"{path} is not valid JSON") from e

    if not isinstance(data, list):
        raise StorageError(f"{path} should contain a JSON list")
    return data


# to save list to file without issue, must do it with _lock (so that actions do not get messed up)
def _write(path, items):
    """Save the list to the file safely. Call this only while holding _lock."""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok = True)

    # The temp file must be in the same folder so os.replace stays atomic.
    fd, tmp_path = tempfile.mkstemp(dir = folder, suffix = ".tmp")
    try:
        with os.fdopen(fd, "w", encoding = "utf-8") as f:
            json.dump(items, f, indent = 2)
        os.replace(tmp_path, path)  # swap the finished file in, in one step
        
    except BaseException:
        # Something went wrong: delete the temp file, then pass the error on.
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
