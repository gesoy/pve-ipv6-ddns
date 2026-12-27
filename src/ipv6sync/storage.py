"""Atomic same-directory replacement for configuration and state."""
import json
import os
from pathlib import Path
import tempfile
import threading

_replace_lock = threading.Lock()


def write_file(path, content, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            if os.name == "posix":
                os.fchmod(fd, mode)
            os.fsync(fd)
        with _replace_lock:
            os.replace(tmp, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as stream:
            data = json.load(stream)
    except FileNotFoundError:
        return {} if default is None else default
    if not isinstance(data, dict):
        raise ValueError(f"{path} 必须是 JSON 对象")
    return data
