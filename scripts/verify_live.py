"""Verify live GitHub Pages responses against the validated collection artifact."""

import sys
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def compare(url, directory):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.query or parts.fragment:
        raise ValueError("Invalid Pages URL.")
    expected = {file.name: file.read_bytes() for file in directory.iterdir() if file.is_file()}
    if "intelligence_status.json" not in expected:
        raise ValueError("Validated dataset is missing its status file.")
    for attempt in range(5):
        mismatching = []
        stamp = time.time_ns()
        for name, content in expected.items():
            address = f"{url.rstrip('/')}/data/{name}?check={stamp}"
            try:
                request = Request(address, headers={"Cache-Control": "no-cache"})
                with urlopen(request, timeout=10) as response:
                    if response.read(len(content) + 1) != content:
                        mismatching.append(name)
            except OSError:
                mismatching.append(name)
        if not mismatching:
            print(f"Live Pages matches all {len(expected)} files in the validated artifact.")
            return
        if attempt < 4:
            time.sleep(5 * (attempt + 1))
    raise ValueError("Live Pages differs from the validated artifact for " + ", ".join(mismatching))


if __name__ == "__main__":
    compare(sys.argv[1], Path(sys.argv[2]))
