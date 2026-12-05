"""Validate the exact binding distribution set and fetch published registry bytes."""
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def packages(directory, version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("unexpected version")
    names = sorted(path.name for path in directory.iterdir())
    platforms = [r"manylinux_2_[0-9]+_aarch64", r"manylinux_2_[0-9]+_x86_64",
                 "macosx_11_0_arm64", "macosx_11_0_x86_64", "win_amd64", "win_arm64"]
    prefix = re.escape(f"pleno_dlp-{version}-py3-none-")
    patterns = [prefix + platform + r"\.whl" for platform in platforms]
    patterns.append(re.escape(f"pleno-dlp-{version}.tgz"))
    if len(names) != len(patterns) or any(
        sum(bool(re.fullmatch(pattern, name)) for name in names) != 1 for pattern in patterns
    ):
        raise ValueError(f"unexpected release package set: {names}")
    return {name: "sha256:" + hashlib.sha256((directory / name).read_bytes()).hexdigest()
            for name in names}


def registry(registry_name, directory, version):
    expected = packages(directory, version)
    pypi = registry_name == "pypi"
    expected = {k: v for k, v in expected.items() if k.endswith(".whl" if pypi else ".tgz")}
    url = (f"https://pypi.org/pypi/pleno-dlp/{version}/json" if pypi else
           f"https://registry.npmjs.org/pleno-dlp/{version}")
    for attempt in range(10):
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                metadata = json.load(response)
            files = ({item["filename"]: item["url"] for item in metadata["urls"]} if pypi else
                     {f"pleno-dlp-{version}.tgz": metadata["dist"]["tarball"]})
            if files.keys() - expected.keys():
                raise ValueError("unexpected registry files")
            if files.keys() == expected.keys():
                for name, location in files.items():
                    with urllib.request.urlopen(location, timeout=60) as response:
                        digest = hashlib.sha256(response.read()).hexdigest()
                    if expected[name] != "sha256:" + digest:
                        raise ValueError(f"registry digest mismatch: {name}")
                return
        except urllib.error.HTTPError as error:
            if error.code != 404 and error.code < 500:
                raise
        if attempt < 9:
            time.sleep(15)
    raise RuntimeError(f"{registry_name} version incomplete or awaiting approval; retry verification")


if __name__ == "__main__":
    action, path, version = sys.argv[1:]
    if action == "manifest":
        print(json.dumps(packages(Path(path), version), separators=(",", ":")))
    else:
        registry(action, Path(path), version)
