#!/usr/bin/env python3
"""Download pinned, SHA256-verified Linux amd64 fixtures for CI/loopback tests.

No package installation or service registration. Never extract archive paths.
Update pins intentionally when the compatibility baseline changes.
"""
import gzip
import hashlib
import io
from pathlib import Path
import sys
import tarfile
import urllib.request

FIXTURES = (
    ("sing-box", "https://github.com/SagerNet/sing-box/releases/download/v1.14.7/"
     "sing-box-1.14.7-linux-amd64-musl.tar.gz",
     "eeefe94753321ecf679d5f12e5e7c287889304be50a7185b975a55a6e900fc39",
     "sing-box-1.14.7-linux-amd64-musl/sing-box"),
    ("mihomo", "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/"
     "mihomo-linux-amd64-compatible-v1.19.34.gz",
     "2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06", None),
)
MAX_ARCHIVE = 128 << 20
MAX_BINARY = 192 << 20


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: fetch-test-cores.py NEW_OR_PRIVATE_DIRECTORY")
    dest = Path(sys.argv[1]).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for name, url, sha256, member in FIXTURES:
        archive = dest / url.rsplit("/", 1)[1]
        if archive.exists() and archive.stat().st_size <= MAX_ARCHIVE:
            data = archive.read_bytes()
        else:
            data = b""
        if hashlib.sha256(data).hexdigest() != sha256:
            with urllib.request.urlopen(url, timeout=120) as response:
                if not response.url.startswith("https://"):
                    raise RuntimeError("non-HTTPS redirect")
                data = response.read(MAX_ARCHIVE + 1)
            if len(data) > MAX_ARCHIVE or hashlib.sha256(data).hexdigest() != sha256:
                raise RuntimeError(f"{name}: archive exceeds limit or SHA256 mismatch")
            archive.write_bytes(data)
        if member:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
                matches = [m for m in bundle if m.name == member]
                if len(matches) != 1 or not matches[0].isfile() or matches[0].size > MAX_BINARY:
                    raise RuntimeError("unexpected sing-box archive member")
                with bundle.extractfile(matches[0]) as source:
                    binary = source.read(MAX_BINARY + 1)
        else:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as source:
                binary = source.read(MAX_BINARY + 1)
        if len(binary) > MAX_BINARY or not binary.startswith(b"\x7fELF"):
            raise RuntimeError(f"{name}: invalid or oversized ELF binary")
        path = dest / name
        path.write_bytes(binary)
        path.chmod(0o700)
        print(f"Verified {name}: archive SHA256 {sha256}", flush=True)


if __name__ == "__main__":
    main()
