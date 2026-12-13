#!/usr/bin/env python3
"""Offline bootstrap integration tests. No root, network, or installation."""
import hashlib
import io
import os
import re
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

BOOTSTRAP = Path(__file__).resolve().parent.parent / "bootstrap.sh"
VERSION = re.search(r'^const Version = "([0-9.]+)"$',
                    (BOOTSTRAP.parent / "internal/model/model.go").read_text(), re.M).group(1)
BUNDLE = f"GBOX-{VERSION}"
ASSET = f"{BUNDLE}-linux-amd64-arm64.tar.gz"


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="gbox-bootstrap-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.result = self.root / "executed"
        self.env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                        GBOX_VERSION=VERSION, GBOX_REPOSITORY="Breeeezever/GBOX",
                        GBOX_TEST_FIXTURES=str(self.root), GBOX_TEST_RESULT=str(self.result), GBOX_TEST_VERSION=VERSION)
        self.tool("id", "#!/bin/sh\nprintf '0\\n'\n")
        self.tool("uname", "#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo x86_64;; esac\n")
        self.tool("curl", """#!/usr/bin/env python3
import os, pathlib, shutil, sys
args = sys.argv[1:]
if '--head' in args:
    print('https://github.com/Breeeezever/GBOX/releases/tag/v' + os.environ['GBOX_TEST_VERSION'], end='')
else:
    source = pathlib.Path(os.environ['GBOX_TEST_FIXTURES']) / args[-1].rsplit('/',1)[1]
    shutil.copyfile(source, args[args.index('--output')+1])
""")

    def tool(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o700)

    def bundle(self, fault=""):
        archive = self.root / ASSET
        with tarfile.open(archive, "w:gz") as tar:
            for name in ("install.sh", "vpskit-linux-amd64", "vpskit-linux-arm64", "SHA256SUMS", "CHANGELOG.md", "TEST-REPORT.md", "evidence/review-023.json"):
                body = b"fixture\n"
                if name == "install.sh":
                    body = b'#!/bin/sh\nprintf "%s\\n" "$PWD" "$@" > "$GBOX_TEST_RESULT"\ndirname "$0" >> "$GBOX_TEST_RESULT"\n'
                info = tarfile.TarInfo(f"{BUNDLE}/{name}")
                info.size, info.mode = len(body), 0o600
                tar.addfile(info, io.BytesIO(body))
            if fault:
                info = tarfile.TarInfo({"duplicate": f"{BUNDLE}/install.sh", "traversal": f"{BUNDLE}/../escape", "symlink": f"{BUNDLE}/docs/link"}[fault])
                if fault == "symlink":
                    info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tar.addfile(info, io.BytesIO(b""))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.root / "SHA256SUMS").write_text(f"{digest}  {ASSET}\n")

    def run_bootstrap(self, ok):
        result = subprocess.run(["sh", str(BOOTSTRAP), "install", "--config", "node with spaces.json"],
                                cwd=self.root, env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        self.assertEqual(self.result.exists(), ok, result.stdout + result.stderr)
        return result

    def test_valid_archive_preserves_arguments_and_cleans_stage(self):
        self.bundle()
        self.run_bootstrap(True)
        lines = self.result.read_text().splitlines()
        self.assertEqual(lines[:4], [str(self.root), "install", "--config", "node with spaces.json"])
        self.assertFalse(Path(lines[4]).exists(), "bootstrap leaked extracted credentials/binaries")

    def test_update_local_forwards_version_and_confirmation(self):
        self.bundle()
        args = ["update", "local", "--core-version", "1.14.9", "--yes"]
        subprocess.run(["sh", str(BOOTSTRAP), *args], cwd=self.root, env=self.env,
                       check=True, capture_output=True, timeout=30)
        self.assertEqual(self.result.read_text().splitlines()[1:-1], args)

    def test_latest_release_resolution(self):
        self.bundle()
        self.env.pop("GBOX_VERSION")
        self.run_bootstrap(True)

    def test_corrupted_archive_never_executes(self):
        self.bundle()
        with (self.root / ASSET).open("ab") as output:
            output.write(b"corruption")
        self.run_bootstrap(False)

    def test_ambiguous_checksum_never_executes(self):
        self.bundle()
        manifest = self.root / "SHA256SUMS"
        manifest.write_text(manifest.read_text() * 2)
        self.run_bootstrap(False)

    def test_unsafe_archives_never_execute(self):
        for fault in ("duplicate", "traversal", "symlink"):
            with self.subTest(fault=fault):
                self.bundle(fault)
                self.run_bootstrap(False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
