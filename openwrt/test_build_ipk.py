import importlib.util
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("build_ipk", Path(__file__).with_name("build-ipk.py"))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class PackageTests(unittest.TestCase):
    def test_luci_scripts_have_release_mtime(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "rdgwlite"
            binary.write_bytes(b"test executable")
            with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1700000000"}):
                package = builder.package(binary, "x86_64", "0.1.8")
            with tarfile.open(fileobj=io.BytesIO(package), mode="r:gz") as outer:
                with tarfile.open(fileobj=outer.extractfile("./data.tar.gz"), mode="r:gz") as payload:
                    for name in (
                        "./www/luci-static/resources/view/rdgwlite/settings-v4.js",
                        "./www/luci-static/resources/rdgwlite/iplocation.js",
                    ):
                        self.assertEqual(payload.getmember(name).mtime, 1700000000)


if __name__ == "__main__":
    unittest.main()
