#!/usr/bin/env python3
"""Integration regressions for deterministic macOS release identity."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


NORMALIZER = Path(__file__).resolve().with_name("normalize-macho.py")


class MachONormalizationTests(unittest.TestCase):
    def test_invalid_input_is_rejected_without_modification(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid"
            content = b"not a Mach-O executable"
            path.write_bytes(content)
            result = subprocess.run(
                [sys.executable, NORMALIZER, path], capture_output=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.read_bytes(), content)

    @unittest.skipUnless(sys.platform == "darwin", "requires Apple codesign and linker")
    def test_repeatability_and_executable_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = base / "fixture.c"
            source.write_text('#include <stdio.h>\nint main(void) { puts("fixture"); return 0; }\n')
            results = []
            for name in ("first", "second"):
                output = base / name / "fixture"
                output.parent.mkdir()
                subprocess.run(["cc", "-O2", source, "-o", output], check=True)
                subprocess.run([sys.executable, NORMALIZER, output], check=True)
                self.assertEqual(subprocess.check_output([output]), b"fixture\n")
                data = output.read_bytes()
                subprocess.run([sys.executable, NORMALIZER, output], check=True)
                self.assertEqual(output.read_bytes(), data)
                results.append(data)
            self.assertEqual(*results)


if __name__ == "__main__":
    unittest.main()
