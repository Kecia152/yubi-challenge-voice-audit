"""End-to-end CLI smoke test."""

import io
import unittest
from contextlib import redirect_stdout

from src.main import main


class TestCLI(unittest.TestCase):
    def test_cli_runs_end_to_end(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--benchmark", "1000", "--seed", "1"])
        output = buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("SAMPLE TRANSCRIPT AUDIT", output)
        self.assertIn("SCALE BENCHMARK", output)
        self.assertIn("1,000", output)


if __name__ == "__main__":
    unittest.main()
