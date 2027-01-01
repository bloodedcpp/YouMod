#!/usr/bin/env python3
"""Compile and run the real allocation-free DPI Lab C headers on the host."""
import argparse
from pathlib import Path
import subprocess
import tempfile
from test_a13_main_rebinder import find_compiler

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc")
    args = parser.parse_args()
    compiler = find_compiler(args.cc)
    with tempfile.TemporaryDirectory(prefix="youmod-dpi-lab-tls-") as directory:
        executable = Path(directory) / "dpi-lab-tls.exe"
        subprocess.run([str(compiler), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-D_CRT_SECURE_NO_WARNINGS=1", str(ROOT / "tools/test_dpi_lab_tls.c"),
                        "-o", str(executable)], check=True)
        subprocess.run([str(executable)], check=True)

if __name__ == "__main__":
    main()
