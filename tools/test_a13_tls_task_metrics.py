#!/usr/bin/env python3
"""Compile and run the production C accounting helpers with real threads.

Does not test Objective-C associated objects, runtime hooking or network bytes.
Generated files stay in a temporary directory. Supports clang, gcc and zig.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', help='C compiler executable (clang, gcc, cc, or zig)')
    args = parser.parse_args()
    compiler = args.cc or next((shutil.which(name) for name in ('clang', 'cc', 'gcc', 'zig') if shutil.which(name)), None)
    if not compiler:
        parser.error('No C compiler found; pass --cc /path/to/clang or --cc /path/to/zig')
    root = Path(__file__).resolve().parent.parent
    command = [compiler] + (['cc'] if Path(compiler).stem.lower() == 'zig' else [])
    with tempfile.TemporaryDirectory(prefix='youmod-task-metrics-') as directory:
        executable = Path(directory) / ('metrics.exe' if os.name == 'nt' else 'metrics')
        threading_flags = [] if os.name == 'nt' else ['-pthread']
        subprocess.run(command + ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                                  str(root / 'tools/test_a13_tls_task_metrics.c'),
                                  *threading_flags, '-o', str(executable)], check=True)
        subprocess.run([str(executable)], check=True, timeout=30)


if __name__ == '__main__':
    main()
