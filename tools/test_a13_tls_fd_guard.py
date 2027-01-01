#!/usr/bin/env python3
"""Check the actual fd-guard header with deterministic syscall stubs.

The stubs model the documented kqueue lifecycle. They do not establish Darwin
ABI compatibility or verify kqueue behavior on an iOS device. Generated C and
executables are temporary. Pass --cc /path/to/zig or /path/to/clang if needed.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


PLATFORM = r'''
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <time.h>
#define EVFILT_WRITE -2
#define EV_ADD 1
#define EV_DELETE 2
#define EV_DISABLE 8
#define EV_RECEIPT 64
#define EV_ERROR 0x4000
#define F_SETFD 2
#define FD_CLOEXEC 1
struct kevent { uintptr_t ident; int16_t filter; uint16_t flags; uint32_t fflags; intptr_t data; void *udata; };
#define EV_SET(k,id,f,fl,ff,d,u) (*(k)=(struct kevent){id,f,fl,ff,d,u})
static int queueResult = 123, fcntlResult, closed, mode, additions;
static bool registered[256];
static int kqueue(void) { errno = ENOTTY; return queueResult; }
static int fcntl(int fd, int command, int argument) {
    if (fd != 123 || command != F_SETFD || argument != FD_CLOEXEC) abort();
    errno = ENOTTY;
    return fcntlResult;
}
static int close(int fd) { if (fd != 123) abort(); ++closed; errno = ENOTTY; return 0; }
static int kevent(int queue, const struct kevent *change, int count,
                  struct kevent *receipt, int capacity, const struct timespec *timeout) {
    if (queue != 123 || count != 1 || capacity != 1 || timeout->tv_sec ||
        timeout->tv_nsec || !(change->flags & EV_RECEIPT)) abort();
    *receipt = *change;
    receipt->flags |= EV_ERROR;
    receipt->data = 0;
    errno = ENOTTY;
    switch (mode) {
        case 1: errno = EINTR; return -1;
        case 2: return 0;
        case 3: ++receipt->ident; return 1;
        case 4: receipt->flags &= ~EV_ERROR; return 1;
        case 5: receipt->data = -1; return 1;
        case 6: receipt->data = EBADF; return 1;
        case 7: receipt->filter = -99; return 1;
        case 8: receipt->data = (intptr_t)INT32_MAX + 1; return 1;
        case 9: receipt->data = ENOMEM; return 1;
    }
    if (change->ident >= 256) abort();
    if (change->flags & EV_ADD) { registered[change->ident] = true; ++additions; }
    else if (!registered[change->ident]) receipt->data = ENOENT;
    else if (change->flags & EV_DELETE) registered[change->ident] = false;
    return 1;
}
'''

TEST = r'''
static int checks;
#define CHECK(expression) do { ++checks; if (!(expression)) { \
    fprintf(stderr, "line %d: %s errno=%d\n", __LINE__, #expression, errno); return 1; \
} } while (0)
int main(void) {
    errno = EDOM;
    CHECK(!YMA13TLSFDGuardValidate(7)); CHECK(errno == EDOM);
    queueResult = -1;
    CHECK(!YMA13TLSFDGuardInitialize()); CHECK(errno == EDOM);
    queueResult = 123; fcntlResult = -1;
    CHECK(!YMA13TLSFDGuardInitialize()); CHECK(closed == 1 && errno == EDOM);
    fcntlResult = 0;
    CHECK(YMA13TLSFDGuardInitialize()); CHECK(errno == EDOM);
    CHECK(YMA13TLSFDGuardInitialize());
    CHECK(YMA13TLSFDGuardRegister(7)); CHECK(additions == 1 && errno == EDOM);
    CHECK(YMA13TLSFDGuardValidate(7)); CHECK(additions == 1);

    /* Model XNU's removal of the descriptor's knotes during close or dup2. */
    registered[7] = false;
    CHECK(!YMA13TLSFDGuardValidate(7));
    CHECK(additions == 1 && !registered[7] && errno == EDOM);
    CHECK(YMA13TLSFDGuardRelease(7));
    CHECK(YMA13TLSFDGuardRegister(7)); CHECK(YMA13TLSFDGuardValidate(7));
    CHECK(YMA13TLSFDGuardRelease(7)); CHECK(!registered[7]);
    CHECK(YMA13TLSFDGuardRelease(7));

    for (mode = 1; mode <= 9; ++mode) {
        CHECK(!YMA13TLSFDGuardValidate(7)); CHECK(errno == EDOM);
    }
    mode = 6;
    CHECK(YMA13TLSFDGuardRelease(7)); CHECK(errno == EDOM);
    mode = 9;
    CHECK(!YMA13TLSFDGuardRegister(7)); CHECK(!YMA13TLSFDGuardRelease(7));
    CHECK(errno == EDOM);
    mode = 0;
    CHECK(!YMA13TLSFDGuardValidate(-1)); CHECK(errno == EDOM);
    printf("FD lifecycle guard: %d checks passed (platform stubs only)\n", checks);
    return 0;
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', help='C compiler executable (clang, gcc, cc, or zig)')
    args = parser.parse_args()
    compiler = args.cc or next((shutil.which(name) for name in ('clang', 'cc', 'gcc', 'zig') if shutil.which(name)), None)
    if not compiler:
        parser.error('No C compiler found; pass --cc /path/to/clang or --cc /path/to/zig')
    root = Path(__file__).resolve().parent.parent
    header = (root / 'Files/Headers/YMA13TLSFDGuard.h').read_text(encoding='utf-8')
    header = '\n'.join(line for line in header.splitlines() if not line.startswith('#include'))
    command = [compiler] + (['cc'] if Path(compiler).stem.lower() == 'zig' else [])
    with tempfile.TemporaryDirectory(prefix='youmod-tls-fd-guard-') as directory:
        directory = Path(directory)
        c_file = directory / 'guard.c'
        executable = directory / ('guard.exe' if os.name == 'nt' else 'guard')
        c_file.write_text(PLATFORM + '\n' + header + '\n' + TEST, encoding='utf-8')
        subprocess.run(command + ['-std=c11', '-Wall', '-Wextra', '-Werror', str(c_file), '-o', str(executable)], check=True)
        subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    main()
