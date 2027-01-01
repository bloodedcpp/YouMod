#!/usr/bin/env python3
"""Compile actual getter-status helpers against a minimal Objective-C runtime model.

Checks independent validation/status transitions, not Logos hook installation,
Objective-C runtime ABI, or behavior on iOS. Generated files stay temporary.
"""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


PLATFORM = r'''
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
typedef void (*IMP)(void);
typedef const char *SEL;
struct MockMethod {
    const char *selector;
    const char *returnType;
    unsigned argumentCount;
    const char *argumentTypes[4];
    IMP implementation;
};
typedef struct MockMethod *Method;
struct MockClass { Method method; };
typedef struct MockClass *Class;
static Method class_getInstanceMethod(Class cls, SEL selector) {
    return cls && cls->method && selector &&
           strcmp(cls->method->selector, selector) == 0 ? cls->method : NULL;
}
static unsigned method_getNumberOfArguments(Method method) { return method ? method->argumentCount : 0; }
static void copyType(char *output, size_t size, const char *type) {
    if (!size) return;
    if (!type) type = "";
    size_t length = strlen(type);
    if (length >= size) length = size - 1;
    memcpy(output, type, length);
    output[length] = 0;
}
static void method_getReturnType(Method method, char *output, size_t size) {
    copyType(output, size, method ? method->returnType : "");
}
static void method_getArgumentType(Method method, unsigned index, char *output, size_t size) {
    copyType(output, size, method && index < method->argumentCount && index < 4 ?
             method->argumentTypes[index] : "");
}
static IMP method_getImplementation(Method method) { return method ? method->implementation : NULL; }
'''

TEST = r'''
static unsigned checks;
#define CHECK(expression) do { ++checks; if (!(expression)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expression); exit(1); \
} } while (0)
static void original(void) { }
static void replacement(void) { }
static void sentinel(void) { }
static struct MockMethod validMethod(const char *selector, const char *type) {
    struct MockMethod result = {selector, type, 2, {"@", ":", "@", "@"}, original};
    return result;
}
static void expectPrepare(Class cls, SEL selector, char result, int expected) {
    _Atomic(int) state = YMA13TLSInstallPending;
    IMP before = sentinel;
    bool prepared = YMA13TLSPrepareGetter(&state, cls, selector, result, &before);
    CHECK(prepared == (expected == YMA13TLSInstallOK));
    CHECK(atomic_load(&state) == expected);
    if (prepared) CHECK(before == original);
}
int main(void) {
    const SEL bytes = "countOfBytesReceived";
    const SEL quic = "hamplayerEnvoyMobileDisableQuic";
    struct MockMethod method = validMethod(bytes, "q");
    struct MockClass cls = {&method};
    struct MockClass emptyClass = {NULL};
    _Atomic(int) state = YMA13TLSInstallPending;
    IMP before = NULL;

    CHECK(!YMA13TLSMethodMatches(NULL, bytes, 'q', 2));
    CHECK(!YMA13TLSMethodMatches(&emptyClass, bytes, 'q', 2));
    CHECK(!YMA13TLSMethodMatches(&cls, quic, 'q', 2));
    CHECK(YMA13TLSMethodMatches(&cls, bytes, 'q', 2));
    CHECK(!YMA13TLSMethodMatches(&cls, bytes, 'Q', 2));
    expectPrepare(NULL, bytes, 'q', YMA13TLSInstallClass);
    expectPrepare(&emptyClass, bytes, 'q', YMA13TLSInstallSelector);
    expectPrepare(&cls, quic, 'q', YMA13TLSInstallSelector);
    expectPrepare(&cls, bytes, 'q', YMA13TLSInstallOK);

    /* Signed 64-bit q and arm64 BOOL B are checked independently. */
    method = validMethod(quic, "B");
    expectPrepare(&cls, quic, 'B', YMA13TLSInstallOK);
    expectPrepare(&cls, quic, 'q', YMA13TLSInstallABI);
    method = validMethod(bytes, "q");
    const char *badReturns[] = {"Q", "l", "i", "v", "B", "rq", "q16", "", "qqqqqqqqqqqqqqqqqqqqqqqqq"};
    for (size_t i = 0; i < sizeof(badReturns) / sizeof(badReturns[0]); ++i) {
        method.returnType = badReturns[i];
        expectPrepare(&cls, bytes, 'q', YMA13TLSInstallABI);
    }
    method = validMethod(bytes, "q");
    for (unsigned count = 0; count <= 5; ++count) {
        method.argumentCount = count;
        expectPrepare(&cls, bytes, 'q', count == 2 ? YMA13TLSInstallOK : YMA13TLSInstallABI);
    }

    const char *badReceivers[] = {"#", "@?", "r@", "^@", "", "@@", NULL};
    for (size_t i = 0; i < sizeof(badReceivers) / sizeof(badReceivers[0]); ++i) {
        method = validMethod(bytes, "q"); method.argumentTypes[0] = badReceivers[i];
        expectPrepare(&cls, bytes, 'q', YMA13TLSInstallABI);
    }
    const char *badCommands[] = {"@", "r:", "^:", "", "::", NULL};
    for (size_t i = 0; i < sizeof(badCommands) / sizeof(badCommands[0]); ++i) {
        method = validMethod(bytes, "q"); method.argumentTypes[1] = badCommands[i];
        expectPrepare(&cls, bytes, 'q', YMA13TLSInstallABI);
    }
    method = validMethod(bytes, "q"); method.implementation = NULL;
    expectPrepare(&cls, bytes, 'q', YMA13TLSInstallABI);

    /* MethodMatches also supports the separately installed completion shape. */
    method = validMethod("dataLoadTask:didCompleteWithError:", "v");
    method.argumentCount = 4;
    CHECK(YMA13TLSMethodMatches(&cls, method.selector, 'v', 4));
    CHECK(!YMA13TLSMethodMatches(&cls, method.selector, 'q', 4));
    CHECK(!YMA13TLSMethodMatches(&cls, method.selector, 'v', 2));
    expectPrepare(&cls, method.selector, 'v', YMA13TLSInstallABI);

    method = validMethod(bytes, "q");
    CHECK(YMA13TLSPrepareGetter(&state, &cls, bytes, 'q', &before));
    CHECK(before == original && atomic_load(&state) == YMA13TLSInstallOK);
    YMA13TLSConfirmGetter(&state, &cls, bytes, before);
    CHECK(atomic_load(&state) == YMA13TLSInstallUnchanged);
    method.implementation = replacement;
    YMA13TLSConfirmGetter(&state, &cls, bytes, before);
    CHECK(atomic_load(&state) == YMA13TLSInstallOK);
    method.implementation = NULL;
    YMA13TLSConfirmGetter(&state, &cls, bytes, before);
    CHECK(atomic_load(&state) == YMA13TLSInstallUnchanged);
    YMA13TLSConfirmGetter(&state, NULL, bytes, before);
    CHECK(atomic_load(&state) == YMA13TLSInstallUnchanged);

    /* Every pair combination preserves the first failed member's exact reason. */
    _Atomic(int) pair[2];
    for (int first = YMA13TLSInstallPending; first <= YMA13TLSInstallABI; ++first) {
        for (int second = YMA13TLSInstallPending; second <= YMA13TLSInstallABI; ++second) {
            atomic_init(&pair[0], first); atomic_init(&pair[1], second);
            CHECK(YMA13TLSPairState(pair) == (first == YMA13TLSInstallOK ? second : first));
            CHECK(atomic_load(&pair[0]) == first && atomic_load(&pair[1]) == second);
        }
    }

    /* One missing class must not suppress the other available getter hook. */
    method = validMethod(bytes, "q");
    atomic_store(&pair[0], YMA13TLSInstallPending); atomic_store(&pair[1], YMA13TLSInstallPending);
    CHECK(!YMA13TLSPrepareGetter(&pair[0], NULL, bytes, 'q', &before));
    CHECK(YMA13TLSPrepareGetter(&pair[1], &cls, bytes, 'q', &before));
    method.implementation = replacement;
    YMA13TLSConfirmGetter(&pair[1], &cls, bytes, before);
    CHECK(atomic_load(&pair[0]) == YMA13TLSInstallClass);
    CHECK(atomic_load(&pair[1]) == YMA13TLSInstallOK);
    CHECK(YMA13TLSPairState(pair) == YMA13TLSInstallClass);

    method = validMethod(bytes, "q");
    CHECK(YMA13TLSPrepareGetter(&pair[0], &cls, bytes, 'q', &before));
    method.implementation = replacement;
    YMA13TLSConfirmGetter(&pair[0], &cls, bytes, before);
    CHECK(!YMA13TLSPrepareGetter(&pair[1], &emptyClass, bytes, 'q', &before));
    CHECK(atomic_load(&pair[0]) == YMA13TLSInstallOK);
    CHECK(atomic_load(&pair[1]) == YMA13TLSInstallSelector);
    CHECK(YMA13TLSPairState(pair) == YMA13TLSInstallSelector);

    /* Completion fallback must validate the actual getter before typed objc_msgSend. */
    method = validMethod(bytes, "q");
    CHECK(YMA13TLSTaskGetterABI(&cls, bytes));
    CHECK(!YMA13TLSTaskGetterABI(NULL, bytes));
    CHECK(!YMA13TLSTaskGetterABI(&emptyClass, bytes));
    CHECK(!YMA13TLSTaskGetterABI(&cls, quic));
    for (size_t i = 0; i < sizeof(badReturns) / sizeof(badReturns[0]); ++i) {
        method = validMethod(bytes, "q"); method.returnType = badReturns[i];
        CHECK(!YMA13TLSTaskGetterABI(&cls, bytes));
    }
    for (unsigned count = 0; count <= 5; ++count) {
        method = validMethod(bytes, "q"); method.argumentCount = count;
        CHECK(YMA13TLSTaskGetterABI(&cls, bytes) == (count == 2));
    }
    for (size_t i = 0; i < sizeof(badReceivers) / sizeof(badReceivers[0]); ++i) {
        method = validMethod(bytes, "q"); method.argumentTypes[0] = badReceivers[i];
        CHECK(!YMA13TLSTaskGetterABI(&cls, bytes));
    }
    for (size_t i = 0; i < sizeof(badCommands) / sizeof(badCommands[0]); ++i) {
        method = validMethod(bytes, "q"); method.argumentTypes[1] = badCommands[i];
        CHECK(!YMA13TLSTaskGetterABI(&cls, bytes));
    }
    method = validMethod(bytes, "q"); method.implementation = NULL;
    CHECK(!YMA13TLSTaskGetterABI(&cls, bytes));
    method.implementation = replacement;
    CHECK(YMA13TLSTaskGetterABI(&cls, bytes));

    printf("Getter runtime status: %u checks passed (runtime stubs only)\n", checks);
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
    source = (root / 'Files/A13TLSSplitter.x').read_text(encoding='utf-8')
    enum_match = re.search(r'typedef enum\s*\{[^}]*\}\s*YMA13TLSInstallState;', source)
    if not enum_match:
        parser.error('Install-state enum not found in A13TLSSplitter.x')
    start = source.index('static bool YMA13TLSMethodMatches(')
    end = source.index('static bool YMDPILabAddBinding(', start)
    metrics = (root / 'Files/Headers/YMA13TLSTaskMetrics.h').read_text(encoding='utf-8')
    abi_start = metrics.index('static bool YMA13TLSTaskGetterABI(')
    abi_end = metrics.index('/* Count completion/errors', abi_start)
    translation_unit = (PLATFORM + '\n' + enum_match.group(0) + '\n' + source[start:end] +
                        '\n' + metrics[abi_start:abi_end] + '\n' + TEST)
    command = [compiler] + (['cc'] if Path(compiler).stem.lower() == 'zig' else [])
    with tempfile.TemporaryDirectory(prefix='youmod-runtime-status-') as directory:
        directory = Path(directory)
        c_file = directory / 'runtime_status.c'
        executable = directory / ('runtime_status.exe' if os.name == 'nt' else 'runtime_status')
        c_file.write_text(translation_unit, encoding='utf-8')
        subprocess.run(command + ['-std=c11', '-Wall', '-Wextra', '-Werror', str(c_file), '-o', str(executable)], check=True)
        subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    main()
