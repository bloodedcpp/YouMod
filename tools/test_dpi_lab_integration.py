#!/usr/bin/env python3
"""Real Logos + generated arm64 syntax checks; no build or source writes.

Darwin/libobjc headers are real; Foundation and Network declarations below are
small test stubs. This is explicitly not an Apple SDK build, link, or iOS test.
CommonCrypto headers are downloaded from Apple's published source into TEMP.
"""
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
from urllib.request import urlopen

from test_a13_main_rebinder import find_compiler

ROOT = Path(__file__).resolve().parents[1]

FOUNDATION = r'''
#ifndef YM_TEST_FOUNDATION_H
#define YM_TEST_FOUNDATION_H
#import <objc/runtime.h>
#import <objc/message.h>
#import <dispatch/dispatch.h>
#include <stddef.h>
#include <stdint.h>
typedef long NSInteger;
typedef unsigned long NSUInteger;
@class NSString, NSNumber, NSDictionary, NSArray;
typedef struct { unsigned long state; id __unsafe_unretained *itemsPtr; unsigned long *mutationsPtr; unsigned long extra[5]; } NSFastEnumerationState;
@protocol NSFastEnumeration
- (NSUInteger)countByEnumeratingWithState:(NSFastEnumerationState *)state objects:(id __unsafe_unretained *)buffer count:(NSUInteger)len;
@end
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)new;
+ (Class)class;
- (instancetype)init;
- (BOOL)isKindOfClass:(Class)cls;
- (BOOL)respondsToSelector:(SEL)selector;
@end
@interface NSString : NSObject
+ (instancetype)stringWithFormat:(NSString *)format, ... __attribute__((format(__NSString__,1,2)));
- (BOOL)isEqualToString:(NSString *)other;
+ (instancetype)stringWithUTF8String:(const char *)bytes;
@property(readonly) const char *UTF8String;
- (NSString *)stringByAppendingFormat:(NSString *)format, ... __attribute__((format(__NSString__,1,2)));
- (NSString *)stringByAppendingString:(NSString *)other;
@end
@interface NSNumber : NSObject
+ (NSNumber *)numberWithBool:(BOOL)value;
+ (NSNumber *)numberWithInt:(int)value;
+ (NSNumber *)numberWithInteger:(NSInteger)value;
@end
@interface NSDictionary : NSObject
+ (NSDictionary *)dictionaryWithObjects:(const id *)objects forKeys:(const id *)keys count:(NSUInteger)count;
@end
@interface NSArray<__covariant ObjectType> : NSObject <NSFastEnumeration>
+ (instancetype)arrayWithObjects:(const id *)objects count:(NSUInteger)count;
- (ObjectType)objectAtIndexedSubscript:(NSUInteger)index;
@property(readonly) NSUInteger count;
@end
@interface NSUserDefaults : NSObject
+ (NSUserDefaults *)standardUserDefaults;
- (void)registerDefaults:(NSDictionary *)dictionary;
- (BOOL)boolForKey:(NSString *)key;
- (NSInteger)integerForKey:(NSString *)key;
- (id)objectForKey:(NSString *)key;
- (void)setInteger:(NSInteger)value forKey:(NSString *)key;
@end
@interface NSBundle : NSObject
+ (NSBundle *)mainBundle;
- (id)objectForInfoDictionaryKey:(NSString *)key;
@end
@interface NSError : NSObject
@property(readonly) NSString *domain;
@property(readonly) NSInteger code;
@end
extern Class NSClassFromString(NSString *string);
#endif
'''
NETWORK = r'''
#ifndef YM_TEST_NETWORK_H
#define YM_TEST_NETWORK_H
#import <Foundation/Foundation.h>
typedef NSObject *nw_path_monitor_t;
typedef NSObject *nw_path_t;
typedef enum { nw_interface_type_other=0, nw_interface_type_wifi=1, nw_interface_type_cellular=2, nw_interface_type_wired=3, nw_interface_type_loopback=4 } nw_interface_type_t;
extern nw_path_monitor_t nw_path_monitor_create(void);
extern void nw_path_monitor_set_queue(nw_path_monitor_t, dispatch_queue_t);
extern void nw_path_monitor_set_update_handler(nw_path_monitor_t, void (^)(nw_path_t));
extern void nw_path_monitor_start(nw_path_monitor_t);
extern void nw_path_monitor_cancel(nw_path_monitor_t);
extern bool nw_path_uses_interface_type(nw_path_t, nw_interface_type_t);
#endif
'''
PRELUDE = '''
#import <Foundation/Foundation.h>
#include <dlfcn.h>
extern NSString *const A13EnvoyQUICOffEnabled;
extern NSString *const A13TCPClientHelloSplitEnabled;
extern NSString *const A13ClientHelloSplitMode;
extern void MSHookMessageEx(Class, SEL, IMP, IMP *);
'''

def hashes(paths):
    return {str(path.relative_to(ROOT)): hashlib.file_digest(path.open('rb'), 'sha256').hexdigest() for path in paths}

def msys(path):
    value = str(path).replace(chr(92), '/')
    return '/' + value[0].lower() + value[2:] if len(value) > 2 and value[1] == ':' else value

def check_brackets(path):
    text = path.read_text(encoding='utf-8-sig')
    stack, errors = [], []
    state, line, i = 'code', 1, 0
    closing = {')': '(', ']': '[', '}': '{'}
    while i < len(text):
        c, n = text[i], text[i + 1] if i + 1 < len(text) else ''
        if c == '\n': line += 1
        if state == 'line':
            if c == '\n': state = 'code'
        elif state == 'block':
            if c == '*' and n == '/': state = 'code'; i += 1
        elif state in ('string', 'char'):
            if c == chr(92):
                if n == '\n': line += 1
                i += 1
            elif c == ('"' if state == 'string' else "'"): state = 'code'
        elif c == '/' and n == '/': state = 'line'; i += 1
        elif c == '/' and n == '*': state = 'block'; i += 1
        elif c == '"': state = 'string'
        elif c == "'": state = 'char'
        elif c in '([{': stack.append((c, line))
        elif c in ')]}':
            if not stack or stack[-1][0] != closing[c]: errors.append({'line': line, 'unexpected': c})
            else: stack.pop()
        i += 1
    if stack: errors.append({'unclosed': stack})
    if state not in ('code', 'line'): errors.append({'state': state})
    return {'file': str(path.relative_to(ROOT)), 'ok': not errors, 'errors': errors}

def commoncrypto_headers(base):
    target = base / 'CommonCrypto'; target.mkdir(exist_ok=True)
    pending = ['CommonHMAC.h', 'CommonCryptor.h']
    visited = set()
    while pending:
        name = pending.pop()
        if name in visited: continue
        visited.add(name)
        output = target / name
        if not output.exists():
            url = 'https://raw.githubusercontent.com/apple-oss-distributions/CommonCrypto/main/include/' + name
            with urlopen(url, timeout=25) as response: data = response.read()
            output.write_bytes(data)
        pending.extend(re.findall(r'#include\s*[<"]CommonCrypto/([^>"]+)[>"]', output.read_text(encoding='utf-8')))
    return sorted(visited)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cc')
    parser.add_argument('--darwin', '--darwin-include', type=Path)
    parser.add_argument('--logos', '--logos-root', type=Path)
    parser.add_argument('--bash', type=Path)
    parser.add_argument('--commoncrypto-include', type=Path,
                        help='Directory containing CommonCrypto/; omit to fetch official Apple headers into artifacts')
    parser.add_argument('--artifacts', type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--skip-protected-hashes', action='store_true')
    args = parser.parse_args()
    temp = Path(tempfile.gettempdir())
    base = args.artifacts or Path(tempfile.mkdtemp(prefix='youmod-dpi-lab-validation-'))
    base.mkdir(parents=True, exist_ok=True)
    darwin_candidates = sorted(temp.glob('*/compiler/ziglang/lib/libc/include/any-macos-any'))
    logos_candidates = sorted(temp.glob('*/logos/bin/logos.pl'))
    complete_logos = [p for p in logos_candidates
                      if (p.parents[2] / 'perl-lib/Locale/Maketext/Simple.pm').exists()]
    if complete_logos: logos_candidates = complete_logos
    darwin = args.darwin or (darwin_candidates[-1] if darwin_candidates else None)
    logos = args.logos or (logos_candidates[-1].parents[2] if logos_candidates else None)
    bash = args.bash or (Path('C:/Program Files/Git/bin/bash.exe') if os.name == 'nt' else shutil.which('bash'))
    if darwin is None or not (darwin / 'sys/socket.h').exists(): parser.error('Supply --darwin-include with real Darwin libc headers')
    if logos is None or not (logos / 'logos/bin/logos.pl').exists(): parser.error('Supply --logos-root with logos/ and perl-lib/ subdirectories')
    if bash is None: parser.error('Supply --bash with bash able to run perl and the supplied Logos package')
    if not args.skip_protected_hashes and not args.baseline: parser.error('Supply --baseline with original hashes or explicitly --skip-protected-hashes')
    sources = sorted((ROOT / 'Files').glob('*.x'))
    headers = sorted((ROOT / 'Files/Headers').glob('YMA13TLS*.h')) + sorted((ROOT / 'Files/Headers').glob('YMDPILab*.h'))
    headers.append(ROOT / 'Files/Headers/YMA13MainRebinder.h')
    tests = sorted((ROOT / 'tools').glob('test_dpi_lab*')) + sorted((ROOT / 'tools').glob('test_a13*'))
    owned = [ROOT / 'Files/A13TLSSplitter.x', ROOT / 'Files/Settings.x', ROOT / 'DPI_LAB.md', *headers, *tests]
    before = hashes(owned)
    def run_logos(path):
        command = 'PERL5LIB=' + shlex.quote(msys(logos / 'perl-lib')) + ' /usr/bin/perl ' + shlex.quote(msys(logos / 'logos/bin/logos.pl'))
        command += ' -c generator=MobileSubstrate -c warnings=error ' + shlex.quote(msys(path))
        p = subprocess.run([str(bash), '-lc', command], capture_output=True, text=True, encoding='utf-8')
        (base / (path.name + '.m')).write_text(p.stdout, encoding='utf-8', newline='\n')
        return {'file': path.name, 'exit': p.returncode, 'stderr': p.stderr}
    with ThreadPoolExecutor(max_workers=6) as pool: rows = list(pool.map(run_logos, sources))
    print('Logos warnings=error:', sum(row['exit'] == 0 and not row['stderr'] for row in rows), '/', len(rows), flush=True)
    for row in rows:
        if row['exit'] or row['stderr']: print(json.dumps(row), flush=True)
    if any(row['exit'] or row['stderr'] for row in rows):
        (base / 'logos-failure.json').write_text(json.dumps(rows, indent=2), encoding='utf-8')
        raise SystemExit('Logos failed; generated Objective-C validation was not run.')
    (base / 'Foundation').mkdir(exist_ok=True); (base / 'Network').mkdir(exist_ok=True)
    (base / 'Foundation/Foundation.h').write_text(FOUNDATION, encoding='utf-8', newline='\n')
    (base / 'Network/Network.h').write_text(NETWORK, encoding='utf-8', newline='\n')
    if args.commoncrypto_include:
        if not (args.commoncrypto_include / 'CommonCrypto/CommonCryptor.h').exists():
            parser.error('--commoncrypto-include must contain CommonCrypto/CommonCryptor.h')
        cc_headers = {'source': str(args.commoncrypto_include), 'downloaded': False}
    else:
        cc_headers = {'source': 'Apple CommonCrypto published headers', 'downloaded': True,
                      'files': commoncrypto_headers(base)}
    generated = (base / 'A13TLSSplitter.x.m').read_text(encoding='utf-8')
    generated = generated.replace('#import "Headers.h"', PRELUDE).replace('#include <substrate.h>', '').replace('#import <substrate.h>', '')
    production = base / 'A13TLSSplitter.m'; production.write_text(generated, encoding='utf-8', newline='\n')
    command = [str(find_compiler(args.cc)), '-target', 'arm64-apple-ios15.0', '-fobjc-arc', '-fblocks', '-fsyntax-only',
               '-Wall', '-Wextra', '-Werror', '-Wno-unused-function', '-Wno-unused-variable', '-Wno-unused-parameter',
               '-Wno-unguarded-availability-new', '-isystem', str(darwin), '-I', str(base), '-I', str(ROOT / 'Files'), str(production)]
    if args.commoncrypto_include: command[1:1] = ['-I', str(args.commoncrypto_include)]
    p = subprocess.run(command, capture_output=True, text=True)
    objc = {'command': command, 'exit': p.returncode, 'stderr': p.stderr,
            'limitation': 'Real Darwin/libobjc/CommonCrypto headers; Foundation/Network declaration stubs. No SDK build/link/device test.'}
    print('Generated arm64 ObjC -Wall -Wextra -Werror:', p.returncode, p.stderr, flush=True)
    brackets = [check_brackets(path) for path in sources + headers]
    print('Brackets:', sum(row['ok'] for row in brackets), '/', len(brackets), flush=True)
    lf = []
    for path in owned:
        data = path.read_bytes(); lf.append({'file': str(path.relative_to(ROOT)), 'CR': data.count(bytes([13])), 'newline': data.endswith(bytes([10]))})
    print('LF:', all(not row['CR'] and row['newline'] for row in lf), flush=True)
    for path in tests:
        if path.suffix == '.py': ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    symbols = {}
    for path in sources + headers:
        text = path.read_text(encoding='utf-8')
        for name in re.findall(r'^(?!static\b)(?:void|bool|int|NSString\s*\*)\s+(YMDPILab\w+)\s*\([^;{]*\)\s*\{', text, re.M):
            symbols.setdefault(name, []).append(str(path.relative_to(ROOT)))
    duplicate_symbols = {key: value for key, value in symbols.items() if len(value) > 1}
    print('Duplicate DPI Lab external definitions:', duplicate_symbols or 'none', flush=True)
    p = subprocess.run(['git', 'diff', '--check'], cwd=ROOT, capture_output=True, text=True)
    diff = {'exit': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}
    print('git diff --check:', p.returncode, p.stdout, p.stderr, flush=True)
    protected = {}
    if not args.skip_protected_hashes:
        baseline = args.baseline
        if not baseline.exists(): parser.error('Supply --baseline or explicitly --skip-protected-hashes')
        for name, expected in json.loads(baseline.read_text(encoding='utf-8')).items():
            protected[name] = hashlib.file_digest((ROOT / name).open('rb'), 'sha256').hexdigest() == expected
    print('Protected/IPA hashes:', all(protected.values()), flush=True)
    stable = before == hashes(owned)
    print('Stable source snapshot:', stable, flush=True)
    report = {'logos': rows, 'objc': objc, 'commoncrypto_headers': cc_headers, 'brackets': brackets, 'LF': lf,
              'duplicate_symbols': duplicate_symbols, 'diff_check': diff, 'protected': protected, 'source_hashes': before, 'source_stable': stable}
    output = base / 'final-validation.json'; output.write_text(json.dumps(report, indent=2), encoding='utf-8', newline='\n')
    print('Report:', output, flush=True)
    failed = any(row['exit'] or row['stderr'] for row in rows) or objc['exit'] or any(not row['ok'] for row in brackets)
    failed = failed or any(row['CR'] or not row['newline'] for row in lf) or duplicate_symbols or diff['exit'] or not all(protected.values()) or not stable
    raise SystemExit(bool(failed))

if __name__ == '__main__':
    main()
