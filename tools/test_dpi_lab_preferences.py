#!/usr/bin/env python3
"""Compile and run the real allocation-free DPI Lab C headers on the host."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile
from test_a13_main_rebinder import find_compiler

ROOT = Path(__file__).resolve().parents[1]

def test_preferences(compiler, directory):
    """Run the actual preference mapping with deterministic defaults messages.

    Only Objective-C defaults messages/types are adapted to C. This tests the
    real branches and picker-index arithmetic, not Foundation or iOS runtime.
    """
    header = (ROOT / "Files/Headers/YMDPILabPreferences.h").read_text(encoding="utf-8")
    keys = re.findall(r"#define (YMDPILab\w+Key) @\"[^\"]+\"", header)
    region = header[header.index("static inline"):header.index("#ifdef __cplusplus")]
    registration = re.search(r"\[defaults registerDefaults:@\{(.*?)\}\];", region, re.S)
    assert registration, "preference defaults registration not found"
    defaults = re.findall(r"(YMDPILab\w+Key)\s*:\s*@(NO|YES|-?\d+)", registration[1])
    assert set(keys) == {key for key, _ in defaults}
    region = region[:registration.start()] + "register_defaults(defaults);" + region[registration.end():]
    region = region.replace("NSUserDefaults *", "Defaults *").replace("NSString *", "int ")
    region = re.sub(r"\[defaults integerForKey:(YMDPILab\w+Key|key)\]", r"getInteger(defaults, \1)", region)
    region = re.sub(r"\[defaults boolForKey:(YMDPILab\w+Key)\]", r"getBool(defaults, \1)", region)
    assert "[defaults" not in region
    setters = "\n".join("if (!d->present[%s]) d->value[%s] = %s;" %
                           (key, key, {"NO": "0", "YES": "1"}.get(value, value))
                           for key, value in defaults)
    config_path = (ROOT / "Files/Headers/YMDPILabConfig.h").as_posix()
    source = r'''
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
''' + '#include "' + config_path + '"\n' + "enum {" + ",".join(keys) + ", KeyCount};\n" + r'''
typedef int64_t NSInteger;
typedef struct { int64_t value[KeyCount]; bool present[KeyCount]; } Defaults;
static int64_t getInteger(Defaults *d, int key) { return d->value[key]; }
static bool getBool(Defaults *d, int key) { return d->value[key] != 0; }
static void register_defaults(Defaults *d) {
''' + setters + r'''
}
static void set(Defaults *d, int key, int64_t value) { d->present[key] = true; d->value[key] = value; }
''' + region + r'''
static unsigned checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "preferences line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
int main(void) {
    Defaults d = {0}; YMDPILabConfig c = YMDPILabLoadPreferences(&d);
    CHECK(c.preset == 0 && c.engine == 0 && c.udpMode == 0 && !c.diagnostics && !c.api && !c.rotator);
    set(&d, YMDPILabDiagnosticsKey, 1); c = YMDPILabLoadPreferences(&d);
    CHECK(c.engine == 0 && c.udpMode == 0 && c.diagnostics);
    for (int p = 0; p <= 8; ++p) {
        memset(&d, 0, sizeof(d)); set(&d, YMDPILabPresetKey, p);
        c = YMDPILabLoadPreferences(&d); YMDPILabConfig expected = YMDPILabConfigPreset(p);
        CHECK(c.preset == p && c.engine == expected.engine && c.tlsrec == expected.tlsrec && c.split == expected.split);
        CHECK(c.diagnostics == (p != 0) && c.api == false && c.rotator == false && c.otherPolicy == 1);
        if (p != 8) CHECK(c.pauseMs == expected.pauseMs && c.drainMs == expected.drainMs && c.ttl == expected.ttl);
    }
    memset(&d, 0, sizeof(d)); set(&d, YMDPILabPresetKey, 8); c = YMDPILabLoadPreferences(&d);
    CHECK(c.multiCount == 4 && c.step == 2 && c.pauseMs == 0 && c.ttl == 1 && c.drainMs == 20);
    CHECK(c.udpTTL == 2 && c.udpRepeat == 1 && c.udpPauseMs == 0 && !c.udpMode && !c.generic && !c.disorder);
    const int counts[] = {3,4,6,8,10,12}, pauses[] = {0,5,10,15,20,30,50,100};
    const int drains[] = {10,20,25,30,40,80,120}, fast[] = {0,3,4}, udpPause[] = {0,2,5,10};
    for (int i = 0; i < 6; ++i) { set(&d,YMDPILabCountKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.multiCount==counts[i]); }
    for (int i = 0; i < 8; ++i) { set(&d,YMDPILabPauseKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.pauseMs==pauses[i]); }
    for (int i = 0; i < 7; ++i) { set(&d,YMDPILabDrainKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.drainMs==drains[i]); }
    for (int i = 0; i < 3; ++i) { set(&d,YMDPILabFastTailKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.fastTail==fast[i]); }
    for (int i = 0; i < 4; ++i) { set(&d,YMDPILabUDPPauseKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.udpPauseMs==udpPause[i]); }
    for (int i = 0; i < 16; ++i) { set(&d,YMDPILabStepKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.step==i+1); }
    for (int i = 0; i < 8; ++i) {
        set(&d,YMDPILabTTLKey,i); set(&d,YMDPILabUDPTTLKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.ttl==i+1 && c.udpTTL==i+1);
    }
    for (int i = 0; i < 3; ++i) { set(&d,YMDPILabUDPRepeatKey,i); c=YMDPILabLoadPreferences(&d); CHECK(c.udpRepeat==i+1); }
    set(&d,YMDPILabAPIKey,1); set(&d,YMDPILabRotatorKey,1); set(&d,YMDPILabGenericKey,1); c=YMDPILabLoadPreferences(&d);
    CHECK(c.api && c.rotator && c.generic);
    const int64_t extremes[] = {INT64_MIN, INT64_MAX, INT32_MIN, INT32_MAX, -1, 0, 100000000000LL};
    const int indexKeys[] = {YMDPILabStepKey,YMDPILabTTLKey,YMDPILabUDPTTLKey,YMDPILabUDPRepeatKey};
    for (size_t i=0;i<sizeof(extremes)/sizeof(extremes[0]);++i) {
        for(size_t k=0;k<sizeof(indexKeys)/sizeof(indexKeys[0]);++k) set(&d,indexKeys[k],extremes[i]);
        c=YMDPILabLoadPreferences(&d); CHECK(c.step>=1 && c.step<=16 && c.ttl>=1 && c.ttl<=8);
        CHECK(c.udpTTL>=1 && c.udpTTL<=8 && c.udpRepeat>=1 && c.udpRepeat<=3);
    }
    printf("DPI Lab preferences: PASS (%u checks; NSUserDefaults message mocks)\n", checks);
    return 0;
}
'''
    c_file = Path(directory) / "preferences.c"
    executable = Path(directory) / "preferences.exe"
    c_file.write_text(source, encoding="utf-8", newline="\n")
    subprocess.run([str(compiler), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(c_file), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
    splitter = (ROOT / "Files/A13TLSSplitter.x").read_text(encoding="utf-8")
    constructor = splitter[splitter.index("%ctor {"):]
    assert constructor.index("if (ymDPILabLaunchConfig.diagnostics)") < constructor.index("YMA13TLSTaskMetricsInitialize();")
    assert constructor.index("%init(YMA13EnvoyQUICOff);") < constructor.index("YMDPILabInstallTransport();")
    install = splitter[splitter.index("static void YMDPILabInstallTransport(void)"):splitter.index("%ctor {")]
    assert install.index("return;") < install.index("YMDPILabLoopbackStart(")
    print("DPI Lab integration: PASS (Off transport guard, conditional HAM hooks, QUIC before transport)")

def test_transport_install(compiler, directory):
    splitter = (ROOT / 'Files/A13TLSSplitter.x').read_text(encoding='utf-8')
    rebinder = (ROOT / 'Files/Headers/YMA13MainRebinder.h').read_text(encoding='utf-8')
    install_enum = re.search(r'typedef enum\s*\{[^}]*\}\s*YMA13TLSInstallState;', splitter).group(0)
    rebind_enum = re.search(r'typedef enum\s*\{[^}]*\}\s*YMA13MainRebindStatus;', rebinder).group(0)
    start = splitter.index('static bool YMDPILabAddBinding(')
    actual = splitter[start:splitter.index('%ctor {', start)]
    source = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdatomic.h>
#include "Files/Headers/YMDPILabConfig.h"
''' + install_enum + rebind_enum + r'''
typedef struct { const char *name; void *replacement, *original; bool required; } YMA13MainBinding;
static YMDPILabConfig ymDPILabLaunchConfig;
static _Atomic(int) ymDPILabTransportState, ymDPILabTransportResult;
static _Atomic(int) ymDPILabLoopHookState, ymDPILabUDPHookState;
static int loopCalls, udpCalls, loopStops, udpStops, bindCalls, missing;
static bool loopOK, udpOK;
static YMA13MainRebindStatus bindResult;
static size_t lastCount;
static bool YMDPILabLoopbackStart(YMDPILabConfig c) { assert(c.engine == 1); ++loopCalls; return loopOK; }
static bool YMDPILabQUICStart(YMDPILabConfig c) { assert(c.udpMode); ++udpCalls; return udpOK; }
static void YMDPILabLoopbackStop(void) { ++loopStops; }
static void YMDPILabQUICStop(void) { ++udpStops; }
static void YMDPILabConnect(void) {}
static void YMDPILabGetpeername(void) {}
static void YMDPILabClose(void) {}
static void YMDPILabCloseNoCancel(void) {}
static void YMDPILabUDPSendto(void) {}
static void YMDPILabUDPSendmsg(void) {}
#define RTLD_DEFAULT ((void *)0)
static void *dlsym(void *scope, const char *name) {
    (void)scope;
    if ((missing == 1 && !strcmp(name, "connect")) ||
        (missing == 2 && !strcmp(name, "close")) ||
        (missing == 3 && !strcmp(name, "sendmsg"))) return NULL;
    return (void *)1;
}
static YMA13MainRebindStatus YMA13RebindMain(const YMA13MainBinding *bindings, size_t count) {
    ++bindCalls; lastCount = count; assert(count > 0 && count <= 8);
    for (size_t i = 0; i < count; ++i) {
        assert(bindings[i].name && bindings[i].replacement && bindings[i].original);
        for (size_t j = 0; j < i; ++j) assert(strcmp(bindings[i].name, bindings[j].name));
    }
    return bindResult;
}
''' + actual + r'''
static unsigned checks;
#define CHECK(x) do { ++checks; assert(x); } while (0)
int main(void) {
    for (int engine = 0; engine < 4; ++engine)
    for (int udp = 0; udp < 3; ++udp)
    for (int ready = 0; ready < 4; ++ready)
    for (int absent = 0; absent < 4; ++absent)
    for (int result = 0; result < 7; ++result) {
        ymDPILabLaunchConfig = (YMDPILabConfig){.engine=engine, .udpMode=udp};
        loopCalls=udpCalls=loopStops=udpStops=bindCalls=0; lastCount=0;
        loopOK = (ready & 1) != 0; udpOK = (ready & 2) != 0; missing=absent;
        bindResult=(YMA13MainRebindStatus)result;
        atomic_store(&ymDPILabTransportState,YMA13TLSInstallOff);
        atomic_store(&ymDPILabTransportResult,-1);
        atomic_store(&ymDPILabLoopHookState,YMA13TLSInstallOff);
        atomic_store(&ymDPILabUDPHookState,YMA13TLSInstallOff);
        YMDPILabInstallTransport();
        bool loop = engine == 1 && loopOK, armed = udp && udpOK;
        bool eligible = engine == 1 || udp;
        bool symbols = !(loop && absent == 1) && !(armed && absent == 3);
        bool bound = (loop || armed) && symbols;
        bool success = bound && result == 0;
        CHECK(loopCalls == (engine == 1)); CHECK(udpCalls == (udp != 0));
        CHECK(bindCalls == bound);
        CHECK(loopStops == (loop && !success)); CHECK(udpStops == (armed && !success));
        if (!eligible) CHECK(atomic_load(&ymDPILabTransportState) == YMA13TLSInstallOff);
        else if (!loop && !armed) {
            CHECK(atomic_load(&ymDPILabTransportState) == YMA13TLSInstallEngine);
            CHECK(atomic_load(&ymDPILabTransportResult) == -1);
        } else CHECK(atomic_load(&ymDPILabTransportState) == (success ? YMA13TLSInstallOK :
            symbols ? YMA13TLSInstallRebinder : YMA13TLSInstallSymbols));
        if (bound) CHECK(lastCount == (size_t)((loop ? (absent == 2 ? 3 : 4) : 0) + (armed ? 2 : 0)));
        CHECK(atomic_load(&ymDPILabLoopHookState) == (engine != 1 ? YMA13TLSInstallOff :
            !loop ? YMA13TLSInstallEngine : atomic_load(&ymDPILabTransportState)));
        CHECK(atomic_load(&ymDPILabUDPHookState) == (!udp ? YMA13TLSInstallOff :
            !armed ? YMA13TLSInstallEngine : atomic_load(&ymDPILabTransportState)));
    }
    printf("DPI Lab actual transport installation: PASS (%u checks)\n", checks); return 0;
}
'''
    c_file = Path(directory) / 'transport-install.c'
    executable = Path(directory) / 'transport-install.exe'
    c_file.write_text(source, encoding='utf-8', newline='\n')
    subprocess.run([str(compiler), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-I', str(ROOT), str(c_file), '-o', str(executable)], check=True)
    subprocess.run([str(executable)], check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cc')
    args = parser.parse_args()
    compiler = find_compiler(args.cc)
    with tempfile.TemporaryDirectory(prefix='youmod-dpi-lab-prefs-') as directory:
        test_preferences(compiler, directory)
        test_transport_install(compiler, directory)

if __name__ == '__main__':
    main()
