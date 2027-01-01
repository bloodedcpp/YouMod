#!/usr/bin/env python3
"""Exercise the exact production QUIC C helpers with RFC 9001/9369 vectors.

Only the SHA256 HMAC and AES block provider are substituted: Python hmac and
the host's established AES implementation (Windows CNG or OpenSSL EVP).
No network or third-party Python package is needed. Generated artifacts live
in a temporary directory. This is wire-format interoperability testing.
"""
import argparse
import ctypes as C
import ctypes.util
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
U8 = C.c_ubyte
PTR = C.POINTER(U8)
HMAC = C.CFUNCTYPE(C.c_bool, PTR, C.c_size_t, PTR, C.c_size_t, PTR)
AES = C.CFUNCTYPE(C.c_bool, PTR, PTR, PTR)

SOURCE = r'''
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef bool (*hm_fn)(const uint8_t *,size_t,const uint8_t *,size_t,uint8_t *);
typedef bool (*ae_fn)(const uint8_t *,const uint8_t *,uint8_t *);
static hm_fn hm; static ae_fn ae;
#define YMDPIQ_HMAC hm
#define YMDPIQ_AES ae
#include "Files/Headers/YMDPILabQUICCrypto.h"
#ifdef _WIN32
#define EX __declspec(dllexport)
#else
#define EX __attribute__((visibility("default")))
#endif
EX void providers(hm_fn h,ae_fn a) { hm=h;ae=a; }
EX int derive(uint32_t v,const uint8_t *cid,size_t n,uint8_t *out) {
  YMDPIQKeys keys; if(!YMDPIQDerive(v,cid,n,&keys))return 0;
  memcpy(out,&keys,sizeof(keys));return (int)sizeof(keys);
}
EX int seal(uint32_t v,const uint8_t *cid,size_t n,uint64_t pn,const uint8_t *header,size_t hn,
    const uint8_t *plain,size_t pnlen,uint8_t *out) {
  YMDPIQKeys keys;return YMDPIQDerive(v,cid,n,&keys)&&YMDPIQSeal(&keys,pn,header,hn,plain,pnlen,out);
}
EX int open_packet(uint32_t v,const uint8_t *cid,size_t n,uint64_t pn,const uint8_t *header,size_t hn,
    const uint8_t *cipher,size_t cn,uint8_t *out) {
  YMDPIQKeys keys;return YMDPIQDerive(v,cid,n,&keys)&&YMDPIQOpen(&keys,pn,header,hn,cipher,cn,out);
}
EX int protect(uint32_t v,const uint8_t *cid,size_t n,uint8_t *packet,size_t length,size_t offset,unsigned pnl) {
  YMDPIQKeys keys;return YMDPIQDerive(v,cid,n,&keys)&&YMDPIQProtect(packet,length,offset,keys.hp,pnl);
}
EX int parse(const uint8_t *packet,size_t length,uint8_t *cid,size_t *offset,size_t *end,uint32_t *version) {
  YMDPIQInitial initial;if(!YMDPIQParseInitial(packet,length,&initial))return -1;
  memcpy(cid,initial.dcid,initial.dcidLength);*offset=initial.pnOffset;*end=initial.packetEnd;*version=initial.version;
  return initial.dcidLength;
}
EX size_t decoy(uint32_t v,const uint8_t *cid,size_t n,unsigned sni,int dummy,uint8_t *out,size_t cap) {
  YMDPIQInitial initial={0};if(n>20)return 0;
  initial.version=v;initial.dcidLength=(uint8_t)n;memcpy(initial.dcid,cid,n);
  uint8_t random[32],scid[8];for(unsigned i=0;i<32;++i)random[i]=(uint8_t)i;
  for(unsigned i=0;i<8;++i)scid[i]=(uint8_t)(i+0xa0);
  return YMDPIQBuildDecoy(&initial,sni,dummy!=0,random,scid,out,cap);
}
'''


def compiler_path(override):
    found = override or next((shutil.which(x) for x in ('clang', 'cc', 'gcc') if shutil.which(x)), None)
    if not found and os.name == 'nt':
        candidates = list(Path('D:/Program Files/Microsoft Visual Studio').glob('*/Community/VC/Tools/Llvm/x64/bin/clang.exe'))
        found = str(candidates[-1]) if candidates else None
    if not found:
        raise RuntimeError('No host C compiler; pass --cc')
    return found


def aes_provider():
    if os.name == 'nt':
        lib = C.WinDLL('bcrypt')
        handle = C.c_void_p()
        lib.BCryptOpenAlgorithmProvider.argtypes = [C.POINTER(C.c_void_p), C.c_wchar_p, C.c_wchar_p, C.c_ulong]
        lib.BCryptSetProperty.argtypes = [C.c_void_p, C.c_wchar_p, C.c_void_p, C.c_ulong, C.c_ulong]
        lib.BCryptGenerateSymmetricKey.argtypes = [C.c_void_p, C.POINTER(C.c_void_p), C.c_void_p,
                                                   C.c_ulong, C.c_void_p, C.c_ulong, C.c_ulong]
        lib.BCryptEncrypt.argtypes = [C.c_void_p, C.c_void_p, C.c_ulong, C.c_void_p, C.c_void_p,
                                      C.c_ulong, C.c_void_p, C.c_ulong, C.POINTER(C.c_ulong), C.c_ulong]
        lib.BCryptDestroyKey.argtypes = [C.c_void_p]
        assert lib.BCryptOpenAlgorithmProvider(C.byref(handle), 'AES', None, 0) == 0
        mode = C.create_unicode_buffer('ChainingModeECB')
        assert lib.BCryptSetProperty(handle, 'ChainingMode', mode, C.sizeof(mode), 0) == 0

        def encrypt(key, block):
            kh = C.c_void_p()
            source, secret = C.create_string_buffer(block, 16), C.create_string_buffer(key, 16)
            out, done = C.create_string_buffer(16), C.c_ulong()
            assert lib.BCryptGenerateSymmetricKey(handle, C.byref(kh), None, 0, secret, 16, 0) == 0
            try:
                assert lib.BCryptEncrypt(kh, source, 16, None, None, 0, out, 16, C.byref(done), 0) == 0
                assert done.value == 16
                return out.raw
            finally:
                lib.BCryptDestroyKey(kh)
        return encrypt
    lib = C.CDLL(ctypes.util.find_library('crypto'))
    lib.EVP_CIPHER_CTX_new.restype = C.c_void_p
    lib.EVP_aes_128_ecb.restype = C.c_void_p
    lib.EVP_EncryptInit_ex.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p]
    lib.EVP_CIPHER_CTX_set_padding.argtypes = [C.c_void_p, C.c_int]
    lib.EVP_EncryptUpdate.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(C.c_int), C.c_void_p, C.c_int]
    lib.EVP_CIPHER_CTX_free.argtypes = [C.c_void_p]

    def encrypt(key, block):
        context = lib.EVP_CIPHER_CTX_new()
        output, done = C.create_string_buffer(32), C.c_int()
        try:
            assert lib.EVP_EncryptInit_ex(context, lib.EVP_aes_128_ecb(), None, key, None) == 1
            assert lib.EVP_CIPHER_CTX_set_padding(context, 0) == 1
            assert lib.EVP_EncryptUpdate(context, output, C.byref(done), block, 16) == 1
            assert done.value == 16
            return output.raw[:16]
        finally:
            lib.EVP_CIPHER_CTX_free(context)
    return encrypt


def blob(data):
    return (U8 * max(1, len(data)))(*data)


def check_vectors(lib, vectors):
    checks = 0
    dcid = bytes.fromhex('8394c8f03e515708')
    expected_keys = {
        9001: ['7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44',
               'c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea',
               '1f369613dd76d5467730efcbe3b1a22d', 'fa044b2f42a3fd3b46fb255c', '9f50449e04a0e810283a1e9933adedd2'],
        9369: ['2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba',
               '14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b',
               '8b1a0bc121284290a29e0971b5cd045d', '91f73e2351d8fa91660e909f', '45b95e15235d6f45a6b19cbcb0294ba9']}
    for rfc, version in [(9001, 1), (9369, 0x6b3343cf)]:
        fields = expected_keys[rfc]
        out = (U8 * 108)()
        assert lib.derive(version, blob(dcid), len(dcid), out) == 108
        assert bytes(out).hex() == ''.join(fields), (rfc, bytes(out).hex(), ''.join(fields))
        checks += len(fields)
        plaintext = bytes.fromhex(vectors[str(rfc)]['payload']).ljust(1162, b'\0')
        header = bytes([0xc3 if version == 1 else 0xd3]) + version.to_bytes(4, 'big') + bytes.fromhex('088394c8f03e5157080000449e00000002')
        assert len(header) == 22
        cipher = (U8 * (len(plaintext) + 16))()
        assert lib.seal(version, blob(dcid), len(dcid), 2, blob(header), len(header), blob(plaintext), len(plaintext), cipher)
        packet = blob(header + bytes(cipher))
        assert lib.protect(version, blob(dcid), len(dcid), packet, len(packet), 18, 4)
        assert bytes(packet).hex() == vectors[str(rfc)]['packet']
        # Header protection is XOR with a sample unaffected by header edits.
        assert lib.protect(version, blob(dcid), len(dcid), packet, len(packet), 18, 4)
        assert bytes(packet[:22]) == header
        decoded = (U8 * len(plaintext))()
        assert lib.open_packet(version, blob(dcid), len(dcid), 2, blob(header), len(header), cipher, len(cipher), decoded)
        assert bytes(decoded) == plaintext
        for position in (0, 15, len(cipher) - 1):
            bad = bytearray(cipher); bad[position] ^= 1
            assert not lib.open_packet(version, blob(dcid), len(dcid), 2, blob(header), len(header), blob(bad), len(bad), decoded)
            checks += 1
        checks += 7
    return checks


def parse(lib, packet):
    cid = (U8 * 20)(); offset = C.c_size_t(); end = C.c_size_t(); version = C.c_uint32()
    count = lib.parse(blob(packet), len(packet), cid, C.byref(offset), C.byref(end), C.byref(version))
    return count, bytes(cid[:max(0, count)]), offset.value, end.value, version.value


def client_sni(hello):
    assert hello[0] == 1 and int.from_bytes(hello[1:4], 'big') == len(hello) - 4
    p = 4 + 2 + 32
    p += 1 + hello[p]
    p += 2 + int.from_bytes(hello[p:p + 2], 'big')
    p += 1 + hello[p]
    length = int.from_bytes(hello[p:p + 2], 'big'); p += 2
    assert p + length == len(hello)
    sni = None
    while p < len(hello):
        kind, length = int.from_bytes(hello[p:p + 2], 'big'), int.from_bytes(hello[p + 2:p + 4], 'big'); p += 4
        ext = hello[p:p + length]; p += length
        assert len(ext) == length
        if kind == 0:
            assert int.from_bytes(ext[:2], 'big') == len(ext) - 2 and ext[2] == 0
            assert int.from_bytes(ext[3:5], 'big') == len(ext) - 5
            sni = ext[5:].decode('ascii')
        if kind == 57:
            assert ext[:2] == b'\x0f\x08' and ext[2:10] == bytes(range(0xa0, 0xa8))
    return sni


def check_packets(lib, vectors):
    checks = 0
    for rfc, version in [(9001, 1), (9369, 0x6b3343cf)]:
        official = bytes.fromhex(vectors[str(rfc)]['packet'])
        assert parse(lib, official) == (8, bytes.fromhex('8394c8f03e515708'), 18, 1200, version)
        checks += 1
        for n in range(len(official)):
            assert parse(lib, official[:n])[0] == -1
            checks += 1
        assert parse(lib, official + b'extra packet')[3] == 1200
        checks += 1
        for header in range(256):
            edited = bytes([header]) + official[1:]
            good = header & 0xc0 == 0xc0 and (header >> 4) & 3 == (0 if version == 1 else 1)
            assert (parse(lib, edited)[0] >= 0) == good
            checks += 1
        for cid_length in [1, 8, 20]:
            cid = bytes(range(cid_length))
            for sni_index, sni in enumerate(['www.google.com', 'ya.ru', 'ozon.ru', 'max.ru']):
                for dummy in [0, 1]:
                    output = (U8 * 1200)()
                    assert lib.decoy(version, blob(cid), len(cid), sni_index, dummy, output, len(output)) == 1200
                    packet = bytes(output)
                    count, got, offset, end, got_version = parse(lib, packet)
                    assert (count, got, end, got_version) == (len(cid), cid, 1200, version)
                    checks += 2
                    if dummy:
                        continue
                    assert lib.protect(version, blob(cid), len(cid), output, len(output), offset, 4)
                    header = bytes(output[:offset + 4]); body = bytes(output[offset + 4:])
                    plain = (U8 * (len(body) - 16))()
                    assert lib.open_packet(version, blob(cid), len(cid), 0, blob(header), len(header), blob(body), len(body), plain)
                    data = bytes(plain)
                    assert data[:2] == b'\x06\0' and data[2] & 0xc0 == 0x40
                    length = int.from_bytes(data[2:4], 'big') & 0x3fff
                    assert client_sni(data[4:4 + length]) == sni
                    assert set(data[4 + length:]) <= {0}
                    # Every truncation must fail the authenticated open operation.
                    for truncate in [0, 1, 15, 16, len(body) - 1]:
                        assert not lib.open_packet(version, blob(cid), len(cid), 0, blob(header), len(header), blob(body[:truncate]), truncate, plain)
                        checks += 1
                    checks += 5
    zero = blob(b'')
    for invalid_version in [0, 2, 0xffffffff]:
        output = (U8 * 1200)()
        assert lib.decoy(invalid_version, blob(b'12345678'), 8, 0, 0, output, len(output)) == 0
        checks += 1
    for capacity in [0, 100, 1199]:
        output = (U8 * 1200)()
        assert lib.decoy(1, blob(b'12345678'), 8, 0, 0, output, capacity) == 0
        checks += 1
    assert lib.decoy(1, zero, 0, 0, 0, (U8 * 1200)(), 1200) == 0
    return checks + 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc')
    args = parser.parse_args()
    compiler = compiler_path(args.cc)
    aes = aes_provider()
    errors = []

    @HMAC
    def hmac_callback(key, kn, data, dn, output):
        try:
            result = hmac.new(C.string_at(key, kn), C.string_at(data, dn), hashlib.sha256).digest()
            C.memmove(output, result, 32); return True
        except BaseException as exc:
            errors.append(exc); return False

    @AES
    def aes_callback(key, data, output):
        try:
            result = aes(C.string_at(key, 16), C.string_at(data, 16))
            C.memmove(output, result, 16); return True
        except BaseException as exc:
            errors.append(exc); return False

    with tempfile.TemporaryDirectory(prefix='youmod-dpi-quic-', ignore_cleanup_errors=True) as temporary:
        source = Path(temporary) / 'quic.c'
        library = Path(temporary) / ('quic.dll' if os.name == 'nt' else 'quic.so')
        production = (ROOT / 'Files/Headers/YMDPILabQUIC.h').read_text()
        runtime = production[production.index('enum { YMDPIQCacheSockets'):production.index('static inline NSString *YMDPILabQUICDetails')]
        platform = (ROOT / 'tools/test_dpi_lab_quic_runtime.c').read_text()
        platform = platform.replace('/* DPI_QUIC_PRODUCTION_RUNTIME */', runtime)
        source.write_text(SOURCE + platform, encoding='utf-8', newline='\n')
        subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-shared',
                        *([] if os.name == 'nt' else ['-fPIC']), '-I', str(ROOT), str(source), '-o', str(library)], check=True)
        lib = C.CDLL(str(library))
        lib.providers.argtypes = [HMAC, AES]; lib.providers(hmac_callback, aes_callback)
        lib.derive.argtypes = [C.c_uint32, PTR, C.c_size_t, PTR]
        for name in ['seal', 'open_packet']:
            getattr(lib, name).argtypes = [C.c_uint32, PTR, C.c_size_t, C.c_uint64, PTR, C.c_size_t, PTR, C.c_size_t, PTR]
        lib.protect.argtypes = [C.c_uint32, PTR, C.c_size_t, PTR, C.c_size_t, C.c_size_t, C.c_uint]
        lib.parse.argtypes = [PTR, C.c_size_t, PTR, C.POINTER(C.c_size_t), C.POINTER(C.c_size_t), C.POINTER(C.c_uint32)]
        lib.decoy.argtypes = [C.c_uint32, PTR, C.c_size_t, C.c_uint, C.c_int, PTR, C.c_size_t]
        lib.decoy.restype = C.c_size_t
        vectors = json.loads((ROOT / 'tools/test_dpi_lab_quic_vectors.json').read_text())
        lib.runtime_tests.restype = C.c_uint
        checks = check_vectors(lib, vectors) + check_packets(lib, vectors)
        runtime_checks = lib.runtime_tests()
        assert not errors, errors
        print(f'DPI Lab QUIC: PASS {checks} checks; complete RFC 9001/9369 Initial ciphertext, keys, GCM/HP and decoy decrypt/SNI')
        print(f'DPI Lab UDP runtime: PASS {runtime_checks} checks; real wrappers, TTL failure branches, fd reuse, ancillary, Off and exact syscall results')


if __name__ == '__main__':
    main()
