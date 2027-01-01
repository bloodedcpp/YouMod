#!/usr/bin/env python3
"""Test the real rebinder with synthetic Mach/VM APIs and optionally audit an IPA.

Uses a host C compiler and temporary files outside the repository. These tests
check transactions and bounds, not Darwin ABI or actual device VM permissions.
"""

import argparse
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]

MACH_STUBS = r"""
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __arm64__
#define __arm64__ 1
#endif
typedef uintptr_t vm_address_t, vm_size_t;
typedef unsigned int mach_msg_type_number_t, mach_port_t;
typedef int kern_return_t, vm_prot_t;
#define MACH_PORT_NULL 0
#define MACH_PORT_VALID(p) ((p) != 0)
#define VM_REGION_BASIC_INFO_COUNT_64 9
#define VM_REGION_BASIC_INFO_64 9
#define KERN_SUCCESS 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_PROT_COPY 16
#define MH_MAGIC_64 0xfeedfacfu
#define MH_EXECUTE 2
#define CPU_TYPE_ARM64 0x100000c
#define CPU_SUBTYPE_MASK 0xff000000u
#define CPU_SUBTYPE_ARM64_ALL 0
#define LC_SEGMENT_64 0x19
#define LC_SYMTAB 2
#define LC_DYSYMTAB 11
#define LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define SECTION_TYPE 255
#define S_NON_LAZY_SYMBOL_POINTERS 6
#define INDIRECT_SYMBOL_LOCAL 0x80000000u
#define INDIRECT_SYMBOL_ABS 0x40000000u
#define N_STAB 0xe0
#define N_TYPE 0xe
#define N_UNDF 0
#define N_EXT 1
typedef struct { vm_prot_t protection; } vm_region_basic_info_data_64_t;
typedef int *vm_region_info_t;
struct mach_header_64 {
    uint32_t magic; int cputype, cpusubtype;
    uint32_t filetype, ncmds, sizeofcmds, flags, reserved;
};
struct load_command { uint32_t cmd, cmdsize; };
struct segment_command_64 {
    uint32_t cmd, cmdsize; char segname[16];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    int maxprot, initprot; uint32_t nsects, flags;
};
struct symtab_command { uint32_t cmd, cmdsize, symoff, nsyms, stroff, strsize; };
struct dysymtab_command {
    uint32_t cmd, cmdsize, ilocalsym, nlocalsym, iextdefsym, nextdefsym,
        iundefsym, nundefsym, tocoff, ntoc, modtaboff, nmodtab,
        extrefsymoff, nextrefsyms, indirectsymoff, nindirectsyms,
        extreloff, nextrel, locreloff, nlocrel;
};
struct linkedit_data_command { uint32_t cmd, cmdsize, dataoff, datasize; };
struct section_64 {
    char sectname[16], segname[16]; uint64_t addr, size;
    uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3;
};
struct nlist_64 {
    union { uint32_t n_strx; } n_un; uint8_t n_type, n_sect;
    uint16_t n_desc; uint64_t n_value;
};
extern const void *_dyld_get_image_header(uint32_t);
extern intptr_t _dyld_get_image_vmaddr_slide(uint32_t);
extern vm_size_t vm_page_size;
extern mach_port_t mach_task_self(void);
extern kern_return_t mach_port_deallocate(mach_port_t, mach_port_t);
extern kern_return_t vm_region_64(mach_port_t, vm_address_t *,
    vm_size_t *, int, vm_region_info_t, mach_msg_type_number_t *, mach_port_t *);
extern kern_return_t vm_protect(mach_port_t, vm_address_t,
    vm_size_t, bool, vm_prot_t);
static unsigned cas_calls, fail_cas_mask;
static bool test_cas(uintptr_t *address, uintptr_t *expected, uintptr_t desired,
                     bool weak, int success, int failure) {
    ++cas_calls;
    if (fail_cas_mask & (1u << cas_calls)) *address = 0xfeed0000;
    return __atomic_compare_exchange_n(address, expected, desired, weak, success, failure);
}
#define __atomic_compare_exchange_n test_cas
"""

HARNESS = r"""
enum { P = 4096, IMAGE_SIZE = 4 * P };
static unsigned char *image;
static void *allocation;
static vm_prot_t protections[4];
static unsigned protect_calls, fail_protect_call;
static bool fail_restoration;
static uintptr_t *first, *second;
static struct section_64 *got;
static struct symtab_command *sym;
static struct dysymtab_command *dysym;
static struct linkedit_data_command *chain;
#define OLD_FIRST ((uintptr_t)0x12340000)
#define OLD_SECOND ((uintptr_t)0x56780000)
#define NEW_FIRST ((uintptr_t)0x11110000)
#define NEW_SECOND ((uintptr_t)0x22220000)
vm_size_t vm_page_size = P;

static void check(bool condition, const char *message) {
    if (!condition) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}
const void *_dyld_get_image_header(uint32_t index) {
    check(index == 0, "only main image inspected"); return image;
}
intptr_t _dyld_get_image_vmaddr_slide(uint32_t index) {
    check(index == 0, "only main slide inspected"); return 0;
}
mach_port_t mach_task_self(void) { return 1; }
kern_return_t mach_port_deallocate(mach_port_t task, mach_port_t object) {
    (void)task; (void)object; return 0;
}
kern_return_t vm_region_64(mach_port_t task, vm_address_t *address,
    vm_size_t *size, int flavor, vm_region_info_t info,
    mach_msg_type_number_t *count, mach_port_t *object) {
    (void)task; (void)flavor;
    uintptr_t base = (uintptr_t)image;
    if (*address < base || *address >= base + IMAGE_SIZE) return 1;
    size_t page = (*address - base) / P;
    *address = base + page * P; *size = P; *object = MACH_PORT_NULL;
    *count = VM_REGION_BASIC_INFO_COUNT_64;
    ((vm_region_basic_info_data_64_t *)info)->protection = protections[page];
    return KERN_SUCCESS;
}
kern_return_t vm_protect(mach_port_t task, vm_address_t address,
    vm_size_t size, bool maximum, vm_prot_t protection) {
    (void)task; (void)maximum;
    ++protect_calls;
    check(size == P && address >= (uintptr_t)image &&
          address + size <= (uintptr_t)image + IMAGE_SIZE, "bounded page mutation");
    check(!(protection & VM_PROT_EXECUTE), "no executable page mutation");
    if (protect_calls == fail_protect_call ||
        (fail_restoration && !(protection & VM_PROT_WRITE))) return 1;
    if (protection & VM_PROT_WRITE)
        check(protection & VM_PROT_COPY, "write permission requests private copy");
    protections[(address - (uintptr_t)image) / P] = protection & ~VM_PROT_COPY;
    return KERN_SUCCESS;
}
static struct segment_command_64 *add_segment(char **cursor, const char *name,
                                              unsigned page, unsigned pages,
                                              unsigned sections) {
    struct segment_command_64 *s = (void *)*cursor;
    s->cmd = LC_SEGMENT_64; s->cmdsize = sizeof(*s) + sections * sizeof(*got);
    check(strlen(name) < sizeof(s->segname), "bounded segment name");
    memcpy(s->segname, name, strlen(name) + 1); s->vmaddr = (uintptr_t)image + page * P;
    s->vmsize = pages * P; s->fileoff = page * P; s->filesize = pages * P;
    s->nsects = sections; s->maxprot = s->initprot = VM_PROT_READ | VM_PROT_WRITE;
    *cursor += s->cmdsize; return s;
}
static void setup(void) {
    if (allocation) free(allocation);
    allocation = malloc(IMAGE_SIZE + P);
    check(allocation != NULL, "allocation");
    image = (void *)(((uintptr_t)allocation + P - 1) & ~(uintptr_t)(P - 1));
    memset(image, 0, IMAGE_SIZE);
    for (size_t i = 0; i < 4; ++i) protections[i] = VM_PROT_READ;
    protections[0] |= VM_PROT_EXECUTE;
    protect_calls = fail_protect_call = cas_calls = fail_cas_mask = 0;
    fail_restoration = false;
    struct mach_header_64 *h = (void *)image;
    h->magic = MH_MAGIC_64; h->cputype = CPU_TYPE_ARM64; h->filetype = MH_EXECUTE;
    h->ncmds = 6; char *cursor = (char *)(h + 1);
    add_segment(&cursor, "__TEXT", 0, 1, 0);
    struct segment_command_64 *data = add_segment(&cursor, "__DATA_CONST", 1, 2, 1);
    got = (void *)(data + 1); memcpy(got->sectname, "__got", sizeof("__got"));
    memcpy(got->segname, "__DATA_CONST", sizeof("__DATA_CONST"));
    got->addr = (uintptr_t)image + P;
    got->size = P + sizeof(uintptr_t); got->offset = P; got->align = 3;
    got->flags = S_NON_LAZY_SYMBOL_POINTERS;
    add_segment(&cursor, "__LINKEDIT", 3, 1, 0);
    sym = (void *)cursor; cursor += sizeof(*sym);
    *sym = (struct symtab_command){LC_SYMTAB, sizeof(*sym), 3*P, 2, 3*P+32, 14};
    dysym = (void *)cursor; cursor += sizeof(*dysym);
    dysym->cmd = LC_DYSYMTAB; dysym->cmdsize = sizeof(*dysym);
    dysym->indirectsymoff = 3*P+128; dysym->nindirectsyms = P/sizeof(uintptr_t)+1;
    chain = (void *)cursor; cursor += sizeof(*chain);
    *chain = (struct linkedit_data_command){LC_DYLD_CHAINED_FIXUPS, sizeof(*chain),
                                          3*P+2560, 32};
    h->sizeofcmds = (uint32_t)(cursor - (char *)(h + 1));
    struct nlist_64 *symbols = (void *)(image + sym->symoff);
    symbols[0].n_un.n_strx = 1; symbols[1].n_un.n_strx = 7;
    symbols[0].n_type = symbols[1].n_type = N_EXT;
    memcpy(image + sym->stroff, "\0_send\0_write\0", 14);
    uint32_t *indirect = (void *)(image + dysym->indirectsymoff);
    for (unsigned i = 0; i < dysym->nindirectsyms; ++i) indirect[i] = INDIRECT_SYMBOL_LOCAL;
    indirect[0] = 0; indirect[P/sizeof(uintptr_t)] = 1;
    first = (void *)(image + P); second = (void *)(image + 2*P);
    *first = OLD_FIRST; *second = OLD_SECOND;
}
static YMA13MainRebindStatus install(void) {
    const YMA13MainBinding bindings[] = {
        {"send", (void *)NEW_FIRST, (void *)OLD_FIRST, true},
        {"write", (void *)NEW_SECOND, (void *)OLD_SECOND, true}
    };
    return YMA13RebindMain(bindings, 2);
}
static void unchanged(const char *message) {
    check(*first == OLD_FIRST && *second == OLD_SECOND, message);
    check(protections[1] == VM_PROT_READ && protections[2] == VM_PROT_READ,
          "original page protections restored");
}
int main(void) {
    setup(); check(install() == YMA13MainRebindOK, "install succeeds");
    check(*first == NEW_FIRST && *second == NEW_SECOND, "both slots replaced");
    check(protections[1] == VM_PROT_READ && protections[2] == VM_PROT_READ,
          "success restores protections");
    puts("PASS success with two GOT pages");

    setup(); ((struct mach_header_64 *)image)->cputype = 7;
    check(install() == YMA13MainRebindUnsupported, "wrong architecture"); unchanged("wrong-image untouched");
    setup(); ((struct mach_header_64 *)image)->cpusubtype = 2;
    check(install() == YMA13MainRebindUnsupported, "arm64e rejected"); unchanged("arm64e untouched");
    setup(); chain->cmd = 0;
    check(install() == YMA13MainRebindUnsupported, "missing chains command rejected"); unchanged("no-chains untouched");
    setup(); sym->stroff = 0;
    check(install() == YMA13MainRebindInvalid, "linkedit bounds rejected"); unchanged("bad-table untouched");
    setup(); dysym->nindirectsyms = 1;
    check(install() == YMA13MainRebindInvalid, "indirect bounds rejected"); unchanged("bad-indirect untouched");
    setup(); protections[3] = 0;
    check(install() == YMA13MainRebindInvalid, "unreadable tables rejected"); unchanged("unreadable untouched");
    puts("PASS wrong image, arm64e, chains and table validation");

    setup(); got->flags = 7;
    check(install() == YMA13MainRebindMissing, "lazy slots skipped"); unchanged("lazy untouched");
    setup(); memcpy(image + sym->stroff + 7, "_other", 7);
    check(install() == YMA13MainRebindMissing, "required symbol missing"); unchanged("missing untouched");
    setup(); *second = 0xfeed0000;
    check(install() == YMA13MainRebindConflict, "preexisting hook rejected");
    check(*first == OLD_FIRST && *second == 0xfeed0000 && protect_calls == 0,
          "preexisting hook and all slots untouched");
    puts("PASS lazy exclusion, required symbol and existing hook");

    setup(); fail_protect_call = 1;
    check(install() == YMA13MainRebindProtection, "first page denial"); unchanged("first denial untouched");
    setup(); fail_protect_call = 2;
    check(install() == YMA13MainRebindProtection, "second page denial"); unchanged("earlier writable page restored");
    setup(); fail_protect_call = 3;
    check(install() == YMA13MainRebindProtection, "transient restoration error"); unchanged("restoration error rolls back all pointers");
    setup(); fail_restoration = true;
    check(install() == YMA13MainRebindRollbackFailed, "persistent VM failure reported");
    check(*first == OLD_FIRST && *second == OLD_SECOND, "persistent failure still rolls back pointers");
    puts("PASS protection denials, restore rollback and persistent failure");

    setup(); fail_cas_mask = 1u << 2;
    check(install() == YMA13MainRebindConflict, "atomic conflict reported");
    check(*first == OLD_FIRST && *second == 0xfeed0000, "earlier slot rolled back; concurrent hook preserved");
    check(protections[1] == VM_PROT_READ && protections[2] == VM_PROT_READ,
          "conflict restores protections");
    setup(); fail_cas_mask = (1u << 2) | (1u << 3);
    check(install() == YMA13MainRebindRollbackFailed, "rollback conflict reported");
    check(*first == 0xfeed0000 && *second == 0xfeed0000, "conflicting concurrent writes preserved");
    puts("PASS atomic conflict rollback and rollback conflict");
    free(allocation); return 0;
}
"""


def find_compiler(explicit):
    if explicit:
        return explicit
    for name in ("clang", "gcc", "cc"):
        found = shutil.which(name)
        if found:
            return found
    if os.name == "nt":
        vswhere = Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")) / "Microsoft Visual Studio/Installer/vswhere.exe"
        if vswhere.exists():
            installed = subprocess.check_output(
                [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"],
                text=True,
            ).strip()
            candidate = Path(installed) / "VC/Tools/Llvm/x64/bin/clang.exe"
            if candidate.is_file():
                return str(candidate)
    raise SystemExit("A C compiler is required; pass --cc PATH.")


def test_transaction(compiler):
    source = (ROOT / "Files/Headers/YMA13MainRebinder.h").read_text(encoding="utf-8")
    source = re.sub(r"^#include <(?:mach|mach-o)/[^>]+>\n", "", source, flags=re.M)
    with tempfile.TemporaryDirectory(prefix="youmod-rebinder-") as directory:
        directory = Path(directory)
        c_file = directory / "test.c"
        executable = directory / ("test.exe" if os.name == "nt" else "test")
        c_file.write_text(MACH_STUBS + source + HARNESS, encoding="utf-8")
        subprocess.run([compiler, "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                        str(c_file), "-o", str(executable)], check=True)
        subprocess.run([str(executable)], check=True)


def audit_ipa(path):
    with zipfile.ZipFile(path) as archive:
        data = archive.read("Payload/YouTube.app/YouTube")
    magic, cpu, subtype, filetype, count, sizeofcmds, _, _ = struct.unpack_from("<8I", data)
    assert (magic, cpu, subtype & 0xFFFFFF, filetype) == (0xFEEDFACF, 0x100000C, 0, 2)
    position = 32
    segments, gots = [], []
    sym = dysym = chain = None
    for _ in range(count):
        command, size = struct.unpack_from("<II", data, position)
        assert size >= 8 and size % 8 == 0 and position + size <= 32 + sizeofcmds
        if command == 0x19:
            segment = struct.unpack_from("<II16sQQQQiiII", data, position)
            assert segment[-2] == (size - 72) // 80 and (size - 72) % 80 == 0
            assert segment[6] <= segment[4]
            segments.append(segment)
            if segment[2].rstrip(bytes([0])) in (b"__DATA_CONST", b"__DATA"):
                for j in range(segment[-2]):
                    section = struct.unpack_from("<16s16sQQIIIIIIII", data, position + 72 + j * 80)
                    if section[0].rstrip(bytes([0])) != b"__got" or section[8] & 255 != 6:
                        continue
                    assert section[1] == segment[2] and section[2] % 8 == 0 and section[3] % 8 == 0
                    assert section[2] >= segment[3] and section[4] >= segment[5]
                    assert section[2] - segment[3] == section[4] - segment[5]
                    assert section[2] + section[3] <= segment[3] + segment[4]
                    assert section[4] + section[3] <= segment[5] + segment[6]
                    gots.append(section)
        elif command == 2:
            assert sym is None and size == 24
            sym = struct.unpack_from("<6I", data, position)
        elif command == 11:
            assert dysym is None and size == 80
            dysym = struct.unpack_from("<20I", data, position)
        elif command == 0x80000034:
            assert chain is None and size == 16
            chain = struct.unpack_from("<4I", data, position)
        position += size
    assert position == 32 + sizeofcmds and sym and dysym and chain
    linkedit = next(s for s in segments if s[2].rstrip(bytes([0])) == b"__LINKEDIT")
    for offset, size in ((sym[2], sym[3] * 16), (sym[4], sym[5]),
                         (dysym[14], dysym[15] * 4), (chain[2], chain[3])):
        assert size > 0 and offset >= linkedit[5]
        assert offset + size <= linkedit[5] + linkedit[6]
        assert offset - linkedit[5] + size <= linkedit[4]
    targets = {name: [] for name in ("send", "sendto", "sendmsg", "write", "writev",
                                   "connect", "getpeername", "close$NOCANCEL")}
    for section in gots:
        entries = section[3] // 8
        assert section[9] <= dysym[15] and entries <= dysym[15] - section[9]
        for j in range(entries):
            index, = struct.unpack_from("<I", data, dysym[14] + (section[9] + j) * 4)
            if index & 0xC0000000:
                continue
            assert index < sym[3]
            string, kind, _, _, _ = struct.unpack_from("<IBBHQ", data, sym[2] + index * 16)
            if kind & 0xE0 or kind & 0xE or not kind & 1:
                continue
            assert string < sym[5]
            raw = data[sym[4] + string:sym[4] + sym[5]]
            assert bytes([0]) in raw
            name = raw.split(bytes([0]), 1)[0].decode()
            if name.startswith("_") and name[1:] in targets:
                targets[name[1:]].append(hex(section[2] + j * 8))
    assert all(targets.values()), targets
    print("PASS actual IPA metadata/nonlazy slots:", targets)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", help="Host clang/gcc executable")
    parser.add_argument("--ipa", type=Path, help="Optional YouTube IPA for read-only metadata audit")
    arguments = parser.parse_args()
    test_transaction(find_compiler(arguments.cc))
    if arguments.ipa:
        audit_ipa(arguments.ipa)


if __name__ == "__main__":
    main()
