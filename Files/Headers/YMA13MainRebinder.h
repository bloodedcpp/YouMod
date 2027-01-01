#ifndef YM_A13_MAIN_REBINDER_H
#define YM_A13_MAIN_REBINDER_H

#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    const char *name;                 /* Symbol without the Mach-O underscore. */
    void *replacement;
    void *original;                   /* Expected dyld result, resolved by caller. */
    bool required;
} YMA13MainBinding;

typedef enum {
    YMA13MainRebindOK = 0,
    YMA13MainRebindUnsupported,
    YMA13MainRebindInvalid,
    YMA13MainRebindMissing,
    YMA13MainRebindProtection,
    YMA13MainRebindConflict,
    YMA13MainRebindRollbackFailed
} YMA13MainRebindStatus;

enum { YMA13MainMaxBindings = 32, YMA13MainMaxSlots = 128 };

typedef struct {
    vm_address_t address;
    vm_prot_t protection;
    bool writable;
} YMA13MainPage;

typedef struct {
    uintptr_t *address;
    uintptr_t original;
    uintptr_t replacement;
    size_t page;
} YMA13MainSlot;

static bool YMA13MainAdd(uint64_t a, uint64_t b, uint64_t *result) {
    if (b > UINT64_MAX - a) return false;
    *result = a + b;
    return true;
}

static bool YMA13MainSlide(uint64_t address, intptr_t slide, uint64_t *result) {
    if (slide >= 0) return YMA13MainAdd(address, (uint64_t)slide, result);
    uint64_t magnitude = (uint64_t)(-(slide + 1)) + 1;
    if (address < magnitude) return false;
    *result = address - magnitude;
    return true;
}

static bool YMA13MainRegion(vm_address_t address,
                           vm_address_t *start, vm_size_t *size,
                           vm_prot_t *protection) {
    *start = address;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    kern_return_t result = vm_region_64(mach_task_self(), start, size,
        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
    if (MACH_PORT_VALID(object)) mach_port_deallocate(mach_task_self(), object);
    if (result != KERN_SUCCESS || count < VM_REGION_BASIC_INFO_COUNT_64 ||
        *start > address || !*size) return false;
    *protection = info.protection;
    return true;
}

static bool YMA13MainReadable(uint64_t address, uint64_t size) {
    uint64_t end;
    if (!size || !YMA13MainAdd(address, size, &end) || end > UINTPTR_MAX)
        return false;
    /* A bounded walk also rejects a damaged table spanning many VM regions. */
    for (size_t i = 0; address < end && i < 64; ++i) {
        vm_address_t start;
        vm_size_t length;
        vm_prot_t protection;
        uint64_t regionEnd;
        if (!YMA13MainRegion(address, &start, &length, &protection) ||
            !(protection & VM_PROT_READ) ||
            !YMA13MainAdd(start, length, &regionEnd) || regionEnd <= address)
            return false;
        address = regionEnd < end ? regionEnd : end;
    }
    return address == end;
}

static bool YMA13MainName(const char field[16], const char *name) {
    size_t length = strlen(name);
    return length < 16 && !memcmp(field, name, length) && field[length] == 0;
}

static bool YMA13MainTable(const struct segment_command_64 *linkedit,
                          intptr_t slide, uint64_t offset, uint64_t size,
                          uint64_t *address) {
    uint64_t fileEnd, tableEnd, mapped, mappedEnd, end;
    if (!size || offset < linkedit->fileoff ||
        !YMA13MainAdd(linkedit->fileoff, linkedit->filesize, &fileEnd) ||
        !YMA13MainAdd(offset, size, &tableEnd) || tableEnd > fileEnd ||
        !YMA13MainSlide(linkedit->vmaddr, slide, &mapped) ||
        !YMA13MainAdd(mapped, linkedit->vmsize, &mappedEnd) ||
        !YMA13MainAdd(mapped, offset - linkedit->fileoff, address) ||
        !YMA13MainAdd(*address, size, &end) || end > mappedEnd) return false;
    return YMA13MainReadable(*address, size);
}

static bool YMA13MainWritable(YMA13MainPage *page, vm_size_t pageSize) {
    if (page->writable) return true;
    if (vm_protect(mach_task_self(), page->address, pageSize, false,
        page->protection | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS)
        return false;
    page->writable = true;
    return true;
}

static bool YMA13MainRestorePages(YMA13MainPage *pages, size_t count,
                                 vm_size_t pageSize) {
    bool restored = true;
    for (size_t i = count; i > 0; --i) {
        YMA13MainPage *page = &pages[i - 1];
        if (!(page->protection & VM_PROT_WRITE) && page->writable) {
            if (vm_protect(mach_task_self(), page->address, pageSize,
                               false, page->protection) != KERN_SUCCESS)
                restored = false;
            else page->writable = false;
        }
    }
    return restored;
}

static bool YMA13MainRollback(YMA13MainSlot *slots, size_t written,
                             YMA13MainPage *pages, size_t pageCount,
                             vm_size_t pageSize) {
    bool restored = true;
    for (size_t i = 0; i < pageCount; ++i)
        if (!YMA13MainWritable(&pages[i], pageSize)) restored = false;
    for (size_t i = written; i > 0; --i) {
        YMA13MainSlot *slot = &slots[i - 1];
        if (!pages[slot->page].writable) { restored = false; continue; }
        uintptr_t expected = slot->replacement;
        if (!__atomic_compare_exchange_n(slot->address, &expected, slot->original,
                false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) &&
            expected != slot->original) restored = false;
    }
    if (!YMA13MainRestorePages(pages, pageCount, pageSize)) restored = false;
    return restored;
}

/*
 * Constructor-only helper for a plain arm64 main executable. Resolve originals
 * before calling and keep wrappers in pass-through mode until this returns OK.
 * Slots are changed atomically; the set of slots is not one atomic operation.
 * No callback, other image, lazy resolver, or live chained-fixup word is touched.
 */
static YMA13MainRebindStatus YMA13RebindMain(const YMA13MainBinding *bindings,
                                          size_t bindingCount) {
#if !defined(__arm64__) || defined(__arm64e__)
    (void)bindings; (void)bindingCount;
    return YMA13MainRebindUnsupported;
#else
    if (sizeof(vm_address_t) != sizeof(uintptr_t) ||
        sizeof(vm_size_t) != sizeof(uintptr_t)) return YMA13MainRebindUnsupported;
    if (!bindings || !bindingCount || bindingCount > YMA13MainMaxBindings)
        return YMA13MainRebindInvalid;
    for (size_t i = 0; i < bindingCount; ++i) {
        if (!bindings[i].name || !bindings[i].replacement || !bindings[i].original ||
            bindings[i].replacement == bindings[i].original ||
            !bindings[i].name[0] || strnlen(bindings[i].name, 128) == 128)
            return YMA13MainRebindInvalid;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(bindings[i].name, bindings[j].name))
                return YMA13MainRebindInvalid;
    }
    const struct mach_header_64 *header =
        (const struct mach_header_64 *)_dyld_get_image_header(0);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    if (!header || !YMA13MainReadable((uintptr_t)header, sizeof(*header)))
        return YMA13MainRebindInvalid;
    if (header->magic != MH_MAGIC_64 || header->filetype != MH_EXECUTE ||
        header->cputype != CPU_TYPE_ARM64 ||
        (header->cpusubtype & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64_ALL)
        return YMA13MainRebindUnsupported;
    uint64_t commandsAddress, commandsEnd;
    if (!header->ncmds || header->sizeofcmds > 16u * 1024u * 1024u ||
        header->ncmds > header->sizeofcmds / sizeof(struct load_command) ||
        !YMA13MainAdd((uintptr_t)header, sizeof(*header), &commandsAddress) ||
        !YMA13MainAdd(commandsAddress, header->sizeofcmds, &commandsEnd) ||
        !YMA13MainReadable(commandsAddress, header->sizeofcmds))
        return YMA13MainRebindInvalid;
    const struct segment_command_64 *linkedit = NULL, *text = NULL;
    const struct symtab_command *symtab = NULL;
    const struct dysymtab_command *dysymtab = NULL;
    const struct linkedit_data_command *chains = NULL;
    uint64_t cursor = commandsAddress;
    for (uint32_t i = 0; i < header->ncmds; ++i) {
        if (commandsEnd - cursor < sizeof(struct load_command))
            return YMA13MainRebindInvalid;
        const struct load_command *command = (const void *)(uintptr_t)cursor;
        if (command->cmdsize < sizeof(*command) || command->cmdsize % 8 ||
            command->cmdsize > commandsEnd - cursor) return YMA13MainRebindInvalid;
        if (command->cmd == LC_SEGMENT_64) {
            if (command->cmdsize < sizeof(struct segment_command_64))
                return YMA13MainRebindInvalid;
            const struct segment_command_64 *segment = (const void *)command;
            uint64_t ignored;
            if (segment->nsects != (command->cmdsize - sizeof(*segment)) /
                                    sizeof(struct section_64) ||
                (command->cmdsize - sizeof(*segment)) % sizeof(struct section_64) ||
                segment->filesize > segment->vmsize ||
                !YMA13MainAdd(segment->vmaddr, segment->vmsize, &ignored) ||
                !YMA13MainAdd(segment->fileoff, segment->filesize, &ignored))
                return YMA13MainRebindInvalid;
            if (YMA13MainName(segment->segname, "__LINKEDIT")) {
                if (linkedit) return YMA13MainRebindInvalid;
                linkedit = segment;
            } else if (YMA13MainName(segment->segname, "__TEXT")) {
                if (text) return YMA13MainRebindInvalid;
                text = segment;
            }
        } else if (command->cmd == LC_SYMTAB) {
            if (symtab || command->cmdsize != sizeof(*symtab))
                return YMA13MainRebindInvalid;
            symtab = (const void *)command;
        } else if (command->cmd == LC_DYSYMTAB) {
            if (dysymtab || command->cmdsize != sizeof(*dysymtab))
                return YMA13MainRebindInvalid;
            dysymtab = (const void *)command;
        } else if (command->cmd == LC_DYLD_CHAINED_FIXUPS) {
            if (chains || command->cmdsize != sizeof(*chains))
                return YMA13MainRebindInvalid;
            chains = (const void *)command;
        }
        cursor += command->cmdsize;
    }
    uint64_t textAddress;
    if (cursor != commandsEnd || !text || !linkedit || !symtab || !dysymtab ||
        !chains || text->fileoff ||
        !YMA13MainSlide(text->vmaddr, slide, &textAddress) ||
        textAddress != (uintptr_t)header) return YMA13MainRebindUnsupported;
    uint64_t symbolAddress, stringAddress, indirectAddress, ignored;
    if (!YMA13MainTable(linkedit, slide, symtab->symoff,
            (uint64_t)symtab->nsyms * sizeof(struct nlist_64), &symbolAddress) ||
        !YMA13MainTable(linkedit, slide, symtab->stroff, symtab->strsize, &stringAddress) ||
        !YMA13MainTable(linkedit, slide, dysymtab->indirectsymoff,
            (uint64_t)dysymtab->nindirectsyms * sizeof(uint32_t), &indirectAddress) ||
        !YMA13MainTable(linkedit, slide, chains->dataoff, chains->datasize, &ignored))
        return YMA13MainRebindInvalid;
    const struct nlist_64 *symbols = (const void *)(uintptr_t)symbolAddress;
    const char *strings = (const void *)(uintptr_t)stringAddress;
    const uint32_t *indirect = (const void *)(uintptr_t)indirectAddress;
    YMA13MainSlot slots[YMA13MainMaxSlots];
    YMA13MainPage pages[YMA13MainMaxSlots];
    size_t slotCount = 0, pageCount = 0;
    bool found[YMA13MainMaxBindings] = { false };
    vm_size_t pageSize = (vm_size_t)vm_page_size;
    if (pageSize < sizeof(uintptr_t) || (pageSize & (pageSize - 1)))
        return YMA13MainRebindInvalid;
    cursor = commandsAddress;
    for (uint32_t i = 0; i < header->ncmds; ++i) {
        const struct load_command *command = (const void *)(uintptr_t)cursor;
        cursor += command->cmdsize;
        if (command->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *segment = (const void *)command;
        if (!YMA13MainName(segment->segname, "__DATA_CONST") &&
            !YMA13MainName(segment->segname, "__DATA")) continue;
        const struct section_64 *sections = (const void *)(segment + 1);
        for (uint32_t s = 0; s < segment->nsects; ++s) {
            const struct section_64 *section = &sections[s];
            if (!YMA13MainName(section->sectname, "__got") ||
                (section->flags & SECTION_TYPE) != S_NON_LAZY_SYMBOL_POINTERS) continue;
            uint64_t sectionAddress, sectionEnd, segmentEnd, fileEnd;
            uint64_t entries = section->size / sizeof(uintptr_t);
            if (memcmp(section->segname, segment->segname, 16) ||
                section->addr % sizeof(uintptr_t) || section->size % sizeof(uintptr_t) ||
                section->addr < segment->vmaddr || section->offset < segment->fileoff ||
                section->addr - segment->vmaddr != section->offset - segment->fileoff ||
                !YMA13MainAdd(section->addr, section->size, &sectionEnd) ||
                !YMA13MainAdd(segment->vmaddr, segment->vmsize, &segmentEnd) ||
                sectionEnd > segmentEnd ||
                !YMA13MainAdd(section->offset, section->size, &fileEnd) ||
                fileEnd > segment->fileoff + segment->filesize ||
                section->reserved1 > dysymtab->nindirectsyms ||
                entries > dysymtab->nindirectsyms - section->reserved1 ||
                !YMA13MainSlide(section->addr, slide, &sectionAddress) ||
                !YMA13MainReadable(sectionAddress, section->size))
                return YMA13MainRebindInvalid;
            for (uint64_t j = 0; j < entries; ++j) {
                uint32_t index = indirect[section->reserved1 + j];
                if (index & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
                if (index >= symtab->nsyms) return YMA13MainRebindInvalid;
                const struct nlist_64 *symbol = &symbols[index];
                if ((symbol->n_type & N_STAB) ||
                    (symbol->n_type & N_TYPE) != N_UNDF || !(symbol->n_type & N_EXT))
                    continue;
                if (symbol->n_un.n_strx >= symtab->strsize) return YMA13MainRebindInvalid;
                const char *name = strings + symbol->n_un.n_strx;
                if (!memchr(name, 0, symtab->strsize - symbol->n_un.n_strx))
                    return YMA13MainRebindInvalid;
                if (name[0] != '_') continue;
                for (size_t b = 0; b < bindingCount; ++b) {
                    if (strcmp(name + 1, bindings[b].name)) continue;
                    if (slotCount == YMA13MainMaxSlots) return YMA13MainRebindUnsupported;
                    uintptr_t *address = (uintptr_t *)(uintptr_t)(sectionAddress +
                                                           j * sizeof(uintptr_t));
                    uintptr_t original = __atomic_load_n(address, __ATOMIC_ACQUIRE);
                    if (original != (uintptr_t)bindings[b].original)
                        return YMA13MainRebindConflict;
                    vm_address_t pageAddress = (uintptr_t)address & ~(pageSize - 1);
                    size_t p = 0;
                    while (p < pageCount && pages[p].address != pageAddress) ++p;
                    if (p == pageCount) {
                        vm_address_t region; vm_size_t size; vm_prot_t protection;
                        uint64_t regionEnd, pageEnd;
                        if (!YMA13MainRegion(pageAddress, &region, &size, &protection) ||
                            !YMA13MainAdd(region, size, &regionEnd) ||
                            !YMA13MainAdd(pageAddress, pageSize, &pageEnd) || pageEnd > regionEnd ||
                            !(protection & VM_PROT_READ) || (protection & VM_PROT_EXECUTE))
                            return YMA13MainRebindProtection;
                        pages[pageCount++] = (YMA13MainPage){pageAddress, protection,
                            (protection & VM_PROT_WRITE) != 0};
                    }
                    slots[slotCount++] = (YMA13MainSlot){address, original,
                        (uintptr_t)bindings[b].replacement, p};
                    found[b] = true;
                }
            }
        }
    }
    for (size_t i = 0; i < bindingCount; ++i)
        if (bindings[i].required && !found[i]) return YMA13MainRebindMissing;
    if (!slotCount) return YMA13MainRebindMissing;
    for (size_t i = 0; i < pageCount; ++i) {
        if (!YMA13MainWritable(&pages[i], pageSize)) {
            return YMA13MainRestorePages(pages, pageCount, pageSize) ?
                YMA13MainRebindProtection : YMA13MainRebindRollbackFailed;
        }
    }
    for (size_t i = 0; i < slotCount; ++i) {
        uintptr_t expected = slots[i].original;
        if (!__atomic_compare_exchange_n(slots[i].address, &expected, slots[i].replacement,
                false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            return YMA13MainRollback(slots, i, pages, pageCount, pageSize) ?
                YMA13MainRebindConflict : YMA13MainRebindRollbackFailed;
        }
    }
    if (!YMA13MainRestorePages(pages, pageCount, pageSize)) {
        return YMA13MainRollback(slots, slotCount, pages, pageCount, pageSize) ?
            YMA13MainRebindProtection : YMA13MainRebindRollbackFailed;
    }
    return YMA13MainRebindOK;
#endif
}

#endif /* YM_A13_MAIN_REBINDER_H */
