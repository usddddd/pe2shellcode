/*
 * peload.c — reflective PE loader stub (x86 and x64)
 *
 * Compiled to position-independent shellcode with no CRT and no imports.
 * The stub is prepended to the payload block produced by pe2shellcode's
 * packer; at runtime execution falls through from the stub entry point
 * into loader_main() which finds the payload immediately after the stub's
 * own .text section in memory.
 *
 * Build (see stubs/build.sh):
 *   x64: x86_64-w64-mingw32-gcc  -Os -nostdlib -fno-stack-protector \
 *            -fPIC -mno-sse -fno-asynchronous-unwind-tables            \
 *            -D_WIN64 -o peload.x64.o -c peload.c
 *   x86: i686-w64-mingw32-gcc    -Os -nostdlib -fno-stack-protector \
 *            -fPIC -fno-asynchronous-unwind-tables                      \
 *            -o peload.x86.o -c peload.c
 */

#include "loader.h"

/* ── section protection from PE characteristics ──────────────────────────── */
static DWORD section_protect(u32 chars)
{
    int x = (chars & IMAGE_SCN_MEM_EXECUTE) != 0;
    int r = (chars & IMAGE_SCN_MEM_READ)    != 0;
    int w = (chars & IMAGE_SCN_MEM_WRITE)   != 0;

    if (x && w) return PAGE_EXECUTE_READWRITE;
    if (x && r) return PAGE_EXECUTE_READ;
    if (x)      return PAGE_EXECUTE_READ;
    if (w)      return PAGE_READWRITE;
    return PAGE_READONLY;
}

/* ── reflective PE loader ─────────────────────────────────────────────────── */
static void __attribute__((noinline))
load_pe(K32 *k, const u8 *pe_data, u32 pe_len)
{
    (void)pe_len;

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER*)pe_data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;

#ifdef _WIN64
    IMAGE_NT_HEADERS64 *nt =
        (IMAGE_NT_HEADERS64*)(pe_data + dos->e_lfanew);
    IMAGE_OPTIONAL_HEADER64 *opt = &nt->OptionalHeader;
    u64 image_base = opt->ImageBase;
    u32 image_size = opt->SizeOfImage;
    u32 ep_rva     = opt->AddressOfEntryPoint;
    IMAGE_DATA_DIRECTORY *reloc_dir =
        &opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    IMAGE_DATA_DIRECTORY *import_dir =
        &opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY *tls_dir =
        &opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    IMAGE_DATA_DIRECTORY *exc_dir =
        &opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    u32 is_dll = nt->FileHeader.Characteristics & IMAGE_FILE_DLL;
#else
    IMAGE_NT_HEADERS32 *nt =
        (IMAGE_NT_HEADERS32*)(pe_data + dos->e_lfanew);
    IMAGE_OPTIONAL_HEADER32 *opt = &nt->OptionalHeader;
    u32 image_base = opt->ImageBase;
    u32 image_size = opt->SizeOfImage;
    u32 ep_rva     = opt->AddressOfEntryPoint;
    IMAGE_DATA_DIRECTORY *reloc_dir =
        &opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    IMAGE_DATA_DIRECTORY *import_dir =
        &opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_DATA_DIRECTORY *tls_dir =
        &opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    u32 is_dll = nt->FileHeader.Characteristics & IMAGE_FILE_DLL;
#endif

    /* 1. Allocate memory for the image — try preferred base first */
    u8 *mem = (u8*)k->VirtualAlloc(
        (LPVOID)(uptr)image_base, image_size,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem)
        mem = (u8*)k->VirtualAlloc(
            NULL, image_size,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) return;

    /* 2. Copy headers */
    mem_copy(mem, pe_data, nt->OptionalHeader.SizeOfHeaders);

    /* 3. Copy sections */
    IMAGE_SECTION_HEADER *sec =
        (IMAGE_SECTION_HEADER*)((u8*)&nt->OptionalHeader
            + nt->FileHeader.SizeOfOptionalHeader);

    for (u16 i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        u8 *dest = mem + sec[i].VirtualAddress;
        if (sec[i].SizeOfRawData) {
            mem_copy(dest, pe_data + sec[i].PointerToRawData,
                     sec[i].SizeOfRawData);
        }
        /* zero BSS */
        if (sec[i].VirtualSize > sec[i].SizeOfRawData) {
            mem_zero(dest + sec[i].SizeOfRawData,
                     sec[i].VirtualSize - sec[i].SizeOfRawData);
        }
    }

    /* 4. Base relocations */
    uptr delta = (uptr)mem - (uptr)image_base;
    if (delta && reloc_dir->VirtualAddress) {
        IMAGE_BASE_RELOCATION *blk =
            (IMAGE_BASE_RELOCATION*)(mem + reloc_dir->VirtualAddress);
        u32 remaining = reloc_dir->Size;

        while (remaining > sizeof(IMAGE_BASE_RELOCATION)
               && blk->SizeOfBlock) {
            u32 count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION))
                        / sizeof(u16);
            IMAGE_BASE_RELOCATION_ENTRY *entries =
                (IMAGE_BASE_RELOCATION_ENTRY*)((u8*)blk
                    + sizeof(IMAGE_BASE_RELOCATION));

            for (u32 j = 0; j < count; j++) {
#ifdef _WIN64
                if (entries[j].Type == 10) { /* IMAGE_REL_BASED_DIR64 */
                    u64 *p = (u64*)(mem + blk->VirtualAddress
                                   + entries[j].Offset);
                    *p += delta;
                }
#else
                if (entries[j].Type == 3) { /* IMAGE_REL_BASED_HIGHLOW */
                    u32 *p = (u32*)(mem + blk->VirtualAddress
                                   + entries[j].Offset);
                    *p += (u32)delta;
                }
#endif
            }
            remaining -= blk->SizeOfBlock;
            blk = (IMAGE_BASE_RELOCATION*)((u8*)blk + blk->SizeOfBlock);
        }
    }

    /* 5. Import table */
    if (import_dir->VirtualAddress) {
        IMAGE_IMPORT_DESCRIPTOR *imp =
            (IMAGE_IMPORT_DESCRIPTOR*)(mem + import_dir->VirtualAddress);

        while (imp->Name) {
            const char *dll_name = (const char*)(mem + imp->Name);
            HANDLE dll = k->LoadLibraryA(dll_name);
            if (!dll) { imp++; continue; }

#ifdef _WIN64
            u64 *thunk_ref  = (u64*)(mem + (imp->OriginalFirstThunk
                                    ? imp->OriginalFirstThunk
                                    : imp->FirstThunk));
            u64 *func_ptr   = (u64*)(mem + imp->FirstThunk);

            while (*thunk_ref) {
                if (*thunk_ref & IMAGE_ORDINAL_FLAG64) {
                    *func_ptr = (u64)k->GetProcAddress(
                        dll, (const char*)(uptr)(*thunk_ref & 0xFFFF));
                } else {
                    const char *name =
                        (const char*)(mem + *thunk_ref + 2);
                    *func_ptr = (u64)k->GetProcAddress(dll, name);
                }
                thunk_ref++;
                func_ptr++;
            }
#else
            u32 *thunk_ref  = (u32*)(mem + (imp->OriginalFirstThunk
                                    ? imp->OriginalFirstThunk
                                    : imp->FirstThunk));
            u32 *func_ptr   = (u32*)(mem + imp->FirstThunk);

            while (*thunk_ref) {
                if (*thunk_ref & IMAGE_ORDINAL_FLAG32) {
                    *func_ptr = (u32)(uptr)k->GetProcAddress(
                        dll, (const char*)(uptr)(*thunk_ref & 0xFFFF));
                } else {
                    const char *name =
                        (const char*)(mem + *thunk_ref + 2);
                    *func_ptr = (u32)(uptr)k->GetProcAddress(dll, name);
                }
                thunk_ref++;
                func_ptr++;
            }
#endif
            imp++;
        }
    }

    /* 6. x64 SEH: register the exception handler table with ntdll so that
     *    __try/__except and C++ exceptions unwind correctly through the
     *    dynamically-loaded image.  x86 uses frame-based SEH stored on the
     *    stack and needs no registration step. */
#ifdef _WIN64
    if (exc_dir->VirtualAddress && exc_dir->Size) {
        fnRtlAddFunctionTable RtlAddFunctionTable =
            (fnRtlAddFunctionTable)resolve_export(
                get_ntdll(), HASH_RtlAddFunctionTable);
        if (RtlAddFunctionTable) {
            PRUNTIME_FUNCTION rf =
                (PRUNTIME_FUNCTION)(mem + exc_dir->VirtualAddress);
            DWORD count = exc_dir->Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
            RtlAddFunctionTable(rf, count, (u64)(uptr)mem);
        }
    }
#endif

    /* 7. TLS callbacks */
    if (tls_dir->VirtualAddress) {
#ifdef _WIN64
        IMAGE_TLS_DIRECTORY64 *tls =
            (IMAGE_TLS_DIRECTORY64*)(mem + tls_dir->VirtualAddress);
        u64 *cb = (u64*)(uptr)tls->AddressOfCallBacks;
#else
        IMAGE_TLS_DIRECTORY32 *tls =
            (IMAGE_TLS_DIRECTORY32*)(mem + tls_dir->VirtualAddress);
        u32 *cb = (u32*)(uptr)tls->AddressOfCallBacks;
#endif
        if (cb) {
            while (*cb) {
                ((DLL_ENTRY)(uptr)*cb)(
                    (HANDLE)mem, DLL_PROCESS_ATTACH, NULL);
                cb++;
            }
        }
    }

    /* 8. Apply per-section final protections */
    for (u16 i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD old, prot = section_protect(sec[i].Characteristics);
        k->VirtualProtect(mem + sec[i].VirtualAddress,
                          sec[i].VirtualSize, prot, &old);
    }

    /* 9. Jump to entry point */
    u8 *ep = mem + ep_rva;
    if (is_dll) {
        ((DLL_ENTRY)ep)((HANDLE)mem, DLL_PROCESS_ATTACH, NULL);
    } else {
        ((EXE_ENTRY)ep)();
    }
}

/* ── stub entry point ────────────────────────────────────────────────────── */
/*
 * loader_main is called (or fallen into) immediately when the shellcode
 * begins executing.  It uses a call/pop trick via the trampoline in
 * build.sh to get its own address, then reads the PAYLOAD_HEADER that
 * immediately follows the stub's .text bytes.
 *
 * We receive a pointer to the first byte after the stub via `self_end`.
 */
void __attribute__((section(".text.entry"), noinline))
loader_main(u8 *self_end)
{
    K32 k;
    resolve_k32(&k);

    /* ── parse payload header ── */
    u8   *p           = self_end;
    u32   compressed  = *(u32*)p; p += 4;
    u32   orig_size   = *(u32*)p; p += 4;
    u32   payload_len = *(u32*)p; p += 4;
    u8   *payload     = p;        p += payload_len;
    u32   key_len     = *(u32*)p; p += 4;
    u8   *key         = p;

    /* ── degarble (XOR) ── */
    xor_degarble(payload, payload_len, key, key_len);

    /* ── decompress ── */
    u8 *para;
    HANDLE heap = k.GetProcessHeap();
    if (compressed) {
        para = (u8*)k.HeapAlloc(heap, 0, orig_size);
        if (!para) return;
        if (zlib_decompress(payload, payload_len, para, orig_size) < 0) {
            k.HeapFree(heap, 0, para);
            return;
        }
    } else {
        para = payload;
    }

    /* ── parse para block ── */
    u8 *q         = para;
    u32 argv_len  = *(u32*)q; q += 4;
    /* argv string is at q; skip it */
    q            += argv_len;
    u32 pe_len    = *(u32*)q; q += 4;
    u8 *pe_data   = q;

    /* ── load PE ── */
    load_pe(&k, pe_data, pe_len);

    if (compressed)
        k.HeapFree(heap, 0, para);
}
