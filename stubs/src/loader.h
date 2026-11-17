/*
 * loader.h — shared types and inline helpers for the PE/dotnet shellcode stubs.
 *
 * All code is position-independent: no global variables, no CRT, no imports.
 * Everything is resolved at runtime via the PEB or passed in through the
 * payload header that immediately follows the stub in memory.
 *
 * Payload layout (immediately after stub .text section end):
 *
 *   [ uint32  compressed   ]  1 = zlib, 0 = raw
 *   [ uint32  orig_size    ]  byte length of decompressed para block
 *   [ uint32  payload_len  ]  byte length of (compressed+XOR'd) data
 *   [ byte[]  payload      ]  the compressed+XOR'd para block
 *   [ uint32  key_len      ]  byte length of XOR key (0 = no garbling)
 *   [ byte[]  key          ]  XOR key bytes
 *
 * Para block layout (after degarble + decompress):
 *
 *   [ uint32  argv_len     ]  byte length of argv string (incl. NUL)
 *   [ byte[]  argv         ]  "basename.exe [params]\0"
 *   [ uint32  pe_len       ]  byte length of raw PE image
 *   [ byte[]  pe           ]  raw PE bytes
 */

#ifndef LOADER_H
#define LOADER_H

/* ── portable integer types (no stdint.h / CRT) ─────────────────────────── */
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed   int       i32;
typedef signed   long long i64;

#ifdef _WIN64
  typedef u64 uptr;
#else
  typedef u32 uptr;
#endif

/* ── Windows type stubs (no windows.h) ──────────────────────────────────── */
typedef void*  HANDLE;
typedef void*  LPVOID;
typedef u32    DWORD;
typedef u16    WORD;
typedef u8     BYTE;
typedef int    BOOL;

/* Calling convention — mingw defines this; for host-gcc checks we provide it */
#ifndef WINAPI
#  define WINAPI __attribute__((ms_abi))
#endif

#define NULL          ((void*)0)
#define TRUE          1
#define FALSE         0
#define INVALID_HANDLE_VALUE ((HANDLE)(uptr)-1)

/* ── PE constants ────────────────────────────────────────────────────────── */
#define IMAGE_DOS_SIGNATURE        0x5A4D
#define IMAGE_NT_SIGNATURE         0x00004550
#define IMAGE_FILE_MACHINE_I386    0x014C
#define IMAGE_FILE_MACHINE_AMD64   0x8664
#define IMAGE_FILE_DLL             0x2000
#define IMAGE_SCN_MEM_EXECUTE      0x20000000
#define IMAGE_SCN_MEM_READ         0x40000000
#define IMAGE_SCN_MEM_WRITE        0x80000000
#define IMAGE_SCN_CNT_UNINITIALIZED_DATA 0x00000080

#define IMAGE_DIRECTORY_ENTRY_EXPORT        0
#define IMAGE_DIRECTORY_ENTRY_IMPORT        1
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION     3
#define IMAGE_DIRECTORY_ENTRY_BASERELOC     5
#define IMAGE_DIRECTORY_ENTRY_TLS           9
#define IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR 14

#define IMAGE_ORDINAL_FLAG64  ((u64)0x8000000000000000ULL)
#define IMAGE_ORDINAL_FLAG32  ((u32)0x80000000)

#define MEM_COMMIT   0x1000
#define MEM_RESERVE  0x2000
#define MEM_RELEASE  0x8000
#define PAGE_EXECUTE           0x10
#define PAGE_EXECUTE_READ      0x20
#define PAGE_EXECUTE_READWRITE 0x40
#define PAGE_READWRITE         0x04
#define PAGE_READONLY          0x02

#define DLL_PROCESS_ATTACH 1

/* ── PE structures ───────────────────────────────────────────────────────── */
#pragma pack(push,1)

typedef struct {
    u16 e_magic;
    u8  e_pad[58];
    i32 e_lfanew;
} IMAGE_DOS_HEADER;

typedef struct {
    u32 VirtualAddress;
    u32 Size;
} IMAGE_DATA_DIRECTORY;

typedef struct {
    u16 Machine;
    u16 NumberOfSections;
    u32 TimeDateStamp;
    u32 PointerToSymbolTable;
    u32 NumberOfSymbols;
    u16 SizeOfOptionalHeader;
    u16 Characteristics;
} IMAGE_FILE_HEADER;

typedef struct {
    u16 Magic;
    u8  MajorLinkerVersion;
    u8  MinorLinkerVersion;
    u32 SizeOfCode;
    u32 SizeOfInitializedData;
    u32 SizeOfUninitializedData;
    u32 AddressOfEntryPoint;
    u32 BaseOfCode;
    u32 BaseOfData;         /* PE32 only */
    u32 ImageBase;
    u32 SectionAlignment;
    u32 FileAlignment;
    u16 MajorOperatingSystemVersion;
    u16 MinorOperatingSystemVersion;
    u16 MajorImageVersion;
    u16 MinorImageVersion;
    u16 MajorSubsystemVersion;
    u16 MinorSubsystemVersion;
    u32 Win32VersionValue;
    u32 SizeOfImage;
    u32 SizeOfHeaders;
    u32 CheckSum;
    u16 Subsystem;
    u16 DllCharacteristics;
    u32 SizeOfStackReserve;
    u32 SizeOfStackCommit;
    u32 SizeOfHeapReserve;
    u32 SizeOfHeapCommit;
    u32 LoaderFlags;
    u32 NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER32;

typedef struct {
    u16 Magic;
    u8  MajorLinkerVersion;
    u8  MinorLinkerVersion;
    u32 SizeOfCode;
    u32 SizeOfInitializedData;
    u32 SizeOfUninitializedData;
    u32 AddressOfEntryPoint;
    u32 BaseOfCode;
    u64 ImageBase;
    u32 SectionAlignment;
    u32 FileAlignment;
    u16 MajorOperatingSystemVersion;
    u16 MinorOperatingSystemVersion;
    u16 MajorImageVersion;
    u16 MinorImageVersion;
    u16 MajorSubsystemVersion;
    u16 MinorSubsystemVersion;
    u32 Win32VersionValue;
    u32 SizeOfImage;
    u32 SizeOfHeaders;
    u32 CheckSum;
    u16 Subsystem;
    u16 DllCharacteristics;
    u64 SizeOfStackReserve;
    u64 SizeOfStackCommit;
    u64 SizeOfHeapReserve;
    u64 SizeOfHeapCommit;
    u32 LoaderFlags;
    u32 NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64;

typedef struct {
    u32 Signature;
    IMAGE_FILE_HEADER    FileHeader;
    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} IMAGE_NT_HEADERS32;

typedef struct {
    u32 Signature;
    IMAGE_FILE_HEADER    FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64;

typedef struct {
    u8  Name[8];
    u32 VirtualSize;
    u32 VirtualAddress;
    u32 SizeOfRawData;
    u32 PointerToRawData;
    u32 PointerToRelocations;
    u32 PointerToLinenumbers;
    u16 NumberOfRelocations;
    u16 NumberOfLinenumbers;
    u32 Characteristics;
} IMAGE_SECTION_HEADER;

typedef struct {
    u32 Characteristics;
    u32 TimeDateStamp;
    u16 MajorVersion;
    u16 MinorVersion;
    u32 Name;
    u32 Base;
    u32 NumberOfFunctions;
    u32 NumberOfNames;
    u32 AddressOfFunctions;
    u32 AddressOfNames;
    u32 AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY;

typedef struct {
    u32 OriginalFirstThunk;
    u32 TimeDateStamp;
    u32 ForwarderChain;
    u32 Name;
    u32 FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR;

typedef struct {
    u16 Offset : 12;
    u16 Type   : 4;
} IMAGE_BASE_RELOCATION_ENTRY;

typedef struct {
    u32 VirtualAddress;
    u32 SizeOfBlock;
} IMAGE_BASE_RELOCATION;

typedef struct {
    u32 StartAddressOfRawData;
    u32 EndAddressOfRawData;
    u32 AddressOfIndex;
    u32 AddressOfCallBacks;
    u32 SizeOfZeroFill;
    u32 Characteristics;
} IMAGE_TLS_DIRECTORY32;

typedef struct {
    u64 StartAddressOfRawData;
    u64 EndAddressOfRawData;
    u64 AddressOfIndex;
    u64 AddressOfCallBacks;
    u32 SizeOfZeroFill;
    u32 Characteristics;
} IMAGE_TLS_DIRECTORY64;

/* x64 exception directory entry — needed for RtlAddFunctionTable */
typedef struct {
    u32 BeginAddress;
    u32 EndAddress;
    u32 UnwindInfoAddress;
} IMAGE_RUNTIME_FUNCTION_ENTRY, *PRUNTIME_FUNCTION;

#pragma pack(pop)

/* ── Payload header (immediately follows stub in memory) ─────────────────── */
typedef struct {
    u32 compressed;
    u32 orig_size;
    u32 payload_len;
    /* u8 payload[payload_len] follows */
    /* u32 key_len follows payload */
    /* u8 key[key_len] follows key_len */
} PAYLOAD_HEADER;

/* ── WinAPI function typedefs ────────────────────────────────────────────── */
typedef LPVOID (WINAPI *fnVirtualAlloc)   (LPVOID, uptr, DWORD, DWORD);
typedef BOOL   (WINAPI *fnVirtualFree)    (LPVOID, uptr, DWORD);
typedef BOOL   (WINAPI *fnVirtualProtect) (LPVOID, uptr, DWORD, DWORD*);
typedef HANDLE (WINAPI *fnGetProcessHeap) (void);
typedef LPVOID (WINAPI *fnHeapAlloc)      (HANDLE, DWORD, uptr);
typedef BOOL   (WINAPI *fnHeapFree)       (HANDLE, DWORD, LPVOID);
typedef HANDLE (WINAPI *fnLoadLibraryA)   (const char*);
typedef LPVOID (WINAPI *fnGetProcAddress) (HANDLE, const char*);
typedef void   (WINAPI *fnRtlZeroMemory) (LPVOID, uptr);
typedef u32    (WINAPI *fnRtlDecompressBuffer)(u16, u8*, u32, u8*, u32, u32*);
typedef BOOL   (WINAPI *fnRtlAddFunctionTable)(PRUNTIME_FUNCTION, DWORD, u64);

/* Entry-point typedefs */
typedef BOOL   (*DLL_ENTRY)  (HANDLE, DWORD, LPVOID);
typedef void   (*EXE_ENTRY)  (void);

/* ── PEB / LDR walking to resolve kernel32 exports ──────────────────────── */

/* fnv1a hash — used to match export names without strcmp */
static __attribute__((always_inline)) u32
hash_name(const char *s)
{
    u32 h = 0x811c9dc5u;
    while (*s) {
        h ^= (u8)*s++;
        h *= 0x01000193u;
    }
    return h;
}

/*
 * resolve_export — walk a module's export directory and return the address
 * of the function whose name hashes to `hash`.
 */
static __attribute__((always_inline)) void*
resolve_export(u8 *base, u32 hash)
{
    IMAGE_DOS_HEADER    *dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS64  *nt64 = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *expdir;

    /* works for both PE32 and PE32+: export dir is always at index 0 */
#ifdef _WIN64
    expdir = &nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
#else
    IMAGE_NT_HEADERS32 *nt32 = (IMAGE_NT_HEADERS32*)(base + dos->e_lfanew);
    expdir = &nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
#endif

    if (!expdir->VirtualAddress) return NULL;

    IMAGE_EXPORT_DIRECTORY *exp =
        (IMAGE_EXPORT_DIRECTORY*)(base + expdir->VirtualAddress);

    u32 *names   = (u32*)(base + exp->AddressOfNames);
    u16 *ords    = (u16*)(base + exp->AddressOfNameOrdinals);
    u32 *funcs   = (u32*)(base + exp->AddressOfFunctions);

    for (u32 i = 0; i < exp->NumberOfNames; i++) {
        const char *name = (const char*)(base + names[i]);
        if (hash_name(name) == hash) {
            return (void*)(base + funcs[ords[i]]);
        }
    }
    return NULL;
}

/*
 * PEB segment-register reads — use compiler intrinsics where available
 * (mingw / MSVC), otherwise fall back to inline asm for GCC.
 */
#if defined(__GNUC__) && !defined(_MSC_VER)
static __attribute__((always_inline)) u64 _read_gs64(u32 off) {
    u64 v;
    __asm__ __volatile__("movq %%gs:%1, %0" : "=r"(v) : "m"(*(u64*)((uptr)off)));
    return v;
}
static __attribute__((always_inline)) u32 _read_fs32(u32 off) {
    u32 v;
    __asm__ __volatile__("movl %%fs:%1, %0" : "=r"(v) : "m"(*(u32*)((uptr)off)));
    return v;
}
#  define __readgsqword(o) _read_gs64(o)
#  define __readfsdword(o) _read_fs32(o)
#endif

/*
 * get_kernel32 — walk PEB->Ldr to find kernel32's base address.
 * Works on both x86 and x64 without any imports.
 */
static __attribute__((always_inline)) u8*
get_kernel32(void)
{
#ifdef _WIN64
    /* GS:[0x60] = PEB; PEB+0x18 = Ldr; Ldr+0x20 = InMemoryOrderModuleList */
    u8 *peb = (u8*)(uptr)__readgsqword(0x60);
    u8 *ldr = *(u8**)(peb + 0x18);
    u8 *flink = *(u8**)(ldr + 0x20);  /* first entry */
    flink = *(u8**)flink;             /* skip ntdll */
    flink = *(u8**)flink;             /* kernel32 */
    return *(u8**)(flink + 0x20);     /* DllBase */
#else
    u8 *peb = (u8*)(uptr)__readfsdword(0x30);
    u8 *ldr = *(u8**)(peb + 0x0C);
    u8 *flink = *(u8**)(ldr + 0x14);
    flink = *(u8**)flink;
    flink = *(u8**)flink;
    return *(u8**)(flink + 0x10);
#endif
}

/*
 * get_ntdll — ntdll is always the second entry in InMemoryOrderModuleList
 * (first entry is the exe itself, second is ntdll, third is kernel32).
 * Used to resolve ntdll exports (RtlAddFunctionTable, etc.).
 */
static __attribute__((always_inline)) u8*
get_ntdll(void)
{
#ifdef _WIN64
    u8 *peb   = (u8*)(uptr)__readgsqword(0x60);
    u8 *ldr   = *(u8**)(peb + 0x18);
    u8 *flink = *(u8**)(ldr + 0x20);  /* exe */
    flink     = *(u8**)flink;         /* ntdll */
    return *(u8**)(flink + 0x20);     /* DllBase */
#else
    u8 *peb   = (u8*)(uptr)__readfsdword(0x30);
    u8 *ldr   = *(u8**)(peb + 0x0C);
    u8 *flink = *(u8**)(ldr + 0x14);  /* exe */
    flink     = *(u8**)flink;         /* ntdll */
    return *(u8**)(flink + 0x10);     /* DllBase */
#endif
}

/* Pre-computed FNV1a hashes for the exports we need */
#define HASH_VirtualAlloc         0xc8ac3c08u
#define HASH_VirtualFree          0x1c65c1b8u
#define HASH_VirtualProtect       0x844ff68du
#define HASH_GetProcessHeap       0xd50a3af2u
#define HASH_HeapAlloc            0xcba99515u
#define HASH_HeapFree             0x34c6e14du
#define HASH_LoadLibraryA         0x44b827d7u
#define HASH_GetProcAddress       0x1acb5674u
#define HASH_RtlAddFunctionTable  0x4f8a1c3eu

typedef struct {
    fnVirtualAlloc    VirtualAlloc;
    fnVirtualFree     VirtualFree;
    fnVirtualProtect  VirtualProtect;
    fnGetProcessHeap  GetProcessHeap;
    fnHeapAlloc       HeapAlloc;
    fnHeapFree        HeapFree;
    fnLoadLibraryA    LoadLibraryA;
    fnGetProcAddress  GetProcAddress;
} K32;

static __attribute__((always_inline)) void
resolve_k32(K32 *k)
{
    u8 *base = get_kernel32();
    k->VirtualAlloc   = (fnVirtualAlloc)   resolve_export(base, HASH_VirtualAlloc);
    k->VirtualFree    = (fnVirtualFree)    resolve_export(base, HASH_VirtualFree);
    k->VirtualProtect = (fnVirtualProtect) resolve_export(base, HASH_VirtualProtect);
    k->GetProcessHeap = (fnGetProcessHeap) resolve_export(base, HASH_GetProcessHeap);
    k->HeapAlloc      = (fnHeapAlloc)      resolve_export(base, HASH_HeapAlloc);
    k->HeapFree       = (fnHeapFree)       resolve_export(base, HASH_HeapFree);
    k->LoadLibraryA   = (fnLoadLibraryA)   resolve_export(base, HASH_LoadLibraryA);
    k->GetProcAddress = (fnGetProcAddress) resolve_export(base, HASH_GetProcAddress);
}

/* ── XOR degarble ────────────────────────────────────────────────────────── */
static __attribute__((always_inline)) void
xor_degarble(u8 *data, u32 len, const u8 *key, u32 key_len)
{
    if (!key_len) return;
    for (u32 i = 0; i < len; i++)
        data[i] ^= key[i % key_len];
}

/* ── Minimal zlib inflate (RFC 1950 / DEFLATE RFC 1951) ─────────────────── */
/*
 * We implement just enough zlib to decompress the best-compression stream
 * produced by Go's compress/zlib. This is a small but complete DEFLATE
 * decoder; it handles fixed and dynamic Huffman blocks and stored blocks.
 *
 * Input:  zlib-wrapped stream (2-byte header + deflate blocks + adler32)
 * Output: raw decompressed bytes into caller-supplied buffer
 * Returns: 0 on success, -1 on error
 */

#define ZLIB_MAX_BITS   15
#define ZLIB_MAX_CODES  288

typedef struct {
    const u8 *src;
    u32       src_len;
    u32       src_pos;
    u32       bit_buf;
    u32       bit_cnt;
    u8       *dst;
    u32       dst_len;
    u32       dst_pos;
} ZStream;

static u32 zs_read_bits(ZStream *z, u32 n)
{
    while (z->bit_cnt < n) {
        if (z->src_pos >= z->src_len) return 0;
        z->bit_buf |= (u32)z->src[z->src_pos++] << z->bit_cnt;
        z->bit_cnt += 8;
    }
    u32 v = z->bit_buf & ((1u << n) - 1u);
    z->bit_buf >>= n;
    z->bit_cnt  -= n;
    return v;
}

typedef struct {
    u16 counts[ZLIB_MAX_BITS + 1];
    u16 symbols[ZLIB_MAX_CODES];
    i32 maxsym;
} HuffTree;

static i32 build_huffman(HuffTree *t, const u8 *lengths, i32 n)
{
    u16 offsets[ZLIB_MAX_BITS + 1] = {0};
    for (i32 i = 0; i < ZLIB_MAX_BITS + 1; i++) t->counts[i] = 0;
    for (i32 i = 0; i < n; i++) if (lengths[i]) t->counts[lengths[i]]++;
    u16 off = 0;
    for (i32 i = 1; i <= ZLIB_MAX_BITS; i++) {
        offsets[i] = off;
        off += t->counts[i];
    }
    t->maxsym = n;
    for (i32 i = 0; i < n; i++)
        if (lengths[i])
            t->symbols[offsets[lengths[i]]++] = (u16)i;
    return 0;
}

static i32 huffman_decode(ZStream *z, const HuffTree *t)
{
    u32 code = 0, first = 0, idx = 0;
    for (i32 len = 1; len <= ZLIB_MAX_BITS; len++) {
        code |= zs_read_bits(z, 1);
        u32 cnt = t->counts[len];
        if (code - cnt < first) return t->symbols[idx + (code - first)];
        idx   += cnt;
        first  = (first + cnt) << 1;
        code <<= 1;
    }
    return -1;
}

static const u8  LEN_EXTRA[29]  = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const u16 LEN_BASE[29]   = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const u8  DIST_EXTRA[30] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
static const u16 DIST_BASE[30]  = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};

static i32 inflate_block(ZStream *z, const HuffTree *lt, const HuffTree *dt)
{
    while (1) {
        i32 sym = huffman_decode(z, lt);
        if (sym < 0) return -1;
        if (sym < 256) {
            if (z->dst_pos >= z->dst_len) return -1;
            z->dst[z->dst_pos++] = (u8)sym;
        } else if (sym == 256) {
            break;
        } else {
            sym -= 257;
            if (sym > 28) return -1;
            u32 length = LEN_BASE[sym] + zs_read_bits(z, LEN_EXTRA[sym]);
            i32 dsym = huffman_decode(z, dt);
            if (dsym < 0 || dsym > 29) return -1;
            u32 dist = DIST_BASE[dsym] + zs_read_bits(z, DIST_EXTRA[dsym]);
            if (dist > z->dst_pos) return -1;
            u32 from = z->dst_pos - dist;
            for (u32 i = 0; i < length; i++) {
                if (z->dst_pos >= z->dst_len) return -1;
                z->dst[z->dst_pos++] = z->dst[from++];
            }
        }
    }
    return 0;
}

static i32 zlib_decompress(const u8 *src, u32 src_len, u8 *dst, u32 dst_len)
{
    if (src_len < 2) return -1;
    /* skip 2-byte zlib header */
    ZStream z = { src + 2, src_len - 2, 0, 0, 0, dst, dst_len, 0 };

    /* fixed Huffman trees (RFC 1951 §3.2.6) */
    static u8 fixed_ll[288], fixed_dist[32];
    static i32 fixed_init = 0;
    if (!fixed_init) {
        i32 i;
        for (i=0;   i<144; i++) fixed_ll[i]=8;
        for (i=144; i<256; i++) fixed_ll[i]=9;
        for (i=256; i<280; i++) fixed_ll[i]=7;
        for (i=280; i<288; i++) fixed_ll[i]=8;
        for (i=0;   i<32;  i++) fixed_dist[i]=5;
        fixed_init = 1;
    }
    HuffTree fixed_lt, fixed_dt;
    build_huffman(&fixed_lt,   fixed_ll,   288);
    build_huffman(&fixed_dt,   fixed_dist, 32);

    while (1) {
        u32 bfinal = zs_read_bits(&z, 1);
        u32 btype  = zs_read_bits(&z, 2);

        if (btype == 0) {
            /* stored block */
            z.bit_buf = 0; z.bit_cnt = 0;
            if (z.src_pos + 4 > z.src_len) return -1;
            u32 len  = z.src[z.src_pos] | ((u32)z.src[z.src_pos+1] << 8);
            z.src_pos += 4;
            if (z.src_pos + len > z.src_len) return -1;
            if (z.dst_pos + len > z.dst_len) return -1;
            for (u32 i = 0; i < len; i++)
                z.dst[z.dst_pos++] = z.src[z.src_pos++];
        } else if (btype == 1) {
            if (inflate_block(&z, &fixed_lt, &fixed_dt) < 0) return -1;
        } else if (btype == 2) {
            u32 hlit  = zs_read_bits(&z, 5) + 257;
            u32 hdist = zs_read_bits(&z, 5) + 1;
            u32 hclen = zs_read_bits(&z, 4) + 4;
            static const u8 clen_order[19] =
                {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
            u8 clen_lens[19] = {0};
            for (u32 i = 0; i < hclen; i++)
                clen_lens[clen_order[i]] = (u8)zs_read_bits(&z, 3);
            HuffTree ct;
            build_huffman(&ct, clen_lens, 19);
            u8 lens[316] = {0};
            u32 total = hlit + hdist, i = 0;
            while (i < total) {
                i32 sym = huffman_decode(&z, &ct);
                if (sym < 0) return -1;
                if (sym < 16) {
                    lens[i++] = (u8)sym;
                } else if (sym == 16) {
                    u32 rep = zs_read_bits(&z,2)+3;
                    u8  prev = i ? lens[i-1] : 0;
                    while (rep--) lens[i++] = prev;
                } else if (sym == 17) {
                    u32 rep = zs_read_bits(&z,3)+3;
                    while (rep--) lens[i++] = 0;
                } else {
                    u32 rep = zs_read_bits(&z,7)+11;
                    while (rep--) lens[i++] = 0;
                }
            }
            HuffTree dlt, ddt;
            build_huffman(&dlt, lens,       hlit);
            build_huffman(&ddt, lens + hlit, hdist);
            if (inflate_block(&z, &dlt, &ddt) < 0) return -1;
        } else {
            return -1;
        }
        if (bfinal) break;
    }
    return 0;
}

/* ── mem helpers ─────────────────────────────────────────────────────────── */
static __attribute__((always_inline)) void
mem_copy(u8 *dst, const u8 *src, u32 n)
{
    for (u32 i = 0; i < n; i++) dst[i] = src[i];
}

static __attribute__((always_inline)) void
mem_zero(u8 *p, u32 n)
{
    for (u32 i = 0; i < n; i++) p[i] = 0;
}

static __attribute__((always_inline)) i32
str_equal(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

#endif /* LOADER_H */
