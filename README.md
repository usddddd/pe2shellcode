# pe2shellcode

Converts PE (Portable Executable) files into position-independent shellcode blobs.
Optionally compresses (zlib) and XOR-obfuscates the payload.

## Module layout

```
pe2shellcode/
├── pe2shellcode/        # importable library package
│   ├── pe2shellcode.go
│   └── pe2shellcode_test.go
├── cmd/pe2shellcode/    # CLI binary
│   └── main.go
├── bin/                 # loader stub binaries (you supply these)
│   ├── peload.x86.bin
│   ├── peload.x64.bin
│   ├── dotnet.x86.bin
│   └── dotnet.x64.bin
├── go.mod
└── README.md
```

## Prerequisites

- Go 1.21+
- Loader stub `.bin` files in `bin/` (or a custom `--bindir`)

> **Note on compression:** the original Python tool used LZNT1. This port uses
> zlib (Go stdlib). If your loader stub expects LZNT1-compressed data, replace
> `compressZlib` in `pe2shellcode.go` with a call to
> `github.com/bi-zone/go-lznt1` or similar.

## Setup

```bash
go mod tidy        # download saferwall/pe dependency
go build ./...     # verify everything compiles
go test ./...      # run all unit tests
```

## CLI usage

```bash
go run ./cmd/pe2shellcode \
    -f payload.exe \
    -o payload.bin \
    -g true \
    -c true \
    -b bin \
    -p --some-arg value
```

Or build first:

```bash
go build -o pe2shellcode ./cmd/pe2shellcode
./pe2shellcode -f payload.exe -o payload.bin
```

## Library usage

```go
import "github.com/adamfowl/pe2shellcode/pe2shellcode"

result, err := pe2shellcode.Convert(pe2shellcode.Options{
    File:     "/path/to/payload.exe",
    Garble:   true,
    Compress: true,
    BinDir:   "bin",
    Params:   []string{"--flag", "value"},
    // Output: "",  // leave empty for in-memory only
})
if err != nil {
    log.Fatal(err)
}
// result.Shellcode []byte  — ready to use
// result.Arch      string  — "x86" or "x64"
// result.IsDotNet  bool
```

## Running tests

```bash
go test ./pe2shellcode/... -v
```

The tests cover:
- `pack` buffer builder (long, bool, byts, strs, join)
- XOR garble roundtrip and edge cases
- zlib compression
- Key generation (length bounds, uniqueness)
- `buildArgv` formatting
- `Convert` error handling (missing file, missing bin dir)
- Full pipeline with a synthesised minimal PE32 + placeholder stubs


### Building stubs 
# 1. Install mingw-w64
sudo apt-get install gcc-mingw-w64   # Ubuntu/Debian

# 2. Build the .bin files
go generate ./stubs/...
# or directly:
bash stubs/build.sh

# 3. The Go packer will now find them automatically
go run ./cmd/pe2shellcode -f target.exe -b bin/ -o out.bin
