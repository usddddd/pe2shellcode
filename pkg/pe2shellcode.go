// Package pe2shellcode converts PE (Portable Executable) files into
// position-independent shellcode blobs, optionally compressing and
// XOR-obfuscating the payload.
//
// The output format is:
//
//	[ loader stub bytes ][ packed comp block ]
//
// where the comp block is:
//
//	[ bool compressed (4 bytes LE) ]
//	[ uint32 original para size    ]
//	[ length-prefixed payload      ]  (compressed+garbled para)
//	[ length-prefixed XOR key      ]
//
// and para is:
//
//	[ length-prefixed argv string  ]
//	[ length-prefixed raw PE bytes ]
package pe2shellcode

import (
	"compress/zlib"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/saferwall/pe"
)

// Options controls how the PE→shellcode conversion behaves.
type Options struct {
	// File is the path to the PE file to convert. Required.
	File string
	// Output is the path to write the shellcode to.
	// Leave empty to skip writing to disk (in-memory only).
	Output string
	// Garble enables XOR-obfuscation of the payload. Default: true.
	Garble bool
	// Compress enables zlib compression of the payload. Default: true.
	//
	// NOTE: the original Python tool used LZNT1. If your loader stub
	// expects LZNT1-compressed data, replace compressZlib with a call
	// to github.com/bi-zone/go-lznt1 or similar.
	Compress bool
	// Params are extra argv parameters passed to the PE at runtime.
	Params []string
	// BinDir is the directory containing the loader stubs:
	//   peload.x86.bin, peload.x64.bin, dotnet.x86.bin, dotnet.x64.bin,
	//   rdlload.x86.bin, rdlload.x64.bin
	// Defaults to "bin" relative to the working directory.
	BinDir string
	// Reflective selects the reflective DLL loader stub (rdlload.*.bin).
	// Use this when the input is a DLL and you want it to carry its own
	// loader so it can bootstrap itself from any raw-bytes injection.
	// Ignored when the input is a .NET assembly.
	Reflective bool
}

// Result holds the output of a successful conversion.
type Result struct {
	// Shellcode is the final blob: loader stub + packed payload.
	Shellcode []byte
	// Arch is "x64" or "x86".
	Arch string
	// IsDotNet is true when the input PE is a .NET assembly.
	IsDotNet bool
	// Compressed reports whether zlib compression was applied.
	Compressed bool
	// Garbled reports whether XOR obfuscation was applied.
	Garbled bool
	// Reflective reports whether the reflective DLL loader was used.
	Reflective bool
}

// Check if the PE file in question is a DLL
func isDLL(f *pe.File) bool {
	return f.NtHeader.FileHeader.Characteristics&0x2000 != 0 // IMAGE_FILE_DLL
}

// Convert turns a PE file into a shellcode blob according to opts.
// If opts.Output is set the shellcode is also written to that path.
func Convert(opts Options) (*Result, error) {
	if opts.File == "" {
		return nil, fmt.Errorf("opts.File is required")
	}
	if opts.BinDir == "" {
		opts.BinDir = "bin"
	}

	// --- parse PE ---
	peFile, err := pe.New(opts.File, &pe.Options{})
	if err != nil {
		return nil, fmt.Errorf("open PE: %w", err)
	}
	if err := peFile.Parse(); err != nil {
		return nil, fmt.Errorf("parse PE: %w", err)
	}

	a := arch(peFile)
	isAsm := isAssembly(peFile)
	isDLL := isDLL(peFile)

	// --- read raw PE bytes ---
	fileBytes, err := os.ReadFile(opts.File)
	if err != nil {
		return nil, fmt.Errorf("read PE file: %w", err)
	}

	// --- generate XOR key ---
	key, err := genKey(opts.Garble)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	// --- build para: argv string + raw PE bytes ---
	para := &pack{}
	para.strs(buildArgv(opts.File, opts.Params))
	para.byts(fileBytes)
	paraBytes := para.build()

	// --- compress + garble ---
	buff := make([]byte, len(paraBytes))
	copy(buff, paraBytes)
	if opts.Compress {
		buff, err = compressZlib(buff)
		if err != nil {
			return nil, fmt.Errorf("compress: %w", err)
		}
	}
	buff = xorGarble(buff, key)

	// --- build comp block ---
	comp := &pack{}
	comp.boolean(opts.Compress)
	comp.long(uint32(len(paraBytes)))
	comp.byts(buff)
	comp.byts(key)

	// --- prepend loader stub ---
	loaderBytes, err := loadBoot(opts.BinDir, a, isAsm, opts.Reflective || isDLL)
	if err != nil {
		return nil, fmt.Errorf("load boot stub: %w", err)
	}

	data := &pack{}
	data.join(loaderBytes)
	data.byts(comp.build())
	shellcode := data.build()

	// --- optionally write to disk ---
	if opts.Output != "" {
		if err := os.WriteFile(opts.Output, shellcode, 0o644); err != nil {
			return nil, fmt.Errorf("write output: %w", err)
		}
	}

	return &Result{
		Shellcode:  shellcode,
		Arch:       a,
		IsDotNet:   isAsm,
		Compressed: opts.Compress,
		Garbled:    opts.Garble,
		Reflective: opts.Reflective && !isAsm,
	}, nil
}

// ---------------------------------------------------------------------------
// PE helpers
// ---------------------------------------------------------------------------

// arch returns "x64" or "x86" based on the PE machine type field.
func arch(f *pe.File) string {
	if f.NtHeader.FileHeader.Machine == 0x8664 {
		return "x64"
	}
	return "x86"
}

// isAssembly returns true when the PE's COM descriptor data directory
// (index 14) is populated, indicating a .NET assembly.
func isAssembly(f *pe.File) bool {
	switch oh := f.NtHeader.OptionalHeader.(type) {
	case pe.ImageOptionalHeader32:
		if len(oh.DataDirectory) >= 15 {
			return oh.DataDirectory[14].VirtualAddress != 0 &&
				oh.DataDirectory[14].Size != 0
		}
	case pe.ImageOptionalHeader64:
		if len(oh.DataDirectory) >= 15 {
			return oh.DataDirectory[14].VirtualAddress != 0 &&
				oh.DataDirectory[14].Size != 0
		}
	}
	return false
}

// loadBoot reads the appropriate loader stub binary from binDir.
// Precedence: .NET assembly → dotnet stub; reflective DLL → rdlload stub;
// otherwise → standard peload stub.
func loadBoot(binDir, a string, isAsm, reflective bool) ([]byte, error) {
	var name string
	switch {
	case isAsm:
		name = fmt.Sprintf("dotnet.%s.bin", a)
	case reflective:
		name = fmt.Sprintf("rdlload.%s.bin", a)
	default:
		name = fmt.Sprintf("peload.%s.bin", a)
	}
	path := filepath.Join(binDir, name)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

// buildArgv constructs the runtime argv string: "<basename> [params]\x00"
func buildArgv(filename string, params []string) string {
	base := filepath.Base(filename)
	if len(params) > 0 {
		return base + " " + strings.Join(params, " ") + "\x00"
	}
	return base + " \x00"
}

// ---------------------------------------------------------------------------
// Crypto / compression helpers
// ---------------------------------------------------------------------------

// genKey returns a cryptographically random key of length in [256, 2048),
// or an empty slice when garbling is disabled.
func genKey(garble bool) ([]byte, error) {
	if !garble {
		return []byte{}, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(2048-256))
	if err != nil {
		return nil, err
	}
	size := int(n.Int64()) + 256
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// xorGarble XOR-encrypts data with a repeating key.
// Returns data unchanged when key is empty.
func xorGarble(data, key []byte) []byte {
	if len(key) == 0 {
		return data
	}
	out := make([]byte, len(data))
	size := len(key)
	for i, b := range data {
		out[i] = b ^ key[i%size]
	}
	return out
}

type byteWriter struct {
	buf []byte
}

func (bw *byteWriter) Write(p []byte) (int, error) {
	bw.buf = append(bw.buf, p...)
	return len(p), nil
}

func compressZlib(data []byte) ([]byte, error) {
	bw := &byteWriter{}
	w, err := zlib.NewWriterLevel(bw, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return bw.buf, nil
}

// ---------------------------------------------------------------------------
// pack — little-endian binary buffer builder (mirrors Python's Pack class)
// ---------------------------------------------------------------------------

type pack struct {
	data []byte
}

func (p *pack) long(value uint32) {
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, value)
	p.data = append(p.data, buf...)
}

func (p *pack) boolean(value bool) {
	if value {
		p.long(1)
	} else {
		p.long(0)
	}
}

// byts writes a length-prefixed byte slice (uint32 LE length + bytes).
func (p *pack) byts(value []byte) {
	p.long(uint32(len(value)))
	p.data = append(p.data, value...)
}

// strs writes a length-prefixed UTF-8 string (uint32 LE length + bytes).
func (p *pack) strs(value string) {
	encoded := []byte(value)
	p.long(uint32(len(encoded)))
	p.data = append(p.data, encoded...)
}

// join appends raw bytes with no length prefix.
func (p *pack) join(value []byte) {
	p.data = append(p.data, value...)
}

func (p *pack) build() []byte {
	return p.data
}
