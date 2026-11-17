package pe2shellcode

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// ---------------------------------------------------------------------------
// pack tests
// ---------------------------------------------------------------------------

func TestPackLong(t *testing.T) {
	p := &pack{}
	p.long(0xDEADBEEF)
	got := p.build()
	want := []byte{0xEF, 0xBE, 0xAD, 0xDE}
	if !bytes.Equal(got, want) {
		t.Errorf("long: got %x, want %x", got, want)
	}
}

func TestPackBoolean(t *testing.T) {
	p := &pack{}
	p.boolean(true)
	p.boolean(false)
	got := p.build()

	trueVal := binary.LittleEndian.Uint32(got[0:4])
	falseVal := binary.LittleEndian.Uint32(got[4:8])

	if trueVal != 1 {
		t.Errorf("boolean(true): got %d, want 1", trueVal)
	}
	if falseVal != 0 {
		t.Errorf("boolean(false): got %d, want 0", falseVal)
	}
}

func TestPackByts(t *testing.T) {
	p := &pack{}
	payload := []byte{0xAA, 0xBB, 0xCC}
	p.byts(payload)
	got := p.build()

	// First 4 bytes = length (3), then the bytes
	length := binary.LittleEndian.Uint32(got[0:4])
	if length != 3 {
		t.Errorf("byts length prefix: got %d, want 3", length)
	}
	if !bytes.Equal(got[4:], payload) {
		t.Errorf("byts data: got %x, want %x", got[4:], payload)
	}
}

func TestPackStrs(t *testing.T) {
	p := &pack{}
	p.strs("hello")
	got := p.build()

	length := binary.LittleEndian.Uint32(got[0:4])
	if length != 5 {
		t.Errorf("strs length prefix: got %d, want 5", length)
	}
	if string(got[4:]) != "hello" {
		t.Errorf("strs data: got %q, want %q", got[4:], "hello")
	}
}

func TestPackJoin(t *testing.T) {
	p := &pack{}
	p.join([]byte{0x01, 0x02})
	p.join([]byte{0x03, 0x04})
	got := p.build()
	want := []byte{0x01, 0x02, 0x03, 0x04}
	if !bytes.Equal(got, want) {
		t.Errorf("join: got %x, want %x", got, want)
	}
}

func TestPackEmptyByts(t *testing.T) {
	p := &pack{}
	p.byts([]byte{})
	got := p.build()
	if len(got) != 4 {
		t.Errorf("empty byts: expected 4-byte length prefix only, got %d bytes", len(got))
	}
	length := binary.LittleEndian.Uint32(got[0:4])
	if length != 0 {
		t.Errorf("empty byts length: got %d, want 0", length)
	}
}

// ---------------------------------------------------------------------------
// xorGarble tests
// ---------------------------------------------------------------------------

func TestXorGarbleRoundtrip(t *testing.T) {
	data := []byte("hello, world! this is test data.")
	key := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x42}

	garbled := xorGarble(data, key)
	if bytes.Equal(garbled, data) {
		t.Error("garbled output should differ from input")
	}

	recovered := xorGarble(garbled, key)
	if !bytes.Equal(recovered, data) {
		t.Errorf("XOR roundtrip failed: got %x, want %x", recovered, data)
	}
}

func TestXorGarbleEmptyKey(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03}
	got := xorGarble(data, []byte{})
	if !bytes.Equal(got, data) {
		t.Error("empty key should return data unchanged")
	}
}

func TestXorGarbleKeyLongerThanData(t *testing.T) {
	data := []byte{0xFF}
	key := []byte{0x0F, 0xF0, 0xAA, 0xBB}
	got := xorGarble(data, key)
	want := []byte{0xFF ^ 0x0F}
	if !bytes.Equal(got, want) {
		t.Errorf("long key: got %x, want %x", got, want)
	}
}

// ---------------------------------------------------------------------------
// compressZlib tests
// ---------------------------------------------------------------------------

func TestCompressZlibProducesOutput(t *testing.T) {
	data := bytes.Repeat([]byte("AAAA"), 100)
	compressed, err := compressZlib(data)
	if err != nil {
		t.Fatalf("compressZlib error: %v", err)
	}
	if len(compressed) == 0 {
		t.Error("compressed output is empty")
	}
	// Repetitive data should compress well
	if len(compressed) >= len(data) {
		t.Errorf("expected compression: compressed=%d original=%d", len(compressed), len(data))
	}
}

func TestCompressZlibEmptyInput(t *testing.T) {
	_, err := compressZlib([]byte{})
	if err != nil {
		t.Fatalf("compressZlib on empty input: %v", err)
	}
}

// ---------------------------------------------------------------------------
// genKey tests
// ---------------------------------------------------------------------------

func TestGenKeyDisabled(t *testing.T) {
	key, err := genKey(false)
	if err != nil {
		t.Fatalf("genKey(false): %v", err)
	}
	if len(key) != 0 {
		t.Errorf("expected empty key when garble=false, got len=%d", len(key))
	}
}

func TestGenKeyLength(t *testing.T) {
	for i := 0; i < 10; i++ {
		key, err := genKey(true)
		if err != nil {
			t.Fatalf("genKey(true): %v", err)
		}
		if len(key) < 256 || len(key) >= 2048 {
			t.Errorf("key length %d out of expected range [256, 2048)", len(key))
		}
	}
}

func TestGenKeyUniqueness(t *testing.T) {
	k1, _ := genKey(true)
	k2, _ := genKey(true)
	if bytes.Equal(k1, k2) {
		t.Error("two generated keys should not be equal (astronomically unlikely)")
	}
}

// ---------------------------------------------------------------------------
// buildArgv tests
// ---------------------------------------------------------------------------

func TestBuildArgvNoParams(t *testing.T) {
	got := buildArgv("/some/path/payload.exe", nil)
	want := "payload.exe \x00"
	if got != want {
		t.Errorf("buildArgv no params: got %q, want %q", got, want)
	}
}

func TestBuildArgvWithParams(t *testing.T) {
	got := buildArgv("/some/path/payload.exe", []string{"--flag", "value"})
	want := "payload.exe --flag value\x00"
	if got != want {
		t.Errorf("buildArgv with params: got %q, want %q", got, want)
	}
}

func TestBuildArgvDeepPath(t *testing.T) {
	got := buildArgv("/usr/local/bin/runner.exe", []string{"-v"})
	want := "runner.exe -v\x00"
	if got != want {
		t.Errorf("buildArgv deep unix path: got %q, want %q", got, want)
	}
}

func TestBuildArgvMultipleParams(t *testing.T) {
	got := buildArgv("/path/to/app.exe", []string{"-a", "-b", "-c"})
	want := "app.exe -a -b -c\x00"
	if got != want {
		t.Errorf("buildArgv multiple params: got %q, want %q", got, want)
	}
}

// ---------------------------------------------------------------------------
// Convert integration test (requires a real PE + stub binaries)
// ---------------------------------------------------------------------------

// TestConvertMissingFile checks that Convert returns a clear error when
// the input PE does not exist.
func TestConvertMissingFile(t *testing.T) {
	_, err := Convert(Options{
		File:     "/nonexistent/path/fake.exe",
		Garble:   false,
		Compress: false,
		BinDir:   "testdata/bin",
	})
	if err == nil {
		t.Error("expected error for missing PE file, got nil")
	}
}

// TestConvertMissingBinDir checks that Convert returns a clear error when
// the loader stub directory doesn't exist.
func TestConvertMissingBinDir(t *testing.T) {
	// Build a minimal valid PE32 for testing
	peBytes := buildMinimalPE32()
	dir := t.TempDir()
	pePath := filepath.Join(dir, "test.exe")
	if err := os.WriteFile(pePath, peBytes, 0o644); err != nil {
		t.Fatalf("write test PE: %v", err)
	}

	_, err := Convert(Options{
		File:     pePath,
		Garble:   false,
		Compress: false,
		BinDir:   filepath.Join(dir, "nonexistent_bin"),
	})
	if err == nil {
		t.Error("expected error for missing bin dir, got nil")
	}
}

// TestConvertFullPipeline runs the full conversion with a minimal PE32
// and real stub files, verifying the output structure.
func TestConvertFullPipeline(t *testing.T) {
	dir := t.TempDir()

	// Write a minimal PE32 file
	peBytes := buildMinimalPE32()
	pePath := filepath.Join(dir, "test.exe")
	if err := os.WriteFile(pePath, peBytes, 0o644); err != nil {
		t.Fatalf("write test PE: %v", err)
	}

	// Write stub loader binaries
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	stubBytes := []byte("STUBSTUBSTUB") // placeholder loader
	for _, name := range []string{"peload.x86.bin", "peload.x64.bin", "dotnet.x86.bin", "dotnet.x64.bin"} {
		if err := os.WriteFile(filepath.Join(binDir, name), stubBytes, 0o644); err != nil {
			t.Fatalf("write stub %s: %v", name, err)
		}
	}

	t.Run("compress=false garble=false", func(t *testing.T) {
		result, err := Convert(Options{
			File:     pePath,
			Garble:   false,
			Compress: false,
			BinDir:   binDir,
			Params:   []string{"--test"},
		})
		if err != nil {
			t.Fatalf("Convert: %v", err)
		}
		if result.Arch != "x86" {
			t.Errorf("arch: got %q, want x86", result.Arch)
		}
		if result.IsDotNet {
			t.Error("minimal PE should not be detected as .NET")
		}
		if len(result.Shellcode) == 0 {
			t.Error("shellcode should not be empty")
		}
		// Output must start with the stub bytes
		if !bytes.HasPrefix(result.Shellcode, stubBytes) {
			t.Error("shellcode should begin with loader stub")
		}
	})

	t.Run("compress=true garble=true", func(t *testing.T) {
		result, err := Convert(Options{
			File:     pePath,
			Garble:   true,
			Compress: true,
			BinDir:   binDir,
		})
		if err != nil {
			t.Fatalf("Convert: %v", err)
		}
		if !result.Compressed {
			t.Error("Compressed should be true")
		}
		if !result.Garbled {
			t.Error("Garbled should be true")
		}
	})

	t.Run("output written to disk", func(t *testing.T) {
		outPath := filepath.Join(dir, "output.bin")
		result, err := Convert(Options{
			File:     pePath,
			Output:   outPath,
			Garble:   false,
			Compress: false,
			BinDir:   binDir,
		})
		if err != nil {
			t.Fatalf("Convert: %v", err)
		}
		written, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read output file: %v", err)
		}
		if !bytes.Equal(written, result.Shellcode) {
			t.Error("file on disk does not match returned shellcode")
		}
	})

	t.Run("empty output path skips disk write", func(t *testing.T) {
		result, err := Convert(Options{
			File:     pePath,
			Output:   "",
			Garble:   false,
			Compress: false,
			BinDir:   binDir,
		})
		if err != nil {
			t.Fatalf("Convert: %v", err)
		}
		if len(result.Shellcode) == 0 {
			t.Error("shellcode should not be empty even without output path")
		}
	})
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// buildMinimalPE32 returns a minimal but structurally valid PE32 binary
// (x86, non-.NET) sufficient for pefile to parse without error.
func buildMinimalPE32() []byte {
	var buf bytes.Buffer

	// DOS header (64 bytes): e_magic + padding + e_lfanew at offset 60
	dosHeader := make([]byte, 64)
	copy(dosHeader[0:2], []byte{0x4D, 0x5A}) // MZ
	binary.LittleEndian.PutUint32(dosHeader[60:], 64) // e_lfanew = 0x40
	buf.Write(dosHeader)

	// PE signature
	buf.Write([]byte{0x50, 0x45, 0x00, 0x00}) // "PE\0\0"

	// COFF FileHeader (20 bytes)
	fileHeader := make([]byte, 20)
	binary.LittleEndian.PutUint16(fileHeader[0:], 0x014C) // Machine: IMAGE_FILE_MACHINE_I386
	binary.LittleEndian.PutUint16(fileHeader[2:], 0)      // NumberOfSections
	binary.LittleEndian.PutUint32(fileHeader[4:], 0)      // TimeDateStamp
	binary.LittleEndian.PutUint32(fileHeader[8:], 0)      // PointerToSymbolTable
	binary.LittleEndian.PutUint32(fileHeader[12:], 0)     // NumberOfSymbols
	binary.LittleEndian.PutUint16(fileHeader[16:], 224)   // SizeOfOptionalHeader (PE32 optional header size)
	binary.LittleEndian.PutUint16(fileHeader[18:], 0x0002) // Characteristics: executable
	buf.Write(fileHeader)

	// Optional Header PE32 (224 bytes)
	optHeader := make([]byte, 224)
	binary.LittleEndian.PutUint16(optHeader[0:], 0x010B) // Magic: PE32
	optHeader[2] = 1                                     // MajorLinkerVersion
	optHeader[3] = 0                                     // MinorLinkerVersion
	// SizeOfCode, SizeOfInitializedData, etc. — all 0 is fine for parsing
	binary.LittleEndian.PutUint32(optHeader[16:], 0x1000) // AddressOfEntryPoint
	binary.LittleEndian.PutUint32(optHeader[28:], 0x400000) // ImageBase
	binary.LittleEndian.PutUint32(optHeader[32:], 0x1000) // SectionAlignment
	binary.LittleEndian.PutUint32(optHeader[36:], 0x200)  // FileAlignment
	binary.LittleEndian.PutUint16(optHeader[40:], 4)      // MajorOperatingSystemVersion
	binary.LittleEndian.PutUint32(optHeader[56:], 0x1000) // SizeOfImage
	binary.LittleEndian.PutUint32(optHeader[60:], 0x200)  // SizeOfHeaders
	binary.LittleEndian.PutUint16(optHeader[68:], 3)      // Subsystem: GUI
	// NumberOfRvaAndSizes = 16
	binary.LittleEndian.PutUint32(optHeader[92:], 16)
	// DataDirectory entries: 16 × 8 bytes = 128 bytes, all zero (no .NET)
	buf.Write(optHeader)

	return buf.Bytes()
}
