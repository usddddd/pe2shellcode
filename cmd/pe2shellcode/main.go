// Command pe2shellcode converts a PE (Portable Executable) file into a
// position-independent shellcode blob.
//
// Usage:
//
//	pe2shellcode -f <input.exe> -o <output.bin> [options]
//
// Flags:
//
//	-f, --file        Path to the PE file to convert (required)
//	-o, --output      Path for the output shellcode file (required)
//	-g, --garble      Enable XOR obfuscation: true|false (default: true)
//	-c, --compress    Enable zlib compression:  true|false (default: true)
//	-b, --bindir      Directory containing loader stubs (default: bin)
//	-r, --reflective  Use reflective DLL loader stub (DLLs only)
//	-p, --parameter   Remaining args passed as runtime parameters to the PE
package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/usddddd/pe2shellcode/pe2shellcode"
)

func main() {
	args := os.Args[1:]

	var (
		fileFlag      string
		outputFlag    string
		garbleFlag    = "true"
		compressFlag  = "true"
		binDir        = "bin"
		reflective    bool
		params        []string
	)

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-f", "--file":
			i++
			if i >= len(args) {
				fatal("flag %s requires an argument", args[i-1])
			}
			fileFlag = args[i]
		case "-o", "--output":
			i++
			if i >= len(args) {
				fatal("flag %s requires an argument", args[i-1])
			}
			outputFlag = args[i]
		case "-g", "--garble":
			i++
			if i >= len(args) {
				fatal("flag %s requires an argument", args[i-1])
			}
			garbleFlag = args[i]
		case "-c", "--compress":
			i++
			if i >= len(args) {
				fatal("flag %s requires an argument", args[i-1])
			}
			compressFlag = args[i]
		case "-b", "--bindir":
			i++
			if i >= len(args) {
				fatal("flag %s requires an argument", args[i-1])
			}
			binDir = args[i]
		case "-r", "--reflective":
			reflective = true
		case "-p", "--parameter":
			params = args[i+1:]
			i = len(args) // consume remainder
		case "-h", "--help":
			usage()
			os.Exit(0)
		default:
			fatal("unknown flag: %s", args[i])
		}
	}

	if fileFlag == "" || outputFlag == "" {
		usage()
		os.Exit(1)
	}

	start := time.Now()

	result, err := pe2shellcode.Convert(pe2shellcode.Options{
		File:       fileFlag,
		Output:     outputFlag,
		Garble:     strings.ToLower(garbleFlag) == "true",
		Compress:   strings.ToLower(compressFlag) == "true",
		Params:     params,
		BinDir:     binDir,
		Reflective: reflective,
	})
	if err != nil {
		fatal("%v", err)
	}

	fmt.Printf("[+] file:      %s\n", fileFlag)
	fmt.Printf("[+] output:    %s\n", outputFlag)
	fmt.Printf("[+] arch:      %s\n", result.Arch)
	fmt.Printf("[+] dotnet:    %v\n", result.IsDotNet)
	fmt.Printf("[+] reflective:%v\n", result.Reflective)
	fmt.Printf("[+] compress:  %v\n", result.Compressed)
	fmt.Printf("[+] garble:    %v\n", result.Garbled)
	fmt.Printf("[+] size:      %d bytes\n", len(result.Shellcode))
	fmt.Printf("[+] time:      %ds\n", int(time.Since(start).Seconds()))
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[-] error: "+format+"\n", args...)
	os.Exit(1)
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage: pe2shellcode -f <input.exe> -o <output.bin> [options]

Options:
  -f, --file       Path to the PE file to convert (required)
  -o, --output     Path for the output shellcode file (required)
  -g, --garble     XOR-obfuscate the payload: true|false (default: true)
  -c, --compress   zlib-compress the payload:  true|false (default: true)
  -b, --bindir      Directory containing loader stub .bin files (default: bin)
  -r, --reflective  Use reflective DLL loader (DLLs only, ignored for .NET)
  -p, --parameter   All remaining arguments are passed as PE runtime params
  -h, --help        Show this help

Loader stubs expected in --bindir:
  peload.x86.bin    peload.x64.bin
  dotnet.x86.bin    dotnet.x64.bin
  rdlload.x86.bin   rdlload.x64.bin   (required only with -r)
`)
}
