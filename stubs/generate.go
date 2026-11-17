//go:build ignore

// Package stubs holds the go:generate directive that builds the loader stubs.
//
// Run from the repository root:
//
//	go generate ./stubs/...
//
// or directly:
//
//	go generate github.com/adamfowl/pe2shellcode/stubs
//
// Prerequisites: mingw-w64 (x86_64-w64-mingw32-gcc, i686-w64-mingw32-gcc).
// See stubs/build.sh for install instructions.

//go:generate bash build.sh

package stubs
