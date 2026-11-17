## Extension points

### A few places you’d most likely want to hook in:

* Different compression — swap compressZlib / the zlib_decompress in loader.h for another algorithm (LZ4, zstd, etc.)
* Different obfuscation — replace XOR with something stronger in both xorGarble and xor_degarble
* Process hollowing / injection — instead of VirtualAlloc in the stub, allocate in a remote process via NtAllocateVirtualMemory and patch from there
* Reflective DLL loading — add a reflective loader export so the DLL can bootstrap itself without the outer stub
* CLR version selection — dotnet.c currently hardcodes v4.0.30319; you could pass the target framework version in the para block
* Argument passing to .NET — Invoke_3 currently passes null for args; you could build a SAFEARRAY of BSTR from the argv block