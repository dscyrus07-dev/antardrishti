# A real fixture investigation

Captured on Windows, Python 3.11.9, Antardrishti 0.1.0, on 16 October 2026. Output below is from the included fixtures, not an accuracy benchmark. The fixture namespace retains its original Rexa name.

```text
$ antardrishti info tests/fixtures/sample32.exe
sample32.exe  [c5de1f8c2db9]
  format     PE EXE x86 (32-bit), 42,075 bytes
  sha256     c5de1f8c2db93abbee1c3f69adadf954354753ee898d3f4485a24cea6ae4e316
  entry      0x4012e0    main: 0x401516
  toolchain  GCC 6.3.0, MinGW (GCC for Windows)
  contents   95 functions, 52 imports, 0 exports, 400 strings
  hardening  1/9 checks enabled
  features   memory (7), dynamic_loading (4), runtime_crt (4), string_locale (4), synchronization (4), file (3), process_thread (2), diagnostics_debug (1)
  algorithms CRC-32 (IEEE 802.3)
```

```text
$ antardrishti trace tests/fixtures/sample32.exe crc=
1 function(s) tied to 'crc='

  _main (0x401516)
    evidence: string "crc=%08x class=%d sum=%d"
    reached:  _main
```

```text
$ antardrishti decompile tests/fixtures/sample32.exe _crc32_compute
_crc32_compute @ 0x401498

// _crc32_compute @ 0x401498  (cdecl, 5 blocks, 21 instructions)
int _crc32_compute(char *a1, int a2)
{
    int eax;
    int ebx;
    char *edx;

    if (a2 == 0) {
        eax = -1;
    } else {
        edx = a1;
        ebx = a1 + a2;
        eax = -1;
        do {
            eax = ((uint32_t)eax >> 8) ^ _crc_table[(uint8_t)(eax ^ *edx)];
            edx++;
        } while (edx != ebx);
    }
    return ~eax;
}
```

```text
$ antardrishti decompile tests/fixtures/sample_dotnet.exe Fnv1a
Rexa.Fixtures.Program::Fnv1a @ 0x6000009

// Rexa.Fixtures.Program::Fnv1a  (token 0x06000009, 29 IL instructions)
static uint Fnv1a(string text)
{
    uint loc0;
    int loc3;

    loc0 = 0x811c9dc5;
    for (loc3 = 0; loc3 < text.Length; loc3++) {
        loc0 = (loc0 ^ text[loc3]) * 0x1000193;
    }
    return loc0;
}
```

The CRC output illustrates heuristic type recovery: `ebx` is inferred as an integer despite carrying an address. Consult the instructions and warnings when reasoning about types.
