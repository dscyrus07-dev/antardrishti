# Bundled signature packs

`musl-*.sig.gz` contain byte patterns of functions from musl libc, which is
distributed under the MIT license (Copyright © 2005-2020 Rich Felker, et al.).
They were generated with `antardrishti sigs build` from musl static libraries built by
`zig cc`.

Packs for proprietary runtimes (MSVC, UCRT) are not distributed with Antardrishti.
Build them locally from your own installed toolchains:

    antardrishti sigs build --auto
