# Third-party notices

Antardrishti's own code uses the [MIT license](LICENSE).

- [Capstone](https://github.com/capstone-engine/capstone): disassembly engine, BSD-style licensing; see the installed distribution's licenses.
- [LIEF](https://github.com/lief-project/LIEF): executable-format parsing, Apache-2.0; see the installed distribution's licenses.

Dependencies are installed separately by pip; their licenses apply.

## Bundled signatures and fixtures

`antardrishti/sigdata/musl-*.sig.gz` derive from musl libc function bytes. musl is MIT-licensed, Copyright © 2005–2020 Rich Felker, et al. See the [pack notice](antardrishti/sigdata/NOTICE.md), [bundled license](docs/licenses/musl-COPYRIGHT.txt) and [upstream COPYRIGHT](https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT). Matches are heuristic, not proof of exact source identity.

Proprietary runtime signature packs are not bundled. Build local packs only from libraries you are entitled to use; redistribute only when licenses permit.

Fixture sources are in `tests/fixtures/src/`. Test binaries include compiler/runtime code, including musl in static stress fixtures; those licenses continue to apply. Zig is an optional rebuild tool, not a runtime dependency.

The project was named Rexa during local development; the original copyright notice is retained in LICENSE. REA is a separate project referenced for comparison, not a dependency or affiliated product.
