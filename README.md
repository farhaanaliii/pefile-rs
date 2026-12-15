<div align="center">

# pefile-rs

Rust (PyO3) reimplementation of Python pefile, drop-in compatible.

[![CI](https://github.com/farhaanaliii/pefile-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/farhaanaliii/pefile-rs/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

</div>

A Rust (PyO3) reimplementation of Python's [pefile](https://github.com/erocarrera/pefile), built to be a public-API compatible drop-in replacement. Same classes, attributes, methods, and error types, implemented in Rust and exposed to Python through PyO3.

Status: beta. First public version is `0.1.0-beta.1`, not stable yet.

## What it is

pefile parses Portable Executable (PE) files: DOS and COFF headers, the optional header, sections, imports, exports, resources, relocations, TLS, debug data, certificates, and the rest of what the format carries. This project reimplements that parser in Rust, so existing pefile code keeps working unchanged.

## Install

Not on PyPI yet. Prebuilt wheels arrive with the first GitHub release; until then, build from source. Requires Python 3.9 or newer, Rust (stable), and [maturin](https://github.com/PyO3/maturin).

```sh
git clone https://github.com/farhaanaliii/pefile-rs
cd pefile-rs
uv venv
source .venv/bin/activate
uv pip install maturin
maturin develop
```

That builds the extension in place and installs it into the virtualenv. For a wheel:

```sh
maturin build --release
uv pip install target/wheels/pefile_rs-*.whl
```

## Usage

```python
import pefile_rs as pefile

pe = pefile.PE("example.exe")

print(pe.FILE_HEADER.NumberOfSections)
print(pe.get_imphash())
print(pe.get_exphash())

for section in pe.sections:
    print(section.Name, hex(section.VirtualAddress), section.SizeOfRawData)

for entry in pe.DIRECTORY_ENTRY_IMPORT:
    print(entry.dll)
    for imp in entry.imports:
        print(" ", imp.name)
```

The module name is `pefile_rs`. Import it as `pefile` (shown above) and existing pefile code runs unchanged.

Other things that work the same as the original:

- `pe.dump_info()` and `pe.dump_dict()` for a full text dump
- `pe.write()` to write the file back out, including edited header fields and version-info strings
- `pe.get_memory_mapped_image()` and `pe.relocate_image()`
- `pe.get_data()`, `pe.get_offset_from_rva()`, `pe.get_rva_from_offset()`
- `pefile.PEFormatError` and the original error messages
- Lenient parsing of malformed files, same as the original

## Benchmarks

Speed is the reason this exists. Median of 15 interleaved rounds per operation, upstream pefile 2024.8.26 against pefile-rs 0.1.0-beta.1 release build, Python 3.12, Linux x86_64 shared VM. Absolute times move around on a shared machine, so read the speedup column, not the milliseconds. Across repeated runs the speedup ranged from about 2.5x to 6.8x depending on operation and load.

| File | Operation | Upstream | pefile-rs | Speedup |
|---|---|---:|---:|---:|
| notepad.exe (196 KiB) | full parse | 103 ms | 24 ms | 4.4x |
| notepad.exe (196 KiB) | parse + imphash | 193 ms | 76 ms | 2.6x |
| notepad.exe (196 KiB) | parse + dump_info | 170 ms | 44 ms | 3.9x |
| calculator.exe (1.7 MiB) | full parse | 295 ms | 60 ms | 4.9x |
| calculator.exe (1.7 MiB) | parse + imphash | 786 ms | 115 ms | 6.8x |
| calculator.exe (1.7 MiB) | parse + dump_info | 1497 ms | 290 ms | 5.2x |

Reproduce with your own PE files (the samples above are not shipped):

```sh
uv pip install pefile
python benches/bench.py path/to/one.exe path/to/two.exe
```

Build pefile-rs in release mode first (`maturin develop --release`). A debug build is slower than upstream, that comparison means nothing.

## Compatibility

Verified locally against the original pefile test suite: 595 tests pass, 0 fail. A differential harness comparing parsed output against the original pefile on real PE samples runs 1,354 checks with 0 failures. Those suites are not shipped in this repo; the shipped smoke tests in `tests/` cover import, header and section parsing, imphash, `dump_info()`, and `PEFormatError` on invalid data, and CI builds a wheel and runs them on Linux, Windows, and macOS.

Known differences from the original:

- Imports parsed while the PE is being constructed do not get `imp.pe` set. Imports parsed by an explicit call do. Write-back works either way.
- `WinCertificate` parsing and `get_certificates()` are new API. The original pefile does not parse the SECURITY directory at all.

Anything else that differs from the original is a bug. Report it.

## Development

```sh
uv venv
source .venv/bin/activate
uv pip install maturin pytest
maturin develop
python -m pytest tests/ -q
```

Version bumps go through `scripts/bump-version.sh <version>`, which updates `Cargo.toml`, `pyproject.toml`, and `src/lib.rs` in one run.

## Credits

The original pefile library is written by Ero Carrera and contributors, released under the MIT license. This project is an independent reimplementation of its public behavior; see the original at https://github.com/erocarrera/pefile.

## License

GNU General Public License v3.0. See `LICENSE`.
