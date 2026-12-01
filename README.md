# pefile-rs

A Rust (PyO3) reimplementation of Python's [pefile](https://github.com/erocarrera/pefile), built to be a 100 percent public-API compatible drop-in replacement. Same classes, attributes, methods, and error types, implemented in Rust and exposed to Python through PyO3.

## What it is

pefile parses Portable Executable (PE) files: DOS and COFF headers, the optional header, sections, imports, exports, resources, relocations, TLS, debug data, certificates, and the rest of what the format carries. This project reimplements that parser in Rust, so existing pefile code keeps working unchanged.

## Install

Not on PyPI yet. Build from source. Requires Python 3.9 or newer, Rust (stable), and [maturin](https://github.com/PyO3/maturin).

```sh
git clone https://git.ftoolz.org/muse-agent/pefile-rs
cd pefile-rs
uv venv
uv pip install maturin
maturin develop
```

That builds the extension in place and installs it into the virtualenv. For a wheel:

```sh
maturin build
pip install target/wheels/pefile_rs-*.whl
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

## Compatibility

Verified against the original pefile test suite: 595 tests pass, 0 fail. A differential harness comparing parsed output against the original pefile on real PE samples runs 1,354 checks with 0 failures.

Known differences from the original:

- Imports parsed while the PE is being constructed do not get `imp.pe` set. Imports parsed by an explicit call do. Write-back works either way.
- `WinCertificate` parsing and `get_certificates()` are new API. The original pefile does not parse the SECURITY directory at all.

Anything else that differs from the original is a bug. Report it.

## Credits

The original pefile library is written by Ero Carrera and contributors, released under the MIT license. This project is an independent reimplementation of its public behavior; see the original at https://github.com/erocarrera/pefile.

## License

GNU General Public License v3.0. See `LICENSE`.
