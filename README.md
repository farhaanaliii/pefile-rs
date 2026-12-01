# pefile-rs

A Rust (PyO3) reimplementation of Python's [pefile](https://github.com/erocarrera/pefile) library, built to be a 100 percent public-API compatible drop-in replacement. Import it as `pefile_rs`, or as a drop-in with `import pefile_rs as pefile`, and existing pefile code keeps working unchanged, only faster.

## What it is

pefile parses Portable Executable (PE) files: DOS and COFF headers, the optional header, sections, imports, exports, resources, relocations, TLS, debug data, certificates, and everything else the format carries. This project reimplements that parser in Rust and exposes the same classes, attributes, methods, and error types through PyO3, so existing pefile users get the same behavior with native speed.

## Build

Requires Rust (stable) and [maturin](https://github.com/PyO3/maturin).

```sh
uv venv
uv pip install maturin
maturin develop
```

That builds the extension in place. After that:

```python
import pefile_rs

pe = pefile_rs.PE("example.exe")
print(pe.FILE_HEADER.NumberOfSections)
```

Drop-in usage for existing pefile code:

```python
import pefile_rs as pefile

pe = pefile.PE("example.exe")
```

## Install

```sh
pip install pefile-rs
```

## Compatibility

The goal is full parity with the original pefile, including its lenient behavior on malformed files and its exact error types and messages. Differences from the original, if any are found, are bugs.

## Credits

The original pefile library is written by Ero Carrera and contributors, released under the MIT license. This project is an independent reimplementation of its public behavior; see the original at https://github.com/erocarrera/pefile.

## License

GNU General Public License v3.0. See `LICENSE`.
