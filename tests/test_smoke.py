import struct

import pefile_rs as pefile


def minimal_pe() -> bytes:
    data = bytearray(0x400)

    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 1, 0, 0, 0, 224, 0x0102)
    struct.pack_into("<H", data, 0x98, 0x10B)
    struct.pack_into("<I", data, 0x98 + 28, 0x1000)
    struct.pack_into("<I", data, 0x98 + 32, 0x1000)
    struct.pack_into("<I", data, 0x98 + 36, 0x200)
    struct.pack_into("<I", data, 0x98 + 56, 0x2000)
    struct.pack_into("<I", data, 0x98 + 60, 0x200)
    struct.pack_into("<I", data, 0x98 + 92, 16)

    section = 0x98 + 224
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", data, section + 8, 0x10, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    data[0x200:0x210] = b"\x55\x8b\xec\x83\xec\x10\x33\xc0\x5d\xc3" + b"\0" * 6

    return bytes(data)


def test_import_and_version():
    assert pefile.__version__


def test_parse_minimal_pe():
    pe = pefile.PE(data=minimal_pe())

    assert pe.FILE_HEADER.Machine == 0x14C
    assert pe.FILE_HEADER.NumberOfSections == 1
    assert pe.OPTIONAL_HEADER.Magic == 0x10B
    assert len(pe.sections) == 1
    assert pe.sections[0].Name.rstrip(b"\0") == b".text"
    assert pe.get_imphash() == ""
    assert pe.dump_info()


def test_invalid_data_raises():
    try:
        pefile.PE(data=b"not a pe file" * 16)
    except pefile.PEFormatError:
        return

    raise AssertionError("expected PEFormatError")
