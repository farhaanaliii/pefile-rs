use pyo3::prelude::*;
use pyo3::types::PyDict;

// Debug directory parsing, ported from pefile.py parse_debug_directory
// (IMAGE_DEBUG_DIRECTORY, CodeView PDB70/PDB20, MISC and
// EX_DLLCHARACTERISTICS entries). This module is self-contained: it
// parses from raw file bytes, taking a section table for RVA mapping,
// because the PE class lives in another slice.

pub const IMAGE_DEBUG_DIRECTORY_SIZE: usize = 28;

pub const DEBUG_TYPE_PAIRS: [(&str, u32); 18] = [
    ("IMAGE_DEBUG_TYPE_UNKNOWN", 0),
    ("IMAGE_DEBUG_TYPE_COFF", 1),
    ("IMAGE_DEBUG_TYPE_CODEVIEW", 2),
    ("IMAGE_DEBUG_TYPE_FPO", 3),
    ("IMAGE_DEBUG_TYPE_MISC", 4),
    ("IMAGE_DEBUG_TYPE_EXCEPTION", 5),
    ("IMAGE_DEBUG_TYPE_FIXUP", 6),
    ("IMAGE_DEBUG_TYPE_OMAP_TO_SRC", 7),
    ("IMAGE_DEBUG_TYPE_OMAP_FROM_SRC", 8),
    ("IMAGE_DEBUG_TYPE_BORLAND", 9),
    ("IMAGE_DEBUG_TYPE_RESERVED10", 10),
    ("IMAGE_DEBUG_TYPE_CLSID", 11),
    ("IMAGE_DEBUG_TYPE_VC_FEATURE", 12),
    ("IMAGE_DEBUG_TYPE_POGO", 13),
    ("IMAGE_DEBUG_TYPE_ILTCG", 14),
    ("IMAGE_DEBUG_TYPE_MPX", 15),
    ("IMAGE_DEBUG_TYPE_REPRO", 16),
    ("IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS", 20),
];

pub const EX_DLL_CHARACTERISTICS_PAIRS: [(&str, u32); 6] = [
    ("IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT", 1),
    ("IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE", 2),
    (
        "IMAGE_DLLCHARACTERISTICS_EX_CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE",
        4,
    ),
    (
        "IMAGE_DLLCHARACTERISTICS_EX_CET_DYNAMIC_APIS_ALLOW_IN_PROC",
        8,
    ),
    ("IMAGE_DLLCHARACTERISTICS_EX_CET_RESERVED_1", 16),
    ("IMAGE_DLLCHARACTERISTICS_EX_CET_RESERVED_2", 32),
];

fn two_way_dict(py: Python<'_>, pairs: &[(&str, u32)]) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    for (name, value) in pairs {
        dict.set_item(*name, *value)?;
        dict.set_item(*value, *name)?;
    }
    Ok(dict.into())
}

fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if m <= 2 {
        y += 1;
    }
    (y, m, d)
}

// Mirrors time.asctime(time.gmtime(val)); None when the year falls
// outside 1..=9999, which is when CPython raises ValueError.
fn gmtime_asctime(value: u64) -> Option<String> {
    let secs = value as i64;
    let days = secs.div_euclid(86400);
    let secs_of_day = secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return None;
    }
    let weekday = WEEKDAYS[(days + 4).rem_euclid(7) as usize];
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    Some(format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}",
        weekday,
        MONTHS[(month - 1) as usize],
        day,
        hour,
        minute,
        second,
        year
    ))
}

// string.printable minus whitespace, as used by Structure.dump.
fn is_dump_printable(byte: u8) -> bool {
    byte.is_ascii_graphic()
}

fn is_dict_printable(byte: u8) -> bool {
    // string.printable: ASCII graphic + space + \t \n \r \x0b \x0c.
    byte.is_ascii_graphic() || byte == b' ' || (9..=13).contains(&byte)
}

fn rstrip_nulls(mut value: Vec<u8>) -> Vec<u8> {
    while value.last() == Some(&0) {
        value.pop();
    }
    value
}

#[derive(Clone)]
enum FieldValue {
    Int(u64),
    Bytes(Vec<u8>),
}

fn dump_int_value(key: &str, value: u64) -> String {
    let mut val_str = if key.starts_with("Signature_") {
        format!("{value:<8X}")
    } else {
        format!("0x{value:<8X}")
    };
    if key == "TimeDateStamp" || key == "dwTimeStamp" {
        match gmtime_asctime(value) {
            Some(text) => val_str.push_str(&format!(" [{text} UTC]")),
            None => val_str.push_str(" [INVALID TIME]"),
        }
    }
    val_str
}

fn dump_bytes_value(key: &str, value: &[u8]) -> String {
    let trimmed = rstrip_nulls(value.to_vec());
    if key.starts_with("Signature") {
        return trimmed.iter().map(|b| format!("{b:02X}")).collect();
    }
    trimmed
        .iter()
        .map(|b| {
            if is_dump_printable(*b) {
                (*b as char).to_string()
            } else {
                format!("\\x{b:02x}")
            }
        })
        .collect()
}

fn dump_value(key: &str, value: &FieldValue) -> String {
    match value {
        FieldValue::Int(v) => dump_int_value(key, *v),
        FieldValue::Bytes(b) => dump_bytes_value(key, b),
    }
}

fn dump_lines(name: &str, fields: &[(&str, u64, FieldValue)], file_offset: u64) -> Vec<String> {
    let mut dump = vec![format!("[{name}]")];
    for (key, field_offset, value) in fields {
        dump.push(format!(
            "0x{:<8X} 0x{:<3X} {:<30} {}",
            field_offset + file_offset,
            field_offset,
            format!("{key}:"),
            dump_value(key, value)
        ));
    }
    dump
}

fn dump_dict_value(py: Python<'_>, key: &str, value: &FieldValue) -> PyResult<Py<PyAny>> {
    match value {
        FieldValue::Int(v) => {
            if key == "TimeDateStamp" || key == "dwTimeStamp" {
                // The original formats this as f"0x{val:-8X} [...]": the
                // "-" is a sign option, not alignment, so the hex is
                // right-aligned in width 8 (unlike dump(), which uses <).
                let text = match gmtime_asctime(*v) {
                    Some(text) => format!("0x{v:>8X} [{text} UTC]"),
                    None => format!("0x{v:>8X} [INVALID TIME]"),
                };
                Ok(text.into_pyobject(py)?.into_any().unbind())
            } else {
                Ok(v.into_pyobject(py)?.into_any().unbind())
            }
        }
        FieldValue::Bytes(b) => {
            let text: String = b
                .iter()
                .map(|d| {
                    if is_dict_printable(*d) {
                        (*d as char).to_string()
                    } else {
                        format!("\\x{d:02x}")
                    }
                })
                .collect();
            Ok(text.into_pyobject(py)?.into_any().unbind())
        }
    }
}

fn dump_dict_obj(
    py: Python<'_>,
    name: &str,
    fields: &[(&str, u64, FieldValue)],
    file_offset: u64,
) -> PyResult<Py<PyAny>> {
    let dict = PyDict::new(py);
    dict.set_item("Structure", name)?;
    for (key, field_offset, value) in fields {
        let entry = PyDict::new(py);
        entry.set_item("FileOffset", field_offset + file_offset)?;
        entry.set_item("Offset", *field_offset)?;
        entry.set_item("Value", dump_dict_value(py, key, value)?)?;
        dict.set_item(*key, entry)?;
    }
    Ok(dict.into_any().unbind())
}

fn dump_str(lines: &[String]) -> String {
    lines.join("\n")
}

fn dump_repr(lines: &[String]) -> String {
    let joined = lines
        .iter()
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(" ");
    format!("<Structure: {joined}>")
}

trait Dumpable {
    fn struct_name(&self) -> &str;
    fn fields(&self) -> Vec<(&str, u64, FieldValue)>;
    fn file_offset(&self) -> u64;
    fn dump(&self) -> Vec<String> {
        dump_lines(self.struct_name(), &self.fields(), self.file_offset())
    }
    fn dump_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        dump_dict_obj(py, self.struct_name(), &self.fields(), self.file_offset())
    }
}

#[pyclass(get_all)]
#[derive(Clone)]
pub struct ImageDebugDirectory {
    #[pyo3(name = "Characteristics")]
    pub characteristics: u32,
    #[pyo3(name = "TimeDateStamp")]
    pub time_date_stamp: u32,
    #[pyo3(name = "MajorVersion")]
    pub major_version: u16,
    #[pyo3(name = "MinorVersion")]
    pub minor_version: u16,
    #[pyo3(name = "Type")]
    pub type_: u32,
    #[pyo3(name = "SizeOfData")]
    pub size_of_data: u32,
    #[pyo3(name = "AddressOfRawData")]
    pub address_of_raw_data: u32,
    #[pyo3(name = "PointerToRawData")]
    pub pointer_to_raw_data: u32,
    pub file_offset: u64,
    pub name: String,
}

impl Dumpable for ImageDebugDirectory {
    fn struct_name(&self) -> &str {
        "IMAGE_DEBUG_DIRECTORY"
    }
    fn fields(&self) -> Vec<(&str, u64, FieldValue)> {
        vec![
            (
                "Characteristics",
                0,
                FieldValue::Int(self.characteristics as u64),
            ),
            (
                "TimeDateStamp",
                4,
                FieldValue::Int(self.time_date_stamp as u64),
            ),
            (
                "MajorVersion",
                8,
                FieldValue::Int(self.major_version as u64),
            ),
            (
                "MinorVersion",
                10,
                FieldValue::Int(self.minor_version as u64),
            ),
            ("Type", 12, FieldValue::Int(self.type_ as u64)),
            ("SizeOfData", 16, FieldValue::Int(self.size_of_data as u64)),
            (
                "AddressOfRawData",
                20,
                FieldValue::Int(self.address_of_raw_data as u64),
            ),
            (
                "PointerToRawData",
                24,
                FieldValue::Int(self.pointer_to_raw_data as u64),
            ),
        ]
    }
    fn file_offset(&self) -> u64 {
        self.file_offset
    }
}

#[pymethods]
impl ImageDebugDirectory {
    #[staticmethod]
    fn sizeof() -> usize {
        IMAGE_DEBUG_DIRECTORY_SIZE
    }

    fn dump(&self) -> Vec<String> {
        Dumpable::dump(self)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Dumpable::dump_dict(self, py)
    }

    fn __str__(&self) -> String {
        dump_str(&Dumpable::dump(self))
    }

    fn __repr__(&self) -> String {
        dump_repr(&Dumpable::dump(self))
    }
}

#[pyclass(get_all)]
#[derive(Clone)]
pub struct CvInfoPdb70 {
    #[pyo3(name = "CvSignature")]
    pub cv_signature: Vec<u8>,
    #[pyo3(name = "Signature_Data1")]
    pub signature_data1: u32,
    #[pyo3(name = "Signature_Data2")]
    pub signature_data2: u16,
    #[pyo3(name = "Signature_Data3")]
    pub signature_data3: u16,
    #[pyo3(name = "Signature_Data4")]
    pub signature_data4: u8,
    #[pyo3(name = "Signature_Data5")]
    pub signature_data5: u8,
    #[pyo3(name = "Signature_Data6")]
    pub signature_data6: Vec<u8>,
    #[pyo3(name = "Age")]
    pub age: u32,
    #[pyo3(name = "PdbFileName")]
    pub pdb_file_name: Option<Vec<u8>>,
    #[pyo3(name = "Signature_Data6_value")]
    pub signature_data6_value: u64,
    #[pyo3(name = "Signature_String")]
    pub signature_string: String,
    pub file_offset: u64,
    pub name: String,
}

impl Dumpable for CvInfoPdb70 {
    fn struct_name(&self) -> &str {
        "CV_INFO_PDB70"
    }
    fn fields(&self) -> Vec<(&str, u64, FieldValue)> {
        let mut fields = vec![
            (
                "CvSignature",
                0,
                FieldValue::Bytes(self.cv_signature.clone()),
            ),
            (
                "Signature_Data1",
                4,
                FieldValue::Int(self.signature_data1 as u64),
            ),
            (
                "Signature_Data2",
                8,
                FieldValue::Int(self.signature_data2 as u64),
            ),
            (
                "Signature_Data3",
                10,
                FieldValue::Int(self.signature_data3 as u64),
            ),
            (
                "Signature_Data4",
                12,
                FieldValue::Int(self.signature_data4 as u64),
            ),
            (
                "Signature_Data5",
                13,
                FieldValue::Int(self.signature_data5 as u64),
            ),
            (
                "Signature_Data6",
                14,
                FieldValue::Bytes(self.signature_data6.clone()),
            ),
            ("Age", 20, FieldValue::Int(self.age as u64)),
        ];
        if let Some(name) = &self.pdb_file_name {
            fields.push(("PdbFileName", 24, FieldValue::Bytes(name.clone())));
        }
        fields
    }
    fn file_offset(&self) -> u64 {
        self.file_offset
    }
}

#[pymethods]
impl CvInfoPdb70 {
    fn dump(&self) -> Vec<String> {
        Dumpable::dump(self)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Dumpable::dump_dict(self, py)
    }

    fn __str__(&self) -> String {
        dump_str(&Dumpable::dump(self))
    }

    fn __repr__(&self) -> String {
        dump_repr(&Dumpable::dump(self))
    }
}

#[pyclass(get_all)]
#[derive(Clone)]
pub struct CvInfoPdb20 {
    #[pyo3(name = "CvHeaderSignature")]
    pub cv_header_signature: u32,
    #[pyo3(name = "CvHeaderOffset")]
    pub cv_header_offset: u32,
    #[pyo3(name = "Signature")]
    pub signature: u32,
    #[pyo3(name = "Age")]
    pub age: u32,
    #[pyo3(name = "PdbFileName")]
    pub pdb_file_name: Option<Vec<u8>>,
    pub file_offset: u64,
    pub name: String,
}

impl Dumpable for CvInfoPdb20 {
    fn struct_name(&self) -> &str {
        "CV_INFO_PDB20"
    }
    fn fields(&self) -> Vec<(&str, u64, FieldValue)> {
        let mut fields = vec![
            (
                "CvHeaderSignature",
                0,
                FieldValue::Int(self.cv_header_signature as u64),
            ),
            (
                "CvHeaderOffset",
                4,
                FieldValue::Int(self.cv_header_offset as u64),
            ),
            ("Signature", 8, FieldValue::Int(self.signature as u64)),
            ("Age", 12, FieldValue::Int(self.age as u64)),
        ];
        if let Some(name) = &self.pdb_file_name {
            fields.push(("PdbFileName", 16, FieldValue::Bytes(name.clone())));
        }
        fields
    }
    fn file_offset(&self) -> u64 {
        self.file_offset
    }
}

#[pymethods]
impl CvInfoPdb20 {
    fn dump(&self) -> Vec<String> {
        Dumpable::dump(self)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Dumpable::dump_dict(self, py)
    }

    fn __str__(&self) -> String {
        dump_str(&Dumpable::dump(self))
    }

    fn __repr__(&self) -> String {
        dump_repr(&Dumpable::dump(self))
    }
}

#[pyclass(get_all)]
#[derive(Clone)]
pub struct ImageDebugMisc {
    #[pyo3(name = "DataType")]
    pub data_type: u32,
    #[pyo3(name = "Length")]
    pub length: u32,
    #[pyo3(name = "Unicode")]
    pub unicode: u8,
    #[pyo3(name = "Reserved1")]
    pub reserved1: u8,
    #[pyo3(name = "Reserved2")]
    pub reserved2: u16,
    #[pyo3(name = "Data")]
    pub data: Option<Vec<u8>>,
    pub file_offset: u64,
    pub name: String,
}

impl Dumpable for ImageDebugMisc {
    fn struct_name(&self) -> &str {
        "IMAGE_DEBUG_MISC"
    }
    fn fields(&self) -> Vec<(&str, u64, FieldValue)> {
        let mut fields = vec![
            ("DataType", 0, FieldValue::Int(self.data_type as u64)),
            ("Length", 4, FieldValue::Int(self.length as u64)),
            ("Unicode", 8, FieldValue::Int(self.unicode as u64)),
            ("Reserved1", 9, FieldValue::Int(self.reserved1 as u64)),
            ("Reserved2", 10, FieldValue::Int(self.reserved2 as u64)),
        ];
        if let Some(data) = &self.data {
            fields.push(("Data", 12, FieldValue::Bytes(data.clone())));
        }
        fields
    }
    fn file_offset(&self) -> u64 {
        self.file_offset
    }
}

#[pymethods]
impl ImageDebugMisc {
    fn dump(&self) -> Vec<String> {
        Dumpable::dump(self)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Dumpable::dump_dict(self, py)
    }

    fn __str__(&self) -> String {
        dump_str(&Dumpable::dump(self))
    }

    fn __repr__(&self) -> String {
        dump_repr(&Dumpable::dump(self))
    }
}

#[pyclass(get_all)]
#[derive(Clone)]
pub struct ImageDebugExDllCharacteristics {
    #[pyo3(name = "ExDllCharacteristics")]
    pub ex_dll_characteristics: u32,
    #[pyo3(name = "IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT")]
    pub cet_compat: bool,
    #[pyo3(name = "IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT_STRICT_MODE")]
    pub cet_compat_strict_mode: bool,
    #[pyo3(name = "IMAGE_DLLCHARACTERISTICS_EX_CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE")]
    pub cet_set_context_ip_validation_relaxed_mode: bool,
    #[pyo3(name = "IMAGE_DLLCHARACTERISTICS_EX_CET_DYNAMIC_APIS_ALLOW_IN_PROC")]
    pub cet_dynamic_apis_allow_in_proc: bool,
    #[pyo3(name = "IMAGE_DLLCHARACTERISTICS_EX_CET_RESERVED_1")]
    pub cet_reserved_1: bool,
    #[pyo3(name = "IMAGE_DLLCHARACTERISTICS_EX_CET_RESERVED_2")]
    pub cet_reserved_2: bool,
    pub file_offset: u64,
    pub name: String,
}

impl Dumpable for ImageDebugExDllCharacteristics {
    fn struct_name(&self) -> &str {
        "IMAGE_DEBUG_EX_DLLCHARACTERISTICS"
    }
    fn fields(&self) -> Vec<(&str, u64, FieldValue)> {
        vec![(
            "ExDllCharacteristics",
            0,
            FieldValue::Int(self.ex_dll_characteristics as u64),
        )]
    }
    fn file_offset(&self) -> u64 {
        self.file_offset
    }
}

#[pymethods]
impl ImageDebugExDllCharacteristics {
    fn dump(&self) -> Vec<String> {
        Dumpable::dump(self)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Dumpable::dump_dict(self, py)
    }

    fn __str__(&self) -> String {
        dump_str(&Dumpable::dump(self))
    }

    fn __repr__(&self) -> String {
        dump_repr(&Dumpable::dump(self))
    }
}

#[pyclass(get_all)]
pub struct DebugData {
    #[pyo3(name = "struct")]
    pub struct_: Py<ImageDebugDirectory>,
    pub entry: Option<Py<PyAny>>,
}

// One section, as passed in by the caller for RVA mapping:
// (VirtualAddress, Misc_VirtualSize, PointerToRawData, SizeOfRawData).
type SectionRange = (u32, u32, u32, u32);

fn section_effective_size(section: &SectionRange, file_len: u64) -> u64 {
    let (_, virtual_size, pointer_to_raw_data, size_of_raw_data) = *section;
    if (file_len as i64 - pointer_to_raw_data as i64) < size_of_raw_data as i64 {
        virtual_size as u64
    } else {
        std::cmp::max(size_of_raw_data, virtual_size) as u64
    }
}

fn section_contains_rva(sections: &[SectionRange], index: usize, rva: u64, file_len: u64) -> bool {
    let section = &sections[index];
    let va = section.0 as u64;
    if rva < va {
        return false;
    }
    let mut end = va + section_effective_size(section, file_len);
    for (other_index, other) in sections.iter().enumerate() {
        let other_va = other.0 as u64;
        if other_index != index && other_va > va && other_va < end {
            end = other_va;
        }
    }
    rva < end
}

fn get_section_by_rva<'a>(
    sections: &'a [SectionRange],
    rva: u64,
    file_len: u64,
) -> Option<&'a SectionRange> {
    sections
        .iter()
        .enumerate()
        .find(|(index, _)| section_contains_rva(sections, *index, rva, file_len))
        .map(|(_, section)| section)
}

// Mirrors PE.get_data(rva, length): section data when the RVA falls in a
// section, the raw file bytes when it falls outside any section, and an
// error when the RVA is past the end of the file.
fn get_data(
    data: &[u8],
    rva: u64,
    length: u64,
    sections: &[SectionRange],
) -> Result<Vec<u8>, String> {
    match get_section_by_rva(sections, rva, data.len() as u64) {
        Some(section) => {
            let offset = rva - section.0 as u64 + section.2 as u64;
            let mut end = offset.saturating_add(length);
            end = std::cmp::min(end, section.2 as u64 + section.3 as u64);
            if offset as i64 >= data.len() as i64 || (end as i64) < offset as i64 {
                return Ok(Vec::new());
            }
            let offset = offset as usize;
            let end = std::cmp::min(end as usize, data.len());
            if end < offset {
                return Ok(Vec::new());
            }
            Ok(data[offset..end].to_vec())
        }
        None => {
            if rva < data.len() as u64 {
                let start = rva as usize;
                let end = std::cmp::min(start.saturating_add(length as usize), data.len());
                Ok(data[start..end].to_vec())
            } else {
                Err("data at RVA can't be fetched. Corrupt header?".to_string())
            }
        }
    }
}

// Mirrors PE.get_offset_from_rva.
fn get_offset_from_rva(data_len: u64, rva: u64, sections: &[SectionRange]) -> Result<u64, String> {
    match get_section_by_rva(sections, rva, data_len) {
        Some(section) => Ok(rva - section.0 as u64 + section.2 as u64),
        None => {
            if rva < data_len {
                Ok(rva)
            } else {
                Err(format!("data at RVA {rva:#x} can't be fetched"))
            }
        }
    }
}

// Python slice semantics: out-of-range bounds clamp, an offset past the
// end yields an empty slice.
fn file_slice(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    if offset >= data.len() as u64 {
        return Vec::new();
    }
    let start = offset as usize;
    let end = std::cmp::min(start.saturating_add(size as usize), data.len());
    data[start..end].to_vec()
}

fn corrupt_header_warning(name: &str, file_offset: u64) -> String {
    // Mirrors PE.__unpack_data__: the exception is interpolated via
    // str(err), and PEFormatError.__str__ returns repr(value), so the
    // message carries single quotes.
    format!(
        "Corrupt header \"{name}\" at file offset {file_offset}. Exception: 'Data length less than expected header length.'"
    )
}

fn unpack_debug_directory(
    chunk: &[u8],
    file_offset: u64,
    warnings: &mut Vec<String>,
) -> Option<ImageDebugDirectory> {
    if chunk.len() < IMAGE_DEBUG_DIRECTORY_SIZE {
        warnings.push(corrupt_header_warning("IMAGE_DEBUG_DIRECTORY", file_offset));
        return None;
    }
    Some(ImageDebugDirectory {
        characteristics: read_u32(chunk, 0),
        time_date_stamp: read_u32(chunk, 4),
        major_version: read_u16(chunk, 8),
        minor_version: read_u16(chunk, 10),
        type_: read_u32(chunk, 12),
        size_of_data: read_u32(chunk, 16),
        address_of_raw_data: read_u32(chunk, 20),
        pointer_to_raw_data: read_u32(chunk, 24),
        file_offset,
        name: "IMAGE_DEBUG_DIRECTORY".to_string(),
    })
}

fn unpack_pdb70(
    py: Python<'_>,
    dbg_type_data: &[u8],
    dbg_type_size: u32,
    dbg_type_offset: u64,
    warnings: &mut Vec<String>,
) -> PyResult<Option<Py<PyAny>>> {
    let name_size = dbg_type_size as i64 - 24;
    let format_len = if name_size > 0 {
        dbg_type_size as usize
    } else {
        24
    };
    if dbg_type_data.len() < format_len {
        warnings.push(corrupt_header_warning("CV_INFO_PDB70", dbg_type_offset));
        return Ok(None);
    }
    let signature_data6 = dbg_type_data[14..20].to_vec();
    let signature_data6_value = u64::from_be_bytes([
        0,
        0,
        signature_data6[0],
        signature_data6[1],
        signature_data6[2],
        signature_data6[3],
        signature_data6[4],
        signature_data6[5],
    ]);
    let age = read_u32(dbg_type_data, 20);
    let signature_string = format!(
        "{:08X}{:04X}{:04X}{:02X}{:02X}{:012X}{:X}",
        read_u32(dbg_type_data, 4),
        read_u16(dbg_type_data, 8),
        read_u16(dbg_type_data, 10),
        dbg_type_data[12],
        dbg_type_data[13],
        signature_data6_value,
        age
    );
    let pdb_file_name = if name_size > 0 {
        Some(dbg_type_data[24..24 + name_size as usize].to_vec())
    } else {
        None
    };
    let entry = CvInfoPdb70 {
        cv_signature: dbg_type_data[0..4].to_vec(),
        signature_data1: read_u32(dbg_type_data, 4),
        signature_data2: read_u16(dbg_type_data, 8),
        signature_data3: read_u16(dbg_type_data, 10),
        signature_data4: dbg_type_data[12],
        signature_data5: dbg_type_data[13],
        signature_data6,
        age,
        pdb_file_name,
        signature_data6_value,
        signature_string,
        file_offset: dbg_type_offset,
        name: "CV_INFO_PDB70".to_string(),
    };
    Ok(Some(Py::new(py, entry)?.into_any()))
}

fn unpack_pdb20(
    py: Python<'_>,
    dbg_type_data: &[u8],
    dbg_type_size: u32,
    dbg_type_offset: u64,
    warnings: &mut Vec<String>,
) -> PyResult<Option<Py<PyAny>>> {
    let name_size = dbg_type_size as i64 - 16;
    let format_len = if name_size > 0 {
        dbg_type_size as usize
    } else {
        16
    };
    if dbg_type_data.len() < format_len {
        warnings.push(corrupt_header_warning("CV_INFO_PDB20", dbg_type_offset));
        return Ok(None);
    }
    let pdb_file_name = if name_size > 0 {
        Some(dbg_type_data[16..16 + name_size as usize].to_vec())
    } else {
        None
    };
    let entry = CvInfoPdb20 {
        cv_header_signature: read_u32(dbg_type_data, 0),
        cv_header_offset: read_u32(dbg_type_data, 4),
        signature: read_u32(dbg_type_data, 8),
        age: read_u32(dbg_type_data, 12),
        pdb_file_name,
        file_offset: dbg_type_offset,
        name: "CV_INFO_PDB20".to_string(),
    };
    Ok(Some(Py::new(py, entry)?.into_any()))
}

fn unpack_misc(
    py: Python<'_>,
    dbg_type_data: &[u8],
    dbg_type_size: u32,
    dbg_type_offset: u64,
    warnings: &mut Vec<String>,
) -> PyResult<Option<Py<PyAny>>> {
    if dbg_type_data.len() < 12 {
        warnings.push(corrupt_header_warning("IMAGE_DEBUG_MISC", dbg_type_offset));
        return Ok(None);
    }
    let unicode = dbg_type_data[8];
    if unicode != 0 && unicode != 1 {
        return Ok(None);
    }
    let data_size = dbg_type_size as i64 - 12;
    let format_len = if data_size > 0 {
        dbg_type_size as usize
    } else {
        12
    };
    if dbg_type_data.len() < format_len {
        warnings.push(corrupt_header_warning("IMAGE_DEBUG_MISC", dbg_type_offset));
        return Ok(None);
    }
    let data = if data_size > 0 {
        Some(dbg_type_data[12..12 + data_size as usize].to_vec())
    } else {
        None
    };
    let entry = ImageDebugMisc {
        data_type: read_u32(dbg_type_data, 0),
        length: read_u32(dbg_type_data, 4),
        unicode,
        reserved1: dbg_type_data[9],
        reserved2: read_u16(dbg_type_data, 10),
        data,
        file_offset: dbg_type_offset,
        name: "IMAGE_DEBUG_MISC".to_string(),
    };
    Ok(Some(Py::new(py, entry)?.into_any()))
}

fn unpack_ex_dll_characteristics(
    py: Python<'_>,
    dbg_type_data: &[u8],
    dbg_type_offset: u64,
    warnings: &mut Vec<String>,
) -> PyResult<Option<Py<PyAny>>> {
    if dbg_type_data.len() < 4 {
        warnings.push(corrupt_header_warning(
            "IMAGE_DEBUG_EX_DLLCHARACTERISTICS",
            dbg_type_offset,
        ));
        return Ok(None);
    }
    let value = read_u32(dbg_type_data, 0);
    let flag = |bit: u32| value & bit != 0;
    let entry = ImageDebugExDllCharacteristics {
        ex_dll_characteristics: value,
        cet_compat: flag(1),
        cet_compat_strict_mode: flag(2),
        cet_set_context_ip_validation_relaxed_mode: flag(4),
        cet_dynamic_apis_allow_in_proc: flag(8),
        cet_reserved_1: flag(16),
        cet_reserved_2: flag(32),
        file_offset: dbg_type_offset,
        name: "IMAGE_DEBUG_EX_DLLCHARACTERISTICS".to_string(),
    };
    Ok(Some(Py::new(py, entry)?.into_any()))
}

// Port of PE.parse_debug_directory. `data` is the whole file image,
// `rva`/`size` come from the DEBUG data directory entry, and `sections`
// is a list of (VirtualAddress, Misc_VirtualSize, PointerToRawData,
// SizeOfRawData) tuples used to translate RVAs to file offsets.
//
// Returns (debug_entries_or_None, warnings). None mirrors the original
// returning None when the directory itself cannot be read; warnings
// mirrors the strings the original appends to pe.__warnings.
#[pyfunction]
#[pyo3(signature = (data, rva, size, sections=None))]
pub fn parse_debug_directory(
    py: Python<'_>,
    data: &[u8],
    rva: u32,
    size: u32,
    sections: Option<Vec<SectionRange>>,
) -> PyResult<(Option<Vec<Py<DebugData>>>, Vec<String>)> {
    let sections = sections.unwrap_or_default();
    let mut warnings: Vec<String> = Vec::new();
    let mut debug: Vec<Py<DebugData>> = Vec::new();
    let count = size as usize / IMAGE_DEBUG_DIRECTORY_SIZE;
    for idx in 0..count {
        let entry_rva = rva as u64 + (IMAGE_DEBUG_DIRECTORY_SIZE * idx) as u64;
        let chunk = match get_data(
            data,
            entry_rva,
            IMAGE_DEBUG_DIRECTORY_SIZE as u64,
            &sections,
        ) {
            Ok(chunk) => chunk,
            Err(_) => {
                warnings.push(format!(
                    "Invalid debug information. Can't read data at RVA: {rva:#x}"
                ));
                return Ok((None, warnings));
            }
        };
        // Matches the original: the file offset is resolved before the
        // unpack, so a failure here escapes instead of returning None.
        let file_offset = match get_offset_from_rva(data.len() as u64, entry_rva, &sections) {
            Ok(offset) => offset,
            Err(message) => {
                return Err(crate::errors::pe_format_error_owned(message));
            }
        };
        let dbg = match unpack_debug_directory(&chunk, file_offset, &mut warnings) {
            Some(dbg) => dbg,
            None => return Ok((None, warnings)),
        };
        let mut dbg_type: Option<Py<PyAny>> = None;
        if dbg.type_ == 2 {
            let dbg_type_offset = dbg.pointer_to_raw_data as u64;
            let dbg_type_size = dbg.size_of_data;
            let dbg_type_data = file_slice(data, dbg_type_offset, dbg_type_size as u64);
            if dbg_type_data.starts_with(b"RSDS") {
                dbg_type = unpack_pdb70(
                    py,
                    &dbg_type_data,
                    dbg_type_size,
                    dbg_type_offset,
                    &mut warnings,
                )?;
            } else if dbg_type_data.starts_with(b"NB10") {
                dbg_type = unpack_pdb20(
                    py,
                    &dbg_type_data,
                    dbg_type_size,
                    dbg_type_offset,
                    &mut warnings,
                )?;
            }
        } else if dbg.type_ == 4 {
            let dbg_type_offset = dbg.pointer_to_raw_data as u64;
            let dbg_type_size = dbg.size_of_data;
            let dbg_type_data = file_slice(data, dbg_type_offset, dbg_type_size as u64);
            dbg_type = unpack_misc(
                py,
                &dbg_type_data,
                dbg_type_size,
                dbg_type_offset,
                &mut warnings,
            )?;
        } else if dbg.type_ == 20 {
            let dbg_type_offset = dbg.pointer_to_raw_data as u64;
            let dbg_type_size = dbg.size_of_data;
            let dbg_type_data = file_slice(data, dbg_type_offset, dbg_type_size as u64);
            dbg_type =
                unpack_ex_dll_characteristics(py, &dbg_type_data, dbg_type_offset, &mut warnings)?;
        }
        let entry = DebugData {
            struct_: Py::new(py, dbg)?,
            entry: dbg_type,
        };
        debug.push(Py::new(py, entry)?);
    }
    Ok((Some(debug), warnings))
}

pub fn register_debug(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    module.add("DEBUG_TYPE", two_way_dict(py, &DEBUG_TYPE_PAIRS)?)?;
    module.add(
        "EX_DLL_CHARACTERISTICS",
        two_way_dict(py, &EX_DLL_CHARACTERISTICS_PAIRS)?,
    )?;
    module.add_class::<ImageDebugDirectory>()?;
    module.add_class::<DebugData>()?;
    module.add_class::<CvInfoPdb70>()?;
    module.add_class::<CvInfoPdb20>()?;
    module.add_class::<ImageDebugMisc>()?;
    module.add_class::<ImageDebugExDllCharacteristics>()?;
    module.add_function(wrap_pyfunction!(parse_debug_directory, module)?)?;
    Ok(())
}

use crate::pe::PE;
use crate::structure::state_get_u64;

pub static IMAGE_DEBUG_DIRECTORY_FORMAT: (&str, &[&str]) = (
    "IMAGE_DEBUG_DIRECTORY",
    &[
        "I,Characteristics",
        "I,TimeDateStamp",
        "H,MajorVersion",
        "H,MinorVersion",
        "I,Type",
        "I,SizeOfData",
        "I,AddressOfRawData",
        "I,PointerToRawData",
    ],
);

pub fn image_debug_directory_format_py(py: Python<'_>) -> PyResult<PyObject> {
    let fields: Vec<String> = IMAGE_DEBUG_DIRECTORY_FORMAT
        .1
        .iter()
        .map(|field| field.to_string())
        .collect();
    Ok((
        IMAGE_DEBUG_DIRECTORY_FORMAT.0.to_string(),
        fields,
    )
        .into_pyobject(py)?
        .into_any()
        .unbind())
}

pub fn debug_type_name(value: u32) -> Option<&'static str> {
    DEBUG_TYPE_PAIRS
        .iter()
        .find(|(_, v)| *v == value)
        .map(|(name, _)| *name)
}

impl PE {
    pub fn parse_debug_directory_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Vec<Py<DebugData>>>> {
        let (data, sections) = {
            let inner = self.inner.lock().unwrap();
            let data = inner.state.data_clone();
            let mut sections: Vec<SectionRange> = Vec::new();
            for section in &inner.sections {
                let bound = section.bind(py);
                let borrowed = bound.borrow();
                let state = borrowed.state.lock().unwrap();
                let virtual_address = state_get_u64(py, &state, "VirtualAddress")?;
                let virtual_size = state_get_u64(py, &state, "Misc_VirtualSize")?;
                let pointer_to_raw_data = state_get_u64(py, &state, "PointerToRawData")?;
                let size_of_raw_data = state_get_u64(py, &state, "SizeOfRawData")?;
                sections.push((
                    inner.state.adjust_section_alignment(virtual_address) as u32,
                    virtual_size as u32,
                    pointer_to_raw_data as u32,
                    size_of_raw_data as u32,
                ));
            }
            (data, sections)
        };
        let (entries, warnings) =
            parse_debug_directory(py, &data, rva as u32, size as u32, Some(sections))?;
        if !warnings.is_empty() {
            let inner = self.inner.lock().unwrap();
            for warning in warnings {
                inner.state.add_warning(warning);
            }
        }
        Ok(entries)
    }
}
