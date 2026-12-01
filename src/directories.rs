// Data directories - pefile.py section 6.2 and PE.parse_data_directories.
//
// This module owns:
// - the IMAGE_DATA_DIRECTORY format (I VirtualAddress, I Size), parsed
//   from raw bytes exactly as Structure.__unpack__ does for that format,
// - the OPTIONAL_HEADER.DATA_DIRECTORY table as built in PE.__parse__,
//   including its two warnings and its stop conditions,
// - the parse_data_directories dispatch: which of the 16 entries are
//   parsed (10), which are never parsed (6), the selective `directories`
//   argument, the forwarded_exports_only / import_dllnames_only flags,
//   the PEFormatError-to-warning behaviour, and the truthiness gate on
//   setting DIRECTORY_ENTRY_* attributes.
//
// DIRECTORY_ENTRY itself lives in constants.rs (generated from
// pefile.py); this module uses that table, it does not keep a copy.
//
// The per-directory parsers themselves (export, import, resource, ...)
// belong to other slices. The dispatch here is driven by a parser
// table supplied by the caller, so this module stays testable on its
// own and the PE class can later plug its own parse_* methods in.
// The Rust core (visit_data_directories) computes the plan; the Python
// wrapper (parse_data_directories) executes it against callables.
//
// Faithful quirks reproduced verbatim from the original:
// - DIRECTORY_ENTRY[7] reverse-maps to IMAGE_DIRECTORY_ENTRY_COPYRIGHT;
//   IMAGE_DIRECTORY_ENTRY_ARCHITECTURE is a forward-only alias for 7.
// - A directory whose VirtualAddress is 0 is never parsed.
// - A parser returning a falsy value sets no DIRECTORY_ENTRY_* attribute.
// - A PEFormatError from the plain parser path becomes a warning
//   'Failed to process directory "<name>": <error>'; the same error
//   from the forwarded-exports-only / dllnames-only paths propagates.
// - If DATA_DIRECTORY is shorter than a dispatch index, the whole
//   loop breaks (IndexError), it does not skip ahead.
// - The `directories` removal step checks `entry_name in directories`
//   (a string against a list of ints), so for the documented int lists
//   it never removes anything. That is the original behaviour, kept.

use pyo3::exceptions::PyKeyError;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use pyo3::types::PyList;
use pyo3::types::PyTuple;

use crate::constants::DIRECTORY_ENTRY_TYPES;
use crate::errors::{is_pe_format_error, pe_format_error};

/// Number of data directory entries, IMAGE_NUMBEROF_DIRECTORY_ENTRIES.
pub const IMAGE_NUMBEROF_DIRECTORY_ENTRIES: usize = 16;

/// Size in bytes of one IMAGE_DATA_DIRECTORY entry (two u32 fields).
pub const DATA_DIRECTORY_SIZE: usize = 8;

/// Dispatch order of parse_data_directories: (entry name, index).
/// Only these 10 entries are parsed, in this order.
pub static DIRECTORY_PARSING_ORDER: &[(&str, u32)] = &[
    ("IMAGE_DIRECTORY_ENTRY_EXPORT", 0),
    ("IMAGE_DIRECTORY_ENTRY_IMPORT", 1),
    ("IMAGE_DIRECTORY_ENTRY_RESOURCE", 2),
    ("IMAGE_DIRECTORY_ENTRY_EXCEPTION", 3),
    ("IMAGE_DIRECTORY_ENTRY_BASERELOC", 5),
    ("IMAGE_DIRECTORY_ENTRY_DEBUG", 6),
    ("IMAGE_DIRECTORY_ENTRY_TLS", 9),
    ("IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG", 10),
    ("IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT", 11),
    ("IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT", 13),
];

/// Entries that parse_data_directories never processes, with the
/// reason the original gives in its comments (or lack of one).
/// Consumed by the PE slice; unused until it lands.
#[allow(dead_code)]
pub static UNPARSED_DIRECTORY_ENTRIES: &[(&str, u32)] = &[
    ("IMAGE_DIRECTORY_ENTRY_SECURITY", 4),
    ("IMAGE_DIRECTORY_ENTRY_COPYRIGHT", 7),
    ("IMAGE_DIRECTORY_ENTRY_GLOBALPTR", 8),
    ("IMAGE_DIRECTORY_ENTRY_IAT", 12),
    ("IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR", 14),
    ("IMAGE_DIRECTORY_ENTRY_RESERVED", 15),
];

/// The DIRECTORY_ENTRY_* attribute set by parse_data_directories for
/// each parsed entry, in dispatch order.
/// Consumed by the PE slice; unused until it lands.
#[allow(dead_code)]
pub static PARSED_DIRECTORY_ATTRIBUTES: &[&str] = &[
    "DIRECTORY_ENTRY_EXPORT",
    "DIRECTORY_ENTRY_IMPORT",
    "DIRECTORY_ENTRY_RESOURCE",
    "DIRECTORY_ENTRY_EXCEPTION",
    "DIRECTORY_ENTRY_BASERELOC",
    "DIRECTORY_ENTRY_DEBUG",
    "DIRECTORY_ENTRY_TLS",
    "DIRECTORY_ENTRY_LOAD_CONFIG",
    "DIRECTORY_ENTRY_BOUND_IMPORT",
    "DIRECTORY_ENTRY_DELAY_IMPORT",
];

/// Name of a directory entry by index, or None for indexes >= 16.
pub fn directory_entry_name(index: usize) -> Option<&'static str> {
    DIRECTORY_ENTRY_TYPES
        .iter()
        .find(|(_, value)| *value as usize == index)
        .map(|(name, _)| *name)
}

/// Index of a directory entry by name. The ARCHITECTURE alias maps to 7.
/// Consumed by the PE slice; unused until it lands.
#[allow(dead_code)]
pub fn directory_entry_index(name: &str) -> Option<u64> {
    if name == "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE" {
        return Some(7);
    }

    DIRECTORY_ENTRY_TYPES
        .iter()
        .find(|(entry_name, _)| *entry_name == name)
        .map(|(_, value)| *value)
}

/// True if the entry at this index is one of the 10 parsed entries.
/// Consumed by the PE slice; unused until it lands.
#[allow(dead_code)]
pub fn is_parsed_directory(index: u32) -> bool {
    DIRECTORY_PARSING_ORDER
        .iter()
        .any(|(_, value)| *value == index)
}

/// DIRECTORY_ENTRY_* attribute name for a directory entry name.
/// This is entry[6:] in the original: "IMAGE_" is stripped.
pub fn directory_attribute_name(entry_name: &str) -> &str {
    entry_name.strip_prefix("IMAGE_").unwrap_or(entry_name)
}

/// One IMAGE_DATA_DIRECTORY entry: I VirtualAddress, I Size.
///
/// This is the Structure the original builds for each DATA_DIRECTORY
/// slot. `name` starts as "IMAGE_DATA_DIRECTORY" and is overwritten
/// with the DIRECTORY_ENTRY name (for example
/// "IMAGE_DIRECTORY_ENTRY_EXPORT") by parse_data_directory_table,
/// exactly as PE.__parse__ assigns dir_entry.name.
#[pyclass]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
    pub file_offset: Option<usize>,
    pub name: String,
    pub all_zeroes: bool,
}

impl DataDirectory {
    pub fn new() -> Self {
        DataDirectory {
            virtual_address: 0,
            size: 0,
            file_offset: None,
            name: "IMAGE_DATA_DIRECTORY".to_string(),
            all_zeroes: false,
        }
    }

    pub fn from_bytes(data: &[u8; DATA_DIRECTORY_SIZE], file_offset: Option<usize>) -> Self {
        let mut entry = DataDirectory::new();
        entry.virtual_address = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        entry.size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        entry.file_offset = file_offset;
        entry.all_zeroes = data.iter().all(|byte| *byte == 0);
        entry
    }

    pub fn fields(&self) -> [(&'static str, u32, usize); 2] {
        [
            ("VirtualAddress", self.virtual_address, 0),
            ("Size", self.size, 4),
        ]
    }

    fn file_offset_or_type_error(&self) -> PyResult<usize> {
        match self.file_offset {
            Some(offset) => Ok(offset),
            None => Err(PyTypeError::new_err(
                "unsupported operand type(s) for +: 'int' and 'NoneType'",
            )),
        }
    }

    pub fn dump_lines(&self) -> PyResult<Vec<String>> {
        let file_offset = self.file_offset_or_type_error()?;
        let mut lines = vec![format!("[{}]", self.name)];

        for (key, value, relative_offset) in self.fields() {
            lines.push(format!(
                "0x{:<8X} 0x{:<3X} {:<30} 0x{:<8X}",
                file_offset + relative_offset,
                relative_offset,
                format!("{}:", key),
                value
            ));
        }

        Ok(lines)
    }
}

impl Default for DataDirectory {
    fn default() -> Self {
        DataDirectory::new()
    }
}

#[pymethods]
impl DataDirectory {
    #[new]
    #[pyo3(signature = (virtual_address=None, size=None, file_offset=None, name=None))]
    fn py_new(
        virtual_address: Option<u32>,
        size: Option<u32>,
        file_offset: Option<usize>,
        name: Option<String>,
    ) -> Self {
        let mut entry = DataDirectory::new();
        entry.virtual_address = virtual_address.unwrap_or(0);
        entry.size = size.unwrap_or(0);
        entry.file_offset = file_offset;

        if let Some(name) = name {
            entry.name = name;
        }

        entry
    }

    #[getter("VirtualAddress")]
    fn virtual_address(&self) -> u32 {
        self.virtual_address
    }

    #[setter("VirtualAddress")]
    fn set_virtual_address(&mut self, value: u32) {
        self.virtual_address = value;
    }

    #[getter("Size")]
    fn size(&self) -> u32 {
        self.size
    }

    #[setter("Size")]
    fn set_size(&mut self, value: u32) {
        self.size = value;
    }

    #[getter]
    fn name(&self) -> String {
        self.name.clone()
    }

    #[setter]
    fn set_name(&mut self, value: String) {
        self.name = value;
    }

    fn get_file_offset(&self) -> Option<usize> {
        self.file_offset
    }

    fn set_file_offset(&mut self, offset: Option<usize>) {
        self.file_offset = offset;
    }

    fn get_field_absolute_offset(&self, field_name: &str) -> PyResult<usize> {
        let relative = self.get_field_relative_offset(field_name)?;
        let file_offset = self.file_offset_or_type_error()?;
        Ok(file_offset + relative)
    }

    fn get_field_relative_offset(&self, field_name: &str) -> PyResult<usize> {
        match field_name {
            "VirtualAddress" => Ok(0),
            "Size" => Ok(4),
            _ => Err(PyKeyError::new_err(field_name.to_string())),
        }
    }

    fn all_zeroes(&self) -> bool {
        self.all_zeroes
    }

    fn sizeof(&self) -> usize {
        DATA_DIRECTORY_SIZE
    }

    fn __unpack__(&mut self, data: &[u8]) -> PyResult<()> {
        if data.len() < DATA_DIRECTORY_SIZE {
            return Err(pe_format_error(
                "Data length less than expected header length.",
            ));
        }

        let bytes: [u8; DATA_DIRECTORY_SIZE] = data[..DATA_DIRECTORY_SIZE]
            .try_into()
            .expect("slice is DATA_DIRECTORY_SIZE long after the length check");
        let unpacked = DataDirectory::from_bytes(&bytes, self.file_offset);
        self.virtual_address = unpacked.virtual_address;
        self.size = unpacked.size;

        if unpacked.all_zeroes {
            self.all_zeroes = true;
        }

        Ok(())
    }

    fn __pack__(&self) -> Vec<u8> {
        let mut packed = Vec::with_capacity(DATA_DIRECTORY_SIZE);
        packed.extend_from_slice(&self.virtual_address.to_le_bytes());
        packed.extend_from_slice(&self.size.to_le_bytes());
        packed
    }

    fn dump(&self) -> PyResult<Vec<String>> {
        self.dump_lines()
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let file_offset = self.file_offset_or_type_error()?;
        let dump_dict = PyDict::new(py);
        dump_dict.set_item("Structure", self.name.clone())?;

        for (key, value, relative_offset) in self.fields() {
            let field_dict = PyDict::new(py);
            field_dict.set_item("FileOffset", file_offset + relative_offset)?;
            field_dict.set_item("Offset", relative_offset)?;
            field_dict.set_item("Value", value)?;
            dump_dict.set_item(key, field_dict)?;
        }

        Ok(dump_dict.into())
    }

    fn __str__(&self) -> PyResult<String> {
        Ok(self.dump_lines()?.join("\n"))
    }

    fn __repr__(&self) -> PyResult<String> {
        let collapsed: Vec<String> = self
            .dump_lines()?
            .iter()
            .map(|line| line.split_whitespace().collect::<Vec<&str>>().join(" "))
            .collect();
        Ok(format!("<Structure: {}>", collapsed.join(" ")))
    }
}

/// Parse the OPTIONAL_HEADER.DATA_DIRECTORY table from raw file bytes.
///
/// This is the DATA_DIRECTORY loop in PE.__parse__. `data` is the whole
/// file, `optional_header_offset` is the file offset of the optional
/// header, `optional_header_size` is OPTIONAL_HEADER.sizeof() (96 for
/// PE32, 112 for PE32+), `size_of_optional_header` is
/// FILE_HEADER.SizeOfOptionalHeader, and `number_of_rva_and_sizes` is
/// OPTIONAL_HEADER.NumberOfRvaAndSizes.
///
/// Returns the entries in order plus the warnings the loop appends.
/// The entries stop at the first missing byte run, at index 16, or
/// when the offset passes optional_header_offset + sizeof + 16 * 8,
/// which mirrors the original's break conditions.
pub fn parse_data_directory_table(
    data: &[u8],
    optional_header_offset: usize,
    optional_header_size: usize,
    size_of_optional_header: u32,
    number_of_rva_and_sizes: u32,
) -> (Vec<DataDirectory>, Vec<String>) {
    let mut warnings: Vec<String> = Vec::new();
    let mut entries: Vec<DataDirectory> = Vec::new();

    let mut directory_count = (number_of_rva_and_sizes & 0x7FFF_FFFF) as i64;

    let directory_delta = (size_of_optional_header as i64
        - (optional_header_size as i64 + directory_count * DATA_DIRECTORY_SIZE as i64))
        .div_euclid(DATA_DIRECTORY_SIZE as i64)
        .max(0);

    if directory_delta > 0 && directory_delta <= 16 - directory_count {
        warnings.push(format!(
            "SizeOfOptionalHeader indicates that NumberOfRvaAndSizes is off by at least {}.",
            directory_delta
        ));
        directory_count += directory_delta;
    }

    if number_of_rva_and_sizes > 0x10 {
        warnings.push(format!(
            "Suspicious NumberOfRvaAndSizes in the Optional Header. Normal values are never larger than 0x10, the value is: {:#x}",
            number_of_rva_and_sizes
        ));
    }

    let mut offset = optional_header_offset + optional_header_size;
    let table_end = optional_header_offset
        + optional_header_size
        + IMAGE_NUMBEROF_DIRECTORY_ENTRIES * DATA_DIRECTORY_SIZE;

    for i in 0..directory_count {
        if data.len() == offset {
            break;
        }

        let remaining = data.len().saturating_sub(offset);
        let mut raw = [0u8; DATA_DIRECTORY_SIZE];

        if remaining < DATA_DIRECTORY_SIZE {
            let available = &data[offset.min(data.len())..];
            raw[..available.len()].copy_from_slice(available);
        } else {
            raw.copy_from_slice(&data[offset..offset + DATA_DIRECTORY_SIZE]);
        }

        let name = match directory_entry_name(i as usize) {
            Some(name) => name,
            None => break,
        };

        let mut entry = DataDirectory::from_bytes(&raw, Some(offset));
        entry.name = name.to_string();
        offset += DATA_DIRECTORY_SIZE;
        entries.push(entry);

        if offset >= table_end {
            break;
        }
    }

    (entries, warnings)
}

/// One entry in the `directories` argument of parse_data_directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirSelector {
    Int(u32),
    Str(String),
}

/// A single parser call the dispatch plan asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseCall {
    pub rva: u32,
    pub size: u32,
    pub forwarded_only: bool,
    pub dllnames_only: bool,
}

/// One visited dispatch entry: the plan keeps every entry up to the
/// IndexError break, with `parse` set only when the entry is selected
/// and has a non-zero VirtualAddress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryVisit {
    pub entry_name: &'static str,
    pub index: u32,
    pub parse: Option<ParseCall>,
}

/// Compute the parse_data_directories plan for a DATA_DIRECTORY table.
///
/// `entries` holds (VirtualAddress, Size) per table slot in order.
/// `directories` is the selective list (None means all); an index is
/// selected when it appears in the list as an int. Entries past the
/// end of the table break the loop, as in the original.
pub fn visit_data_directories(
    entries: &[(u32, u32)],
    directories: Option<&[DirSelector]>,
    forwarded_exports_only: bool,
    import_dllnames_only: bool,
) -> Vec<DirectoryVisit> {
    let mut visits: Vec<DirectoryVisit> = Vec::new();

    for (entry_name, index) in DIRECTORY_PARSING_ORDER {
        let index_usize = *index as usize;

        if index_usize >= entries.len() {
            break;
        }

        let (rva, size) = entries[index_usize];
        let selected = match directories {
            None => true,
            Some(selectors) => selectors
                .iter()
                .any(|selector| matches!(selector, DirSelector::Int(value) if *value == *index)),
        };

        let parse = if selected && rva != 0 {
            Some(ParseCall {
                rva,
                size,
                forwarded_only: forwarded_exports_only
                    && *entry_name == "IMAGE_DIRECTORY_ENTRY_EXPORT",
                dllnames_only: import_dllnames_only
                    && *entry_name == "IMAGE_DIRECTORY_ENTRY_IMPORT",
            })
        } else {
            None
        };

        visits.push(DirectoryVisit {
            entry_name,
            index: *index,
            parse,
        });
    }

    visits
}

fn parse_directories_arg(
    py: Python<'_>,
    directories: Option<&Bound<'_, PyAny>>,
) -> PyResult<(Option<Vec<DirSelector>>, Py<PyAny>, bool)> {
    let directories = match directories {
        None => return Ok((None, py.None(), false)),
        Some(value) => value,
    };

    if directories.is_none() {
        return Ok((None, py.None(), false));
    }

    if let Ok(value) = directories.extract::<u32>() {
        let list = PyList::new(py, [value])?;
        return Ok((
            Some(vec![DirSelector::Int(value)]),
            list.into_any().into(),
            true,
        ));
    }

    if let Ok(value) = directories.extract::<String>() {
        let list = PyList::new(py, [value.clone()])?;
        return Ok((
            Some(vec![DirSelector::Str(value)]),
            list.into_any().into(),
            true,
        ));
    }

    if directories.is_instance_of::<PyList>() || directories.is_instance_of::<PyTuple>() {
        let is_list = directories.is_instance_of::<PyList>();
        let mut selectors: Vec<DirSelector> = Vec::new();

        for item in directories.try_iter()? {
            let item = item?;
            if let Ok(value) = item.extract::<u32>() {
                selectors.push(DirSelector::Int(value));
            } else if let Ok(value) = item.extract::<String>() {
                selectors.push(DirSelector::Str(value));
            }
        }

        return Ok((Some(selectors), directories.clone().unbind(), is_list));
    }

    let list = PyList::new(py, [directories.clone().unbind()])?;
    Ok((Some(Vec::new()), list.into_any().into(), true))
}

pub(crate) fn pe_format_error_message(py: Python<'_>, error: &PyErr) -> String {
    match error
        .value(py)
        .call_method0("__str__")
        .and_then(|text| text.extract::<String>())
    {
        Ok(message) => message,
        Err(_) => format!("{}", error),
    }
}

/// Python wrapper for parse_data_directory_table.
#[pyfunction]
#[pyo3(name = "parse_data_directory_table")]
fn parse_data_directory_table_py(
    py: Python<'_>,
    data: &[u8],
    optional_header_offset: usize,
    optional_header_size: usize,
    size_of_optional_header: u32,
    number_of_rva_and_sizes: u32,
) -> PyResult<(Vec<Py<DataDirectory>>, Vec<String>)> {
    let (entries, warnings) = parse_data_directory_table(
        data,
        optional_header_offset,
        optional_header_size,
        size_of_optional_header,
        number_of_rva_and_sizes,
    );
    let mut py_entries: Vec<Py<DataDirectory>> = Vec::with_capacity(entries.len());

    for entry in entries {
        py_entries.push(Py::new(py, entry)?);
    }

    Ok((py_entries, warnings))
}

/// Execute the parse_data_directories dispatch against caller parsers.
///
/// `data_directory` is the OPTIONAL_HEADER.DATA_DIRECTORY list (entries
/// are read through their VirtualAddress / Size attributes, so generic
/// Structure entries work too). `parsers` maps directory entry names
/// to callables taking (rva, size); the export parser is instead
/// called with forwarded_only=True when forwarded_exports_only is set,
/// and the import parser with dllnames_only=True when
/// import_dllnames_only is set.
///
/// Returns (parsed, warnings, directories): parsed maps
/// DIRECTORY_ENTRY_* attribute names to parser results, warnings holds
/// the 'Failed to process directory ...' strings, and directories is
/// the `directories` argument after the original's removal step.
#[pyfunction]
#[pyo3(
    name = "parse_data_directories",
    signature = (data_directory, directories=None, forwarded_exports_only=false, import_dllnames_only=false, parsers=None)
)]
fn parse_data_directories_py(
    py: Python<'_>,
    data_directory: &Bound<'_, PyAny>,
    directories: Option<&Bound<'_, PyAny>>,
    forwarded_exports_only: bool,
    import_dllnames_only: bool,
    parsers: Option<&Bound<'_, PyAny>>,
) -> PyResult<(Py<PyDict>, Vec<String>, Py<PyAny>)> {
    let mut snapshots: Vec<(u32, u32)> = Vec::new();

    for item in data_directory.try_iter()? {
        let item = item?;
        let virtual_address: u32 = item.getattr("VirtualAddress")?.extract()?;
        let size: u32 = item.getattr("Size")?.extract()?;
        snapshots.push((virtual_address, size));
    }

    let (selectors, directories_obj, is_list) = parse_directories_arg(py, directories)?;
    let visits = visit_data_directories(
        &snapshots,
        selectors.as_deref(),
        forwarded_exports_only,
        import_dllnames_only,
    );

    let parsed = PyDict::new(py);
    let mut warnings: Vec<String> = Vec::new();

    for visit in visits {
        if let Some(call) = &visit.parse {
            let parser = match parsers {
                Some(parsers) => parsers.call_method1("get", (visit.entry_name, py.None()))?,
                None => py.None().into_bound(py),
            };

            if !parser.is_none() {
                let value: Option<Py<PyAny>> = if call.forwarded_only {
                    let kwargs = PyDict::new(py);
                    kwargs.set_item("forwarded_only", true)?;
                    Some(parser.call((call.rva, call.size), Some(&kwargs))?.unbind())
                } else if call.dllnames_only {
                    let kwargs = PyDict::new(py);
                    kwargs.set_item("dllnames_only", true)?;
                    Some(parser.call((call.rva, call.size), Some(&kwargs))?.unbind())
                } else {
                    match parser.call((call.rva, call.size), None) {
                        Ok(value) => Some(value.unbind()),
                        Err(error) => {
                            if is_pe_format_error(py, &error) {
                                warnings.push(format!(
                                    "Failed to process directory \"{}\": {}",
                                    visit.entry_name,
                                    pe_format_error_message(py, &error)
                                ));
                                None
                            } else {
                                return Err(error);
                            }
                        }
                    }
                };

                if let Some(value) = value {
                    let truthy = value.bind(py).is_truthy()?;

                    if truthy {
                        parsed.set_item(directory_attribute_name(visit.entry_name), value)?;
                    }
                }
            }
        }

        if is_list {
            let list_obj = directories_obj.bind(py);
            let contains_entry_name: bool = list_obj
                .call_method1("__contains__", (visit.entry_name,))?
                .extract()?;

            if contains_entry_name {
                list_obj.call_method1("remove", (visit.index,))?;
            }
        }
    }

    Ok((parsed.into(), warnings, directories_obj))
}

/// Register this slice's module-level names on the pefile_rs module.
/// DIRECTORY_ENTRY and IMAGE_NUMBEROF_DIRECTORY_ENTRIES are owned by
/// constants.rs; this registers only the DataDirectory class and the
/// two module-level functions.
pub fn register_directories(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<DataDirectory>()?;
    module.add_function(wrap_pyfunction!(parse_data_directory_table_py, module)?)?;
    module.add_function(wrap_pyfunction!(parse_data_directories_py, module)?)?;

    Ok(())
}
