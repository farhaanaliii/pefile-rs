//! DIRECTORY_ENTRY_EXPORT parsing for pefile-rs.
//!
//! Covers the original pefile surface for exports: ExportDirData (aliased
//! ExportDirectoryEntry), ExportData (including the write-back setters for
//! ordinal/address/name/forwarder), parse_export_directory, get_export_table
//! and get_exphash. The export directory struct itself is the shared
//! Structure class for IMAGE_EXPORT_DIRECTORY, so dump()/dump_dict() and
//! all_zeroes() come along for free.
//!
//! The export directory is parsed lazily: PE.__new__ parses headers and
//! sections only, and the first access that needs directory data
//! (DIRECTORY_ENTRY_EXPORT, get_warnings, get_exphash, full_load,
//! parse_data_directories, get_export_table, dump_info, dump_dict) runs
//! the directory parse. This is observationally identical to the original
//! eager parse, and it lets ExportData hold a real reference to its
//! owning PE instance. With fast_load=True no directory parsing happens
//! until full_load() or an explicit parse call, exactly like the original.

use std::collections::{HashMap, HashSet};

use pyo3::exceptions::{PyAttributeError, PyTypeError, PyUnicodeDecodeError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use crate::errors::{is_pe_format_error, pe_format_error};
use crate::imports::get_string_at_rva_rs;
use crate::pe::{get_dword_from_data, get_word_from_data, PE};
use crate::structure::{state_get_u64, Structure};

pub static IMAGE_EXPORT_DIRECTORY_FORMAT: (&str, &[&str]) = (
    "IMAGE_EXPORT_DIRECTORY",
    &[
        "I,Characteristics",
        "I,TimeDateStamp",
        "H,MajorVersion",
        "H,MinorVersion",
        "I,Name",
        "I,Base",
        "I,NumberOfFunctions",
        "I,NumberOfNames",
        "I,AddressOfFunctions",
        "I,AddressOfNames",
        "I,AddressOfNameOrdinals",
    ],
);

pub fn export_format_py(py: Python<'_>) -> PyResult<PyObject> {
    let fields: Vec<String> = IMAGE_EXPORT_DIRECTORY_FORMAT
        .1
        .iter()
        .map(|field| field.to_string())
        .collect();
    Ok((
        IMAGE_EXPORT_DIRECTORY_FORMAT.0.to_string(),
        fields,
    )
        .into_pyobject(py)?
        .into_any()
        .unbind())
}

const MAX_STRING_LENGTH: u64 = 1_048_576;
const MAX_SYMBOL_NAME_LENGTH: u64 = 512;

fn add_warning(pe: &PE, warning: String) {
    let inner = pe.inner.lock().unwrap();
    inner.state.add_warning(warning);
}

fn struct_u64(py: Python<'_>, s: &Py<Structure>, name: &str) -> PyResult<u64> {
    s.bind(py).getattr(name)?.extract::<u64>()
}

fn struct_all_zeroes(py: Python<'_>, s: &Py<Structure>) -> PyResult<bool> {
    s.bind(py).call_method0("all_zeroes")?.extract::<bool>()
}

fn is_valid_function_name(name: &[u8]) -> bool {
    name.iter().all(|&c| c.is_ascii_alphanumeric() || c.is_ascii_punctuation())
}

fn decode_utf8_strict(data: &[u8]) -> PyResult<String> {
    match std::str::from_utf8(data) {
        Ok(s) => Ok(s.to_string()),
        Err(err) => Err(PyUnicodeDecodeError::new_err((
            "utf-8",
            data.to_vec(),
            err.valid_up_to(),
            err.valid_up_to() + 1,
            "invalid utf-8",
        ))),
    }
}

fn py_bytes_repr(data: &[u8]) -> String {
    let use_double = data.contains(&b'\'') && !data.contains(&b'"');
    let quote: u8 = if use_double { b'"' } else { b'\'' };
    let mut out = String::from("b");
    out.push(quote as char);
    for &c in data {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7e => {
                if c == quote {
                    out.push('\\');
                }
                out.push(c as char);
            }
            _ => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push(quote as char);
    out
}

fn length_until_eof(pe: &PE, py: Python<'_>, rva: u64) -> PyResult<i64> {
    let offset = pe.get_offset_from_rva_impl(py, rva)?;
    let data_len = pe.inner.lock().unwrap().state.data_len() as i64;
    Ok(data_len - offset as i64)
}

#[pyclass(name = "ExportDirData", module = "pefile_rs")]
pub struct ExportDirData {
    struct_: Py<Structure>,
    symbols: Vec<Py<ExportData>>,
    name: Option<Vec<u8>>,
}

#[pymethods]
impl ExportDirData {
    #[getter]
    #[pyo3(name = "struct")]
    fn struct_(&self, py: Python<'_>) -> Py<Structure> {
        self.struct_.clone_ref(py)
    }

    #[getter]
    fn symbols(&self, py: Python<'_>) -> Vec<Py<ExportData>> {
        self.symbols.iter().map(|s| s.clone_ref(py)).collect()
    }

    #[getter]
    fn name(&self) -> Option<Vec<u8>> {
        self.name.clone()
    }
}

#[pyclass(name = "ExportData", module = "pefile_rs")]
pub struct ExportData {
    pe: Option<Py<PE>>,
    ordinal: u32,
    ordinal_offset: Option<u64>,
    address: u32,
    address_offset: Option<u64>,
    name: Option<Vec<u8>>,
    name_offset: Option<u64>,
    forwarder: Option<Vec<u8>>,
    forwarder_offset: Option<u64>,
}

impl ExportData {
    fn write_back_bytes(
        &mut self,
        py: Python<'_>,
        value: Bound<'_, PyAny>,
        current: &Option<Vec<u8>>,
        offset: Option<u64>,
        too_long_message: &'static str,
        missing_offset_message: &'static str,
    ) -> PyResult<Vec<u8>> {
        let current = match current {
            Some(value) => value,
            None => {
                return Err(PyTypeError::new_err(
                    "object of type 'NoneType' has no len()",
                ));
            }
        };
        let new_bytes: Vec<u8> = match value.extract::<Vec<u8>>() {
            Ok(bytes) => bytes,
            Err(_) => {
                let length = value
                    .call_method0("__len__")
                    .and_then(|length| length.extract::<usize>())
                    .map_err(|_| PyTypeError::new_err("object has no len()"))?;
                if length > current.len() {
                    return Err(pe_format_error(too_long_message));
                }
                return Err(PyTypeError::new_err("data should be of type: bytes"));
            }
        };
        if new_bytes.len() > current.len() {
            return Err(pe_format_error(too_long_message));
        }
        let offset = match offset {
            Some(value) => value,
            None => {
                return Err(PyAttributeError::new_err(missing_offset_message));
            }
        };
        let pe = match &self.pe {
            Some(value) => value.clone_ref(py),
            None => {
                return Err(PyAttributeError::new_err(
                    "'ExportData' object has no attribute 'pe'",
                ));
            }
        };
        let mut padded = new_bytes.clone();
        padded.resize(current.len(), 0);
        pe.bind(py)
            .borrow()
            .set_bytes_at_offset_impl(py, offset as i64, &padded)?;
        Ok(new_bytes)
    }
}

#[pymethods]
impl ExportData {
    #[getter]
    fn pe(&self, py: Python<'_>) -> Option<Py<PE>> {
        self.pe.as_ref().map(|pe| pe.clone_ref(py))
    }

    #[setter]
    fn set_pe(&mut self, value: Option<Py<PE>>) {
        self.pe = value;
    }

    #[getter]
    fn ordinal(&self) -> u32 {
        self.ordinal
    }

    #[setter]
    fn set_ordinal(&mut self, py: Python<'_>, value: u16) -> PyResult<()> {
        let pe = match &self.pe {
            Some(value) => value.clone_ref(py),
            None => {
                return Err(PyAttributeError::new_err(
                    "'ExportData' object has no attribute 'pe'",
                ));
            }
        };
        let offset = match self.ordinal_offset {
            Some(value) => value,
            None => {
                return Err(PyAttributeError::new_err(
                    "'ExportData' object has no attribute 'ordinal_offset'",
                ));
            }
        };
        pe.bind(py)
            .borrow()
            .set_bytes_at_offset_impl(py, offset as i64, &value.to_le_bytes())?;
        self.ordinal = value as u32;
        Ok(())
    }

    #[getter]
    fn address(&self) -> u32 {
        self.address
    }

    #[setter]
    fn set_address(&mut self, py: Python<'_>, value: u32) -> PyResult<()> {
        let pe = match &self.pe {
            Some(value) => value.clone_ref(py),
            None => {
                return Err(PyAttributeError::new_err(
                    "'ExportData' object has no attribute 'pe'",
                ));
            }
        };
        let offset = match self.address_offset {
            Some(value) => value,
            None => {
                return Err(PyAttributeError::new_err(
                    "'ExportData' object has no attribute 'address_offset'",
                ));
            }
        };
        pe.bind(py)
            .borrow()
            .set_bytes_at_offset_impl(py, offset as i64, &value.to_le_bytes())?;
        self.address = value;
        Ok(())
    }

    #[getter]
    fn name(&self) -> Option<Vec<u8>> {
        self.name.clone()
    }

    #[setter]
    fn set_name(&mut self, py: Python<'_>, value: Bound<'_, PyAny>) -> PyResult<()> {
        let current = self.name.clone();
        let offset = self.name_offset;
        let new_name = self.write_back_bytes(
            py,
            value,
            &current,
            offset,
            "The export name provided is longer than the existing one.",
            "'ExportData' object has no attribute 'name_offset'",
        )?;
        self.name = Some(new_name);
        Ok(())
    }

    #[getter]
    fn forwarder(&self) -> Option<Vec<u8>> {
        self.forwarder.clone()
    }

    #[setter]
    fn set_forwarder(&mut self, py: Python<'_>, value: Bound<'_, PyAny>) -> PyResult<()> {
        let current = self.forwarder.clone();
        let offset = self.forwarder_offset;
        let new_forwarder = self.write_back_bytes(
            py,
            value,
            &current,
            offset,
            "The forwarder name provided is longer than the existing one.",
            "'ExportData' object has no attribute 'forwarder_offset'",
        )?;
        self.forwarder = Some(new_forwarder);
        Ok(())
    }

    #[getter]
    fn ordinal_offset(&self) -> Option<u64> {
        self.ordinal_offset
    }

    #[setter]
    fn set_ordinal_offset(&mut self, value: Option<u64>) {
        self.ordinal_offset = value;
    }

    #[getter]
    fn address_offset(&self) -> Option<u64> {
        self.address_offset
    }

    #[setter]
    fn set_address_offset(&mut self, value: Option<u64>) {
        self.address_offset = value;
    }

    #[getter]
    fn name_offset(&self) -> Option<u64> {
        self.name_offset
    }

    #[setter]
    fn set_name_offset(&mut self, value: Option<u64>) {
        self.name_offset = value;
    }

    #[getter]
    fn forwarder_offset(&self) -> Option<u64> {
        self.forwarder_offset
    }

    #[setter]
    fn set_forwarder_offset(&mut self, value: Option<u64>) {
        self.forwarder_offset = value;
    }
}

impl PE {
    pub fn parse_export_directory_impl(
        &self,
        py: Python<'_>,
        pe_obj: Option<Py<PE>>,
        rva: u64,
        size: u64,
        forwarded_only: bool,
    ) -> PyResult<Option<Py<ExportDirData>>> {
        let export_dir = {
            let raw = match self.get_data_impl(py, rva, Some(40)) {
                Ok(data) => data,
                Err(err) => {
                    if is_pe_format_error(py, &err) {
                        add_warning(
                            self,
                            format!("Error parsing export directory at RVA: {rva:#x}"),
                        );
                        return Ok(None);
                    }
                    return Err(err);
                }
            };
            let file_offset = match self.get_offset_from_rva_impl(py, rva) {
                Ok(offset) => offset,
                Err(err) => {
                    if is_pe_format_error(py, &err) {
                        add_warning(
                            self,
                            format!("Error parsing export directory at RVA: {rva:#x}"),
                        );
                        return Ok(None);
                    }
                    return Err(err);
                }
            };
            match self.unpack_data(py, IMAGE_EXPORT_DIRECTORY_FORMAT, &raw, file_offset)? {
                Some(export_dir) => export_dir,
                None => return Ok(None),
            }
        };
        let name_rva = struct_u64(py, &export_dir, "Name")? as u32;
        let base = struct_u64(py, &export_dir, "Base")? as u32;
        let number_of_functions = struct_u64(py, &export_dir, "NumberOfFunctions")? as u32;
        let number_of_names = struct_u64(py, &export_dir, "NumberOfNames")? as u32;
        let address_of_functions = struct_u64(py, &export_dir, "AddressOfFunctions")? as u32;
        let address_of_names = struct_u64(py, &export_dir, "AddressOfNames")? as u32;
        let address_of_name_ordinals =
            struct_u64(py, &export_dir, "AddressOfNameOrdinals")? as u32;
        let all_zeroes = struct_all_zeroes(py, &export_dir)?;

        let (names_table, ordinals_table, functions_table) = {
            let fetched: PyResult<(Vec<u8>, Vec<u8>, Vec<u8>)> = (|| {
                let until_eof = length_until_eof(self, py, address_of_names as u64)?;
                let names_len = until_eof
                    .min(number_of_names as i64 * 4)
                    .max(0) as usize;
                let names = self.get_data_impl(
                    py,
                    address_of_names as u64,
                    Some(names_len as u64),
                )?;
                let until_eof =
                    length_until_eof(self, py, address_of_name_ordinals as u64)?;
                let ordinals_len = until_eof
                    .min(number_of_names as i64 * 4)
                    .max(0) as usize;
                let ordinals = self.get_data_impl(
                    py,
                    address_of_name_ordinals as u64,
                    Some(ordinals_len as u64),
                )?;
                let until_eof =
                    length_until_eof(self, py, address_of_functions as u64)?;
                let functions_len = until_eof
                    .min(number_of_functions as i64 * 4)
                    .max(0) as usize;
                let functions = self.get_data_impl(
                    py,
                    address_of_functions as u64,
                    Some(functions_len as u64),
                )?;
                Ok((names, ordinals, functions))
            })();
            match fetched {
                Ok(tables) => tables,
                Err(err) => {
                    if is_pe_format_error(py, &err) {
                        add_warning(
                            self,
                            format!("Error parsing export directory at RVA: {rva:#x}"),
                        );
                        return Ok(None);
                    }
                    return Err(err);
                }
            }
        };

        let mut exports: Vec<Py<ExportData>> = Vec::new();
        let mut max_failed_entries_before_giving_up: i32 = 10;

        let section = self.get_section_by_rva_impl(py, address_of_names as u64)?;
        let mut safety_boundary: i64 = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_len() as i64
        };
        if let Some(section) = section {
            let section_data: Vec<u8> = section
                .bind(py)
                .call_method("get_data", (), None)?
                .extract()?;
            let virtual_address = state_get_u64(
                py,
                &section.bind(py).borrow().state.lock().unwrap(),
                "VirtualAddress",
            )?;
            safety_boundary = virtual_address as i64 + section_data.len() as i64
                - address_of_names as i64;
        }

        let mut symbol_counts: HashMap<(Vec<u8>, u32), usize> = HashMap::new();
        let mut export_parsing_loop_completed_normally = true;
        let name_loop_end = (number_of_names as i64).min(safety_boundary / 4);
        let mut i: i64 = 0;
        while i < name_loop_end {
            let symbol_ordinal =
                get_word_from_data(&ordinals_table, i as u64).map(|v| v as u16);
            let symbol_address = match symbol_ordinal {
                Some(ordinal) if (ordinal as usize) * 4 < functions_table.len() => {
                    get_dword_from_data(&functions_table, ordinal as u64)
                }
                _ => return Ok(None),
            };
            let symbol_address = match symbol_address {
                None => {
                    i += 1;
                    continue;
                }
                Some(0) => {
                    i += 1;
                    continue;
                }
                Some(address) => address,
            };

            let (forwarder_str, forwarder_offset): (Option<Vec<u8>>, Option<u64>);
            if rva <= symbol_address as u64 && (symbol_address as u64) < rva + size {
                forwarder_str = Some(
                    get_string_at_rva_rs(self, py, symbol_address as u64, MAX_STRING_LENGTH)?
                        .unwrap_or_default(),
                );
                match self.get_offset_from_rva_impl(py, symbol_address as u64) {
                    Ok(offset) => forwarder_offset = Some(offset),
                    Err(_) => {
                        i += 1;
                        continue;
                    }
                }
            } else {
                if forwarded_only {
                    i += 1;
                    continue;
                }
                forwarder_str = None;
                forwarder_offset = None;
            }

            let symbol_name_address_raw =
                get_dword_from_data(&names_table, i as u64);
            let symbol_name: Option<Vec<u8>>;
            let symbol_name_address: Option<u32>;
            match symbol_name_address_raw {
                None => {
                    max_failed_entries_before_giving_up -= 1;
                    if max_failed_entries_before_giving_up <= 0 {
                        export_parsing_loop_completed_normally = false;
                        break;
                    }
                    symbol_name = None;
                    symbol_name_address = None;
                }
                Some(address) => {
                    symbol_name = Some(
                        get_string_at_rva_rs(self, py, address as u64, MAX_SYMBOL_NAME_LENGTH)?
                            .unwrap_or_default(),
                    );
                    symbol_name_address = Some(address);
                }
            }
            let valid = match &symbol_name {
                Some(name) => is_valid_function_name(name),
                None => false,
            };
            if !valid {
                export_parsing_loop_completed_normally = false;
                break;
            }
            let symbol_name_address = match symbol_name_address {
                Some(address) => address,
                None => {
                    export_parsing_loop_completed_normally = false;
                    break;
                }
            };
            let symbol_name_offset: u64;
            match self.get_offset_from_rva_impl(py, symbol_name_address as u64) {
                Ok(offset) => symbol_name_offset = offset,
                Err(_) => {
                    max_failed_entries_before_giving_up -= 1;
                    if max_failed_entries_before_giving_up <= 0 {
                        export_parsing_loop_completed_normally = false;
                        break;
                    }
                    match self.get_offset_from_rva_impl(py, symbol_name_address as u64) {
                        Ok(offset) => symbol_name_offset = offset,
                        Err(_) => {
                            max_failed_entries_before_giving_up -= 1;
                            if max_failed_entries_before_giving_up <= 0 {
                                export_parsing_loop_completed_normally = false;
                                break;
                            }
                            i += 1;
                            continue;
                        }
                    }
                }
            }

            let symbol_name = match symbol_name {
                Some(name) => name,
                None => {
                    export_parsing_loop_completed_normally = false;
                    break;
                }
            };
            let symbol_ordinal = match symbol_ordinal {
                Some(ordinal) => ordinal,
                None => return Ok(None),
            };
            let count = symbol_counts
                .entry((symbol_name.clone(), symbol_address))
                .or_insert(0);
            *count += 1;
            if *count > 10 {
                add_warning(
                    self,
                    format!(
                        "Export directory contains more than 10 repeated entries ({}, {:#02x}). Assuming corrupt.",
                        py_bytes_repr(&symbol_name),
                        symbol_address
                    ),
                );
                break;
            }
            if symbol_counts.len() as u64 > {
                let inner = self.inner.lock().unwrap();
                inner.max_symbol_exports
            } {
                add_warning(
                    self,
                    format!(
                        "Export directory contains more than {} symbol entries. Assuming corrupt.",
                        {
                            let inner = self.inner.lock().unwrap();
                            inner.max_symbol_exports
                        }
                    ),
                );
                break;
            }

            let ordinal_offset = self.get_offset_from_rva_impl(
                py,
                address_of_name_ordinals.wrapping_add(2 * i as u32) as u64,
            )?;
            let address_offset = self.get_offset_from_rva_impl(
                py,
                address_of_functions.wrapping_add(4 * symbol_ordinal as u32) as u64,
            )?;
            exports.push(Py::new(
                py,
                ExportData {
                    pe: pe_obj.clone(),
                    ordinal: base.wrapping_add(symbol_ordinal as u32),
                    ordinal_offset: Some(ordinal_offset),
                    address: symbol_address,
                    address_offset: Some(address_offset),
                    name: Some(symbol_name),
                    name_offset: Some(symbol_name_offset),
                    forwarder: forwarder_str,
                    forwarder_offset,
                },
            )?);
            i += 1;
        }

        if !export_parsing_loop_completed_normally {
            add_warning(
                self,
                format!(
                    "RVA AddressOfNames in the export directory points to an invalid address: {address_of_names:x}"
                ),
            );
        }

        let ordinals: HashSet<u32> = exports
            .iter()
            .map(|export| export.bind(py).borrow().ordinal)
            .collect();

        max_failed_entries_before_giving_up = 10;
        let section = self.get_section_by_rva_impl(py, address_of_functions as u64)?;
        let mut safety_boundary: i64 = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_len() as i64
        };
        if let Some(section) = section {
            let section_data: Vec<u8> = section
                .bind(py)
                .call_method("get_data", (), None)?
                .extract()?;
            let virtual_address = state_get_u64(
                py,
                &section.bind(py).borrow().state.lock().unwrap(),
                "VirtualAddress",
            )?;
            safety_boundary = virtual_address as i64 + section_data.len() as i64
                - address_of_functions as i64;
        }

        let mut symbol_counts: HashMap<u32, usize> = HashMap::new();
        let mut export_parsing_loop_completed_normally = true;
        let function_loop_end =
            (number_of_functions as i64).min(safety_boundary / 4);
        let mut idx: i64 = 0;
        while idx < function_loop_end {
            let ordinal = base.wrapping_add(idx as u32);
            if !ordinals.contains(&ordinal) {
                let symbol_address = get_dword_from_data(&functions_table, idx as u64);
                let symbol_address = match symbol_address {
                    None => {
                        max_failed_entries_before_giving_up -= 1;
                        if max_failed_entries_before_giving_up <= 0 {
                            export_parsing_loop_completed_normally = false;
                            break;
                        }
                        idx += 1;
                        continue;
                    }
                    Some(0) => {
                        idx += 1;
                        continue;
                    }
                    Some(address) => address,
                };

                let forwarder_str = if rva <= symbol_address as u64
                    && (symbol_address as u64) < rva + size
                {
                    Some(
                        get_string_at_rva_rs(self, py, symbol_address as u64, MAX_STRING_LENGTH)?
                            .unwrap_or_default(),
                    )
                } else {
                    None
                };

                let count = symbol_counts.entry(symbol_address).or_insert(0);
                *count += 1;
                if *count > {
                    let inner = self.inner.lock().unwrap();
                    inner.max_repeated_symbol
                } as usize {
                    add_warning(
                        self,
                        format!(
                            "Export directory contains more than {} repeated ordinal entries ({:#x}). Assuming corrupt.",
                            {
                                let inner = self.inner.lock().unwrap();
                                inner.max_repeated_symbol
                            },
                            symbol_address
                        ),
                    );
                    break;
                }
                if symbol_counts.len() as u64 > {
                    let inner = self.inner.lock().unwrap();
                    inner.max_symbol_exports
                } {
                    add_warning(
                        self,
                        format!(
                            "Export directory contains more than {} ordinal entries. Assuming corrupt.",
                            {
                                let inner = self.inner.lock().unwrap();
                                inner.max_symbol_exports
                            }
                        ),
                    );
                    break;
                }

                exports.push(Py::new(
                    py,
                    ExportData {
                        pe: None,
                        ordinal,
                        ordinal_offset: None,
                        address: symbol_address,
                        address_offset: None,
                        name: None,
                        name_offset: None,
                        forwarder: forwarder_str,
                        forwarder_offset: None,
                    },
                )?);
            }
            idx += 1;
        }

        if !export_parsing_loop_completed_normally {
            add_warning(
                self,
                format!(
                    "RVA AddressOfFunctions in the export directory points to an invalid address: {address_of_functions:x}"
                ),
            );
            return Ok(None);
        }

        if exports.is_empty() && all_zeroes {
            return Ok(None);
        }
        let dll_name = get_string_at_rva_rs(self, py, name_rva as u64, MAX_STRING_LENGTH)?
            .unwrap_or_default();
        Ok(Some(Py::new(
            py,
            ExportDirData {
                struct_: export_dir,
                symbols: exports,
                name: Some(dll_name),
            },
        )?))
    }

    pub fn get_exphash_impl(&self, py: Python<'_>) -> PyResult<String> {
        use digest::Digest as _;
        let export = {
            let inner = self.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_EXPORT").cloned()
        };
        let Some(export) = export else {
            return Ok(String::new());
        };
        let symbols: Vec<Py<ExportData>> = export.bind(py).getattr("symbols")?.extract()?;
        if symbols.is_empty() {
            return Ok(String::new());
        }
        let mut names: Vec<String> = Vec::new();
        for symbol in &symbols {
            let name: Option<Vec<u8>> = symbol.bind(py).getattr("name")?.extract()?;
            if let Some(name) = name {
                names.push(String::from_utf8(name)?.to_lowercase());
            }
        }
        if names.is_empty() {
            return Ok(String::new());
        }
        Ok(format!(
            "{:x}",
            md5::Md5::digest(names.join(",").as_bytes())
        ))
    }
}

fn fixup_export_pe(pe: &PE, py: Python<'_>, pe_obj: Py<PE>) -> PyResult<()> {
    let export = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_EXPORT").cloned()
    };
    let Some(export) = export else {
        return Ok(());
    };
    let export_dir: Py<ExportDirData> = export.extract(py)?;
    let symbols = {
        let borrowed = export_dir.bind(py).borrow();
        borrowed.symbols.clone()
    };
    for symbol in &symbols {
        let mut borrowed = symbol.bind(py).borrow_mut();
        if borrowed.pe.is_none() {
            borrowed.pe = Some(pe_obj.clone_ref(py));
        }
    }
    Ok(())
}

pub(crate) fn ensure_export_directory_parsed(
    pe: &PE,
    py: Python<'_>,
    pe_obj: Option<Py<PE>>,
) -> PyResult<()> {
    let (attempted, has_export, fast_load) = {
        let inner = pe.inner.lock().unwrap();
        (
            inner.export_parse_attempted,
            inner.extra.contains_key("DIRECTORY_ENTRY_EXPORT"),
            inner.fast_load,
        )
    };
    if fast_load {
        return Ok(());
    }
    if !attempted && !has_export {
        {
            let mut inner = pe.inner.lock().unwrap();
            inner.export_parse_attempted = true;
        }
        pe.parse_data_directories_impl_with_pe(py, Some(vec![0]), false, false, pe_obj.clone())?;
    }
    if let Some(pe_obj) = pe_obj {
        fixup_export_pe(pe, py, pe_obj)?;
    }
    Ok(())
}

#[pymethods]
impl PE {
    #[getter("DIRECTORY_ENTRY_EXPORT")]
    fn directory_entry_export(
        slf: &Bound<'_, Self>,
        py: Python<'_>,
    ) -> PyResult<Py<ExportDirData>> {
        let pe_obj: Py<PE> = slf.clone().unbind();
        ensure_export_directory_parsed(&slf.borrow(), py, Some(pe_obj))?;
        let export = {
            let borrowed = slf.borrow();
            let inner = borrowed.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_EXPORT").cloned()
        };
        match export {
            Some(value) => Ok(value
                .clone_ref(py)
                .extract::<Py<ExportDirData>>(py)?),
            None => Err(PyAttributeError::new_err(
                "'PE' object has no attribute 'DIRECTORY_ENTRY_EXPORT'",
            )),
        }
    }

    fn get_export_table(
        slf: &Bound<'_, Self>,
        py: Python<'_>,
    ) -> PyResult<Option<Py<ExportDirData>>> {
        let pe_obj: Py<PE> = slf.clone().unbind();
        ensure_export_directory_parsed(&slf.borrow(), py, Some(pe_obj))?;
        let export = {
            let borrowed = slf.borrow();
            let inner = borrowed.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_EXPORT").cloned()
        };
        match export {
            Some(value) => Ok(Some(
                value.clone_ref(py).extract::<Py<ExportDirData>>(py)?,
            )),
            None => Ok(None),
        }
    }

    #[pyo3(signature = (rva, size, forwarded_only=false))]
    fn parse_export_directory(
        slf: &Bound<'_, Self>,
        py: Python<'_>,
        rva: u64,
        size: u64,
        forwarded_only: bool,
    ) -> PyResult<Option<Py<ExportDirData>>> {
        let pe_obj: Py<PE> = slf.clone().unbind();
        let borrowed = pe_obj.bind(py).borrow();
        borrowed.parse_export_directory_impl(py, Some(pe_obj.clone_ref(py)), rva, size, forwarded_only)
    }

    fn get_exphash(slf: &Bound<'_, Self>, py: Python<'_>) -> PyResult<String> {
        let pe_obj: Py<PE> = slf.clone().unbind();
        ensure_export_directory_parsed(&slf.borrow(), py, Some(pe_obj))?;
        slf.borrow().get_exphash_impl(py)
    }
}

pub fn dump_export_info(pe: &PE, py: Python<'_>, dump: &mut crate::pe::Dump, encoding: &str) -> PyResult<()> {
    let export = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_EXPORT").cloned()
    };
    let Some(export) = export else {
        return Ok(());
    };
    dump.add_header("Exported symbols");
    let export_struct: Py<Structure> = export.bind(py).getattr("struct")?.extract()?;
    let lines: Vec<String> = export_struct.bind(py).call_method0("dump")?.extract()?;
    dump.add_lines(lines, 0);
    dump.add_newline();
    dump.add_line(format!("{:10}   {:10}  Name", "Ordinal", "RVA"), 0);
    let symbols: Vec<Py<ExportData>> = export.bind(py).getattr("symbols")?.extract()?;
    for symbol in &symbols {
        let ordinal: u32 = symbol.bind(py).getattr("ordinal")?.extract()?;
        let address: u32 = symbol.bind(py).getattr("address")?.extract()?;
        let name: Option<Vec<u8>> = symbol.bind(py).getattr("name")?.extract()?;
        let forwarder: Option<Vec<u8>> = symbol.bind(py).getattr("forwarder")?.extract()?;
        let display_name = match &name {
            Some(name) if !name.is_empty() => decode_utf8_strict(name)?,
            _ => "None".to_string(),
        };
        dump.add(
            format!("{ordinal:<10} 0x{address:08X}    {display_name}"),
            0,
        );
        match forwarder {
            Some(forwarder) if !forwarder.is_empty() => dump.add_line(
                format!(
                    " forwarder: {}",
                    crate::resources::decode_bytes_with_encoding(&forwarder, encoding)
                ),
                0,
            ),
            _ => dump.add_newline(),
        }
    }
    dump.add_newline();
    Ok(())
}

pub fn dump_export_dict(pe: &PE, py: Python<'_>, dict: &Bound<'_, PyDict>) -> PyResult<()> {
    let export = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_EXPORT").cloned()
    };
    let Some(export) = export else {
        return Ok(());
    };
    let list = PyList::empty(py);
    let export_struct: Py<Structure> = export.bind(py).getattr("struct")?.extract()?;
    list.append(export_struct.bind(py).call_method0("dump_dict")?)?;
    let symbols: Vec<Py<ExportData>> = export.bind(py).getattr("symbols")?.extract()?;
    for symbol in &symbols {
        let symbol_dict = PyDict::new(py);
        let ordinal: u32 = symbol.bind(py).getattr("ordinal")?.extract()?;
        let address: u32 = symbol.bind(py).getattr("address")?.extract()?;
        let name: Option<Vec<u8>> = symbol.bind(py).getattr("name")?.extract()?;
        let forwarder: Option<Vec<u8>> = symbol.bind(py).getattr("forwarder")?.extract()?;
        symbol_dict.set_item("Ordinal", ordinal)?;
        symbol_dict.set_item("RVA", address)?;
        symbol_dict.set_item("Name", name)?;
        if let Some(forwarder) = forwarder.filter(|f| !f.is_empty()) {
            symbol_dict.set_item("forwarder", forwarder)?;
        }
        list.append(symbol_dict)?;
    }
    dict.set_item("Exported symbols", list)?;
    Ok(())
}

pub fn register_exports(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<ExportDirData>()?;
    module.add_class::<ExportData>()?;
    module.setattr("ExportDirectoryEntry", module.getattr("ExportDirData")?)?;
    module.add(
        "__IMAGE_EXPORT_DIRECTORY_format__",
        export_format_py(module.py())?,
    )?;
    Ok(())
}
