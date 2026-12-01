use std::collections::HashMap;

use pyo3::exceptions::PyAttributeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList};

use crate::errors::pe_format_error;
use crate::pe::{get_string_from_data, PE};
use crate::structure::{state_get_u64, Structure};

pub static IMAGE_BOUND_IMPORT_DESCRIPTOR_FORMAT: (&str, &[&str]) = (
    "IMAGE_BOUND_IMPORT_DESCRIPTOR",
    &[
        "I,TimeDateStamp",
        "H,OffsetModuleName",
        "H,NumberOfModuleForwarderRefs",
    ],
);

pub static IMAGE_BOUND_FORWARDER_REF_FORMAT: (&str, &[&str]) = (
    "IMAGE_BOUND_FORWARDER_REF",
    &["I,TimeDateStamp", "H,OffsetModuleName", "H,Reserved"],
);

const BOUND_IMPORT_DESCRIPTOR_SIZE: u64 = 8;
const MAX_STRING_LENGTH: usize = 1_048_576;

fn file_slice(data: &[u8], start: u64, len: u64) -> Vec<u8> {
    let start = start as usize;
    if start >= data.len() {
        return Vec::new();
    }
    let end = (start + len as usize).min(data.len());
    data[start..end].to_vec()
}

fn string_at_offset(data: &[u8], offset: u64) -> Vec<u8> {
    let offset = offset as usize;
    if offset >= data.len() {
        return Vec::new();
    }
    let end = (offset + MAX_STRING_LENGTH).min(data.len());
    get_string_from_data(0, &data[offset..end])
}

fn is_printable(name: &[u8]) -> bool {
    name.iter()
        .all(|b| (0x09..=0x0d).contains(b) || (0x20..=0x7e).contains(b))
}

fn struct_u64(struct_obj: &Py<Structure>, py: Python<'_>, field: &str) -> PyResult<u64> {
    let borrowed = struct_obj.bind(py).borrow();
    let state = borrowed.state.lock().unwrap();
    state_get_u64(py, &state, field)
}

#[pyclass(name = "BoundImportDescData", module = "pefile_rs")]
pub struct BoundImportDescData {
    pub struct_obj: Py<Structure>,
    pub name: Vec<u8>,
    pub entries: Vec<Py<BoundImportRefData>>,
    pub extra: HashMap<String, PyObject>,
}

#[pymethods]
impl BoundImportDescData {
    #[new]
    fn new(
        r#struct: Py<Structure>,
        name: Vec<u8>,
        entries: Vec<Py<BoundImportRefData>>,
    ) -> Self {
        Self {
            struct_obj: r#struct,
            name,
            entries,
            extra: HashMap::new(),
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            "name" => Ok(PyBytes::new(py, &self.name).into_any().unbind()),
            "entries" => {
                let list = PyList::new(
                    py,
                    self.entries.iter().map(|e| e.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            _ => self.extra.get(name).cloned().ok_or_else(|| {
                PyAttributeError::new_err(format!(
                    "'BoundImportDescData' object has no attribute '{name}'"
                ))
            }),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            "name" => {
                self.name = value.extract::<Vec<u8>>()?;
            }
            "entries" => {
                self.entries = value.extract::<Vec<Py<BoundImportRefData>>>()?;
            }
            _ => {
                self.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        let _ = py;
        Ok(())
    }
}

#[pyclass(name = "BoundImportRefData", module = "pefile_rs")]
pub struct BoundImportRefData {
    pub struct_obj: Py<Structure>,
    pub name: Vec<u8>,
    pub extra: HashMap<String, PyObject>,
}

#[pymethods]
impl BoundImportRefData {
    #[new]
    fn new(r#struct: Py<Structure>, name: Vec<u8>) -> Self {
        Self {
            struct_obj: r#struct,
            name,
            extra: HashMap::new(),
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            "name" => Ok(PyBytes::new(py, &self.name).into_any().unbind()),
            _ => self.extra.get(name).cloned().ok_or_else(|| {
                PyAttributeError::new_err(format!(
                    "'BoundImportRefData' object has no attribute '{name}'"
                ))
            }),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            "name" => {
                self.name = value.extract::<Vec<u8>>()?;
            }
            _ => {
                self.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        let _ = py;
        Ok(())
    }
}

pub fn dump_bound_import_info(
    pe: &PE,
    py: Python<'_>,
    dump: &mut crate::pe::Dump,
    encoding: &str,
) -> PyResult<()> {
    let imports = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_BOUND_IMPORT").cloned()
    };
    let Some(imports) = imports else {
        return Ok(());
    };
    dump.add_header("Bound imports");
    for desc in imports.bind(py).try_iter()? {
        let desc = desc?;
        let desc_struct: Py<Structure> = desc.getattr("struct")?.extract()?;
        dump.add_lines(desc_struct.bind(py).call_method0("dump")?.extract()?, 0);
        let name: Vec<u8> = desc.getattr("name")?.extract()?;
        dump.add_line(
            format!(
                "DLL: {}",
                crate::resources::decode_bytes_with_encoding(&name, encoding)
            ),
            0,
        );
        dump.add_newline();
        let entries: Vec<Py<BoundImportRefData>> = desc.getattr("entries")?.extract()?;
        for entry in &entries {
            let entry_struct = entry.bind(py).borrow().struct_obj.clone_ref(py);
            dump.add_lines(entry_struct.bind(py).call_method0("dump")?.extract()?, 4);
            let entry_name = entry.bind(py).borrow().name.clone();
            dump.add_line(
                format!(
                    "DLL: {}",
                    crate::resources::decode_bytes_with_encoding(&entry_name, encoding)
                ),
                4,
            );
            dump.add_newline();
        }
    }
    Ok(())
}

pub fn dump_bound_import_dict(
    pe: &PE,
    py: Python<'_>,
    dict: &Bound<'_, pyo3::types::PyDict>,
) -> PyResult<()> {
    let imports = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_BOUND_IMPORT").cloned()
    };
    let Some(imports) = imports else {
        return Ok(());
    };
    let all = PyList::empty(py);
    for desc in imports.bind(py).try_iter()? {
        let desc = desc?;
        let desc_struct: Py<Structure> = desc.getattr("struct")?.extract()?;
        let desc_dict: Bound<'_, pyo3::types::PyDict> =
            desc_struct.bind(py).call_method0("dump_dict")?.extract()?;
        let name: Vec<u8> = desc.getattr("name")?.extract()?;
        desc_dict.set_item("DLL", PyBytes::new(py, &name))?;
        all.append(desc_dict)?;
        let entries: Vec<Py<BoundImportRefData>> = desc.getattr("entries")?.extract()?;
        for entry in &entries {
            let entry_struct = entry.bind(py).borrow().struct_obj.clone_ref(py);
            let ref_dict: Bound<'_, pyo3::types::PyDict> = entry_struct
                .bind(py)
                .call_method0("dump_dict")?
                .extract()?;
            let entry_name = entry.bind(py).borrow().name.clone();
            ref_dict.set_item("DLL", PyBytes::new(py, &entry_name))?;
        }
    }
    dict.set_item("Bound imports", all)?;
    Ok(())
}

pub fn register_bound_imports(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<BoundImportDescData>()?;
    module.add_class::<BoundImportRefData>()?;
    Ok(())
}

impl PE {
    pub fn parse_directory_bound_imports_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Vec<Py<BoundImportDescData>>>> {
        let _ = size;
        let pe_state = {
            let inner = self.inner.lock().unwrap();
            std::sync::Arc::clone(&inner.state)
        };
        let file_data = pe_state.data.read().unwrap().to_vec();
        let mut cur_rva = rva;
        let start = rva;
        let mut bound_imports: Vec<Py<BoundImportDescData>> = Vec::new();
        loop {
            let chunk = file_slice(&file_data, cur_rva, BOUND_IMPORT_DESCRIPTOR_SIZE);
            let bnd_descr = match self.unpack_data(
                py,
                IMAGE_BOUND_IMPORT_DESCRIPTOR_FORMAT,
                &chunk,
                cur_rva,
            )? {
                Some(descr) => descr,
                None => {
                    let inner = self.inner.lock().unwrap();
                    inner.state.add_warning(
                        "The Bound Imports directory exists but can't be parsed."
                            .to_string(),
                    );
                    return Ok(None);
                }
            };
            if bnd_descr
                .bind(py)
                .call_method0("all_zeroes")?
                .extract::<bool>()?
            {
                break;
            }
            cur_rva += BOUND_IMPORT_DESCRIPTOR_SIZE;
            let mut section = self.get_section_by_offset_impl(py, cur_rva)?;
            let file_offset = self.get_offset_from_rva_impl(py, cur_rva)?;
            let safety_boundary: i64 = match &section {
                None => {
                    let mut boundary = file_data.len() as i64 - file_offset as i64;
                    let sections_after: Vec<u64> = {
                        let inner = self.inner.lock().unwrap();
                        let mut values = Vec::new();
                        for section in &inner.sections {
                            let bound = section.bind(py);
                            let state = bound.borrow();
                            let locked = state.state.lock().unwrap();
                            let ptr = state_get_u64(py, &locked, "PointerToRawData")?;
                            if ptr > file_offset {
                                values.push(ptr);
                            }
                        }
                        values
                    };
                    if let Some(first) = sections_after.iter().min() {
                        if let Some(sec) = self.get_section_by_offset_impl(py, *first)? {
                            let ptr = {
                                let bound = sec.bind(py);
                                let state = bound.borrow();
                                let locked = state.state.lock().unwrap();
                                state_get_u64(py, &locked, "PointerToRawData")?
                            };
                            boundary = ptr as i64 - file_offset as i64;
                            section = Some(sec);
                        }
                    }
                    boundary
                }
                Some(section) => {
                    let ptr = {
                        let bound = section.bind(py);
                        let state = bound.borrow();
                        let locked = state.state.lock().unwrap();
                        state_get_u64(py, &locked, "PointerToRawData")?
                    };
                    let data_len = section
                        .bind(py)
                        .call_method0("get_data")?
                        .extract::<Vec<u8>>()?
                        .len() as i64;
                    ptr as i64 + data_len - file_offset as i64
                }
            };
            if section.is_none() {
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "RVA of IMAGE_BOUND_IMPORT_DESCRIPTOR points to an invalid address: {cur_rva:x}"
                ));
                return Ok(None);
            }
            let number_of_refs = struct_u64(&bnd_descr, py, "NumberOfModuleForwarderRefs")?;
            let refs = number_of_refs.min((safety_boundary / 8).max(0) as u64);
            let mut forwarder_refs: Vec<Py<BoundImportRefData>> = Vec::new();
            for _ in 0..refs {
                let chunk = file_slice(&file_data, cur_rva, BOUND_IMPORT_DESCRIPTOR_SIZE);
                let bnd_frwd_ref = match self.unpack_data(
                    py,
                    IMAGE_BOUND_FORWARDER_REF_FORMAT,
                    &chunk,
                    cur_rva,
                )? {
                    Some(entry) => entry,
                    None => {
                        return Err(pe_format_error(
                            "IMAGE_BOUND_FORWARDER_REF cannot be read",
                        ));
                    }
                };
                cur_rva += BOUND_IMPORT_DESCRIPTOR_SIZE;
                let offset = start + struct_u64(&bnd_frwd_ref, py, "OffsetModuleName")?;
                let name_str = string_at_offset(&file_data, offset);
                if !name_str.is_empty() && (name_str.len() > 256 || !is_printable(&name_str)) {
                    break;
                }
                forwarder_refs.push(Py::new(
                    py,
                    BoundImportRefData {
                        struct_obj: bnd_frwd_ref,
                        name: name_str,
                        extra: HashMap::new(),
                    },
                )?);
            }
            let offset = start + struct_u64(&bnd_descr, py, "OffsetModuleName")?;
            let name_str = string_at_offset(&file_data, offset);
            if !name_str.is_empty() && (name_str.len() > 256 || !is_printable(&name_str)) {
                break;
            }
            if name_str.is_empty() {
                break;
            }
            bound_imports.push(Py::new(
                py,
                BoundImportDescData {
                    struct_obj: bnd_descr,
                    name: name_str,
                    entries: forwarder_refs,
                    extra: HashMap::new(),
                },
            )?);
        }
        Ok(Some(bound_imports))
    }
}
