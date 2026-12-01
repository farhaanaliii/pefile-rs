use std::collections::{HashMap, HashSet};

use pyo3::exceptions::PyAttributeError;
use pyo3::prelude::*;
use pyo3::types::PyList;

use crate::pe::PE;
use crate::structure::{
    build_bitfields_state, state_get_u64, unpack_state, Structure, StructureWithBitfields,
};

pub static IMAGE_BASE_RELOCATION_FORMAT: (&str, &[&str]) = (
    "IMAGE_BASE_RELOCATION",
    &["I,VirtualAddress", "I,SizeOfBlock"],
);

pub static IMAGE_BASE_RELOCATION_ENTRY_FORMAT: (&str, &[&str]) =
    ("IMAGE_BASE_RELOCATION_ENTRY", &["H,Data"]);

#[pyclass(name = "BaseRelocationData", module = "pefile_rs")]
pub struct BaseRelocationData {
    pub struct_obj: Py<Structure>,
    pub entries: Vec<Py<RelocationData>>,
    pub extra: HashMap<String, PyObject>,
}

#[pymethods]
impl BaseRelocationData {
    #[new]
    fn new(r#struct: Py<Structure>, entries: Vec<Py<RelocationData>>) -> Self {
        Self {
            struct_obj: r#struct,
            entries,
            extra: HashMap::new(),
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            "entries" => {
                let list = PyList::new(
                    py,
                    self.entries.iter().map(|e| e.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            _ => self
                .extra
                .get(name)
                .cloned()
                .ok_or_else(|| {
                    PyAttributeError::new_err(format!(
                        "'BaseRelocationData' object has no attribute '{name}'"
                    ))
                }),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            "entries" => {
                self.entries = value.extract::<Vec<Py<RelocationData>>>()?;
            }
            _ => {
                self.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        let _ = py;
        Ok(())
    }
}

#[pyclass(name = "RelocationData", module = "pefile_rs")]
pub struct RelocationData {
    pub struct_obj: PyObject,
    pub base_rva: u64,
    pub rva: u64,
    pub reloc_type: Option<u64>,
    pub extra: HashMap<String, PyObject>,
}

#[pymethods]
impl RelocationData {
    #[new]
    fn new(r#struct: PyObject, base_rva: u64, rva: u64, r#type: Option<u64>) -> Self {
        Self {
            struct_obj: r#struct,
            base_rva,
            rva,
            reloc_type: r#type,
            extra: HashMap::new(),
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py)),
            "base_rva" => Ok(self.base_rva.into_pyobject(py)?.into_any().unbind()),
            "rva" => Ok(self.rva.into_pyobject(py)?.into_any().unbind()),
            "type" => match self.reloc_type {
                Some(value) => Ok(value.into_pyobject(py)?.into_any().unbind()),
                None => Err(PyAttributeError::new_err(
                    "'RelocationData' object has no attribute 'type'",
                )),
            },
            _ => self.extra.get(name).cloned().ok_or_else(|| {
                PyAttributeError::new_err(format!(
                    "'RelocationData' object has no attribute '{name}'"
                ))
            }),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        let word: u64 = self.struct_obj.bind(py).getattr("Data")?.extract()?;
        let new_word = match name {
            "type" => {
                let new_type: u64 = value.extract()?;
                (new_type << 12) | (word & 0xFFF)
            }
            "rva" => {
                let new_rva: u64 = value.extract()?;
                let offset = new_rva.saturating_sub(self.base_rva);
                (word & 0xF000) | (offset & 0xFFF)
            }
            _ => word,
        };
        self.struct_obj.bind(py).setattr("Data", new_word)?;

        match name {
            "struct" => {
                self.struct_obj = value.into_any().unbind();
            }
            "base_rva" => {
                self.base_rva = value.extract()?;
            }
            "rva" => {
                self.rva = value.extract()?;
            }
            "type" => {
                self.reloc_type = Some(value.extract()?);
            }
            _ => {
                self.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        Ok(())
    }
}

/// Register the relocation classes. The four parse entry points live
/// as methods on PE (see pe.rs); there are no module-level wrappers.
pub fn register_relocations(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<BaseRelocationData>()?;
    module.add_class::<RelocationData>()?;
    Ok(())
}

impl PE {
    fn add_reloc_warning(&self, warning: String) {
        let inner = self.inner.lock().unwrap();
        inner.state.add_warning(warning);
    }

    fn size_of_image(&self, py: Python<'_>) -> PyResult<u64> {
        let optional_header = {
            let inner = self.inner.lock().unwrap();
            inner.optional_header.clone()
        };
        let optional_header = optional_header.ok_or_else(|| {
            PyAttributeError::new_err("'NoneType' object has no attribute 'SizeOfImage'")
        })?;
        let bound = optional_header.bind(py);
        let borrowed = bound.borrow();
        let state = borrowed.state.lock().unwrap();
        state_get_u64(py, &state, "SizeOfImage")
    }

    fn unpack_data_with_bitfields(
        &self,
        py: Python<'_>,
        format: &(String, Vec<String>),
        data: &[u8],
        file_offset: u64,
    ) -> PyResult<Option<Py<StructureWithBitfields>>> {
        let mut state = build_bitfields_state(format.0.clone(), &format.1, Some(file_offset))?;
        match unpack_state(py, &mut state, data) {
            Ok(()) => {
                let wrapped = StructureWithBitfields::wrap(py, state)?;
                let arc = wrapped.bind(py).borrow().state.clone();
                let mut inner = self.inner.lock().unwrap();
                inner.structures_state.push(arc);
                inner.structures_py.push(wrapped.clone_ref(py).into_any());
                Ok(Some(wrapped))
            }
            Err(err) => {
                let message = crate::errors::py_err_str(py, &err);
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Corrupt header \"{}\" at file offset {file_offset}. Exception: {message}",
                    format.0
                ));
                Ok(None)
            }
        }
    }

    pub fn parse_image_base_relocation_list_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
        fmt: Option<(String, Vec<String>)>,
    ) -> PyResult<Vec<Py<BaseRelocationData>>> {
        let rlc_size: u64 = 8;
        let size_of_image = self.size_of_image(py)?;
        let end = rva + size;
        let mut relocations: Vec<Py<BaseRelocationData>> = Vec::new();
        let mut cur_rva = rva;

        while cur_rva < end {
            let data = match self.get_data_impl(py, cur_rva, Some(rlc_size)) {
                Ok(data) => data,
                Err(_) => {
                    self.add_reloc_warning(format!(
                        "Invalid relocation information. Can't read data at RVA: {cur_rva:#x}"
                    ));
                    break;
                }
            };
            let file_offset = match self.get_offset_from_rva_impl(py, cur_rva) {
                Ok(offset) => offset,
                Err(_) => {
                    self.add_reloc_warning(format!(
                        "Invalid relocation information. Can't read data at RVA: {cur_rva:#x}"
                    ));
                    break;
                }
            };
            let rlc = match self.unpack_data(py, IMAGE_BASE_RELOCATION_FORMAT, &data, file_offset)?
            {
                Some(rlc) => rlc,
                None => break,
            };
            let (virtual_address, size_of_block) = {
                let borrowed = rlc.bind(py).borrow();
                let state = borrowed.state.lock().unwrap();
                (
                    state_get_u64(py, &state, "VirtualAddress")?,
                    state_get_u64(py, &state, "SizeOfBlock")?,
                )
            };

            if virtual_address > size_of_image {
                self.add_reloc_warning(format!(
                    "Invalid relocation information. VirtualAddress outside of Image: {virtual_address:#x}"
                ));
                break;
            }

            if size_of_block > size_of_image {
                self.add_reloc_warning(format!(
                    "Invalid relocation information. SizeOfBlock too large: {size_of_block}"
                ));
                break;
            }

            let entry_size = size_of_block.saturating_sub(rlc_size);
            let entries = match &fmt {
                None => self.parse_relocations_impl(py, cur_rva + rlc_size, virtual_address, entry_size)?,
                Some(format) => self.parse_relocations_with_format_impl(
                    py,
                    cur_rva + rlc_size,
                    virtual_address,
                    entry_size,
                    format.clone(),
                )?,
            };

            relocations.push(Py::new(
                py,
                BaseRelocationData {
                    struct_obj: rlc,
                    entries,
                    extra: HashMap::new(),
                },
            )?);

            if size_of_block == 0 {
                break;
            }
            cur_rva += size_of_block;
        }

        Ok(relocations)
    }

    pub fn parse_relocations_impl(
        &self,
        py: Python<'_>,
        data_rva: u64,
        rva: u64,
        size: u64,
    ) -> PyResult<Vec<Py<RelocationData>>> {
        let data = match self.get_data_impl(py, data_rva, Some(size)) {
            Ok(data) => data,
            Err(_) => {
                self.add_reloc_warning(format!("Bad RVA in relocation data: {data_rva:#x}"));
                return Ok(Vec::new());
            }
        };
        let mut file_offset = match self.get_offset_from_rva_impl(py, data_rva) {
            Ok(offset) => offset,
            Err(_) => {
                self.add_reloc_warning(format!("Bad RVA in relocation data: {data_rva:#x}"));
                return Ok(Vec::new());
            }
        };

        let mut entries: Vec<Py<RelocationData>> = Vec::new();
        let mut seen: HashSet<(u64, u64)> = HashSet::new();

        for idx in 0..data.len() / 2 {
            let chunk = &data[idx * 2..(idx + 1) * 2];
            let entry = match self.unpack_data(
                py,
                IMAGE_BASE_RELOCATION_ENTRY_FORMAT,
                chunk,
                file_offset,
            )? {
                Some(entry) => entry,
                None => break,
            };
            let word = {
                let borrowed = entry.bind(py).borrow();
                let state = borrowed.state.lock().unwrap();
                state_get_u64(py, &state, "Data")?
            };
            let reloc_type = word >> 12;
            let reloc_offset = word & 0x0FFF;

            if !seen.insert((reloc_offset, reloc_type)) {
                self.add_reloc_warning(format!(
                    "Overlapping offsets in relocation data at RVA: {:#x}",
                    reloc_offset + rva
                ));
                break;
            }

            entries.push(Py::new(
                py,
                RelocationData {
                    struct_obj: entry.clone_ref(py).into_any(),
                    base_rva: rva,
                    rva: reloc_offset + rva,
                    reloc_type: Some(reloc_type),
                    extra: HashMap::new(),
                },
            )?);
            file_offset += 2;
        }

        Ok(entries)
    }

    pub fn parse_relocations_with_format_impl(
        &self,
        py: Python<'_>,
        data_rva: u64,
        rva: u64,
        size: u64,
        format: (String, Vec<String>),
    ) -> PyResult<Vec<Py<RelocationData>>> {
        let data = match self.get_data_impl(py, data_rva, Some(size)) {
            Ok(data) => data,
            Err(_) => {
                self.add_reloc_warning(format!("Bad RVA in relocation data: {data_rva:#x}"));
                return Ok(Vec::new());
            }
        };
        let mut file_offset = match self.get_offset_from_rva_impl(py, data_rva) {
            Ok(offset) => offset,
            Err(_) => {
                self.add_reloc_warning(format!("Bad RVA in relocation data: {data_rva:#x}"));
                return Ok(Vec::new());
            }
        };

        let entry_size =
            build_bitfields_state(format.0.clone(), &format.1, None)?.format_length;
        let mut entries: Vec<Py<RelocationData>> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();

        for idx in 0..data.len() / entry_size {
            let chunk = &data[idx * entry_size..(idx + 1) * entry_size];
            let entry = match self.unpack_data_with_bitfields(py, &format, chunk, file_offset)? {
                Some(entry) => entry,
                None => break,
            };
            let reloc_offset = {
                let borrowed = entry.bind(py).borrow();
                let state = borrowed.state.lock().unwrap();
                state_get_u64(py, &state, "PageRelativeOffset")?
            };

            if !seen.insert(reloc_offset) {
                self.add_reloc_warning(format!(
                    "Overlapping offsets in relocation data at RVA: {:#x}",
                    reloc_offset + rva
                ));
                break;
            }

            entries.push(Py::new(
                py,
                RelocationData {
                    struct_obj: entry.clone_ref(py).into_any(),
                    base_rva: rva,
                    rva: reloc_offset + rva,
                    reloc_type: None,
                    extra: HashMap::new(),
                },
            )?);
            file_offset += entry_size as u64;
        }

        Ok(entries)
    }
}

