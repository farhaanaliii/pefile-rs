use std::collections::HashMap;

use pyo3::exceptions::PyAttributeError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::pe::PE;
use crate::structure::{build_state, unpack_state, Structure};

pub static IMAGE_TLS_DIRECTORY_FORMAT: (&str, &[&str]) = (
    "IMAGE_TLS_DIRECTORY",
    &[
        "I,StartAddressOfRawData",
        "I,EndAddressOfRawData",
        "I,AddressOfIndex",
        "I,AddressOfCallBacks",
        "I,SizeOfZeroFill",
        "I,Characteristics",
    ],
);

pub static IMAGE_TLS_DIRECTORY64_FORMAT: (&str, &[&str]) = (
    "IMAGE_TLS_DIRECTORY",
    &[
        "Q,StartAddressOfRawData",
        "Q,EndAddressOfRawData",
        "Q,AddressOfIndex",
        "Q,AddressOfCallBacks",
        "I,SizeOfZeroFill",
        "I,Characteristics",
    ],
);

pub const IMAGE_TLS_DIRECTORY_SIZE: usize = 24;

pub const IMAGE_TLS_DIRECTORY64_SIZE: usize = 40;

pub fn tls_format(is_pe_plus: bool) -> (&'static str, &'static [&'static str]) {
    if is_pe_plus {
        IMAGE_TLS_DIRECTORY64_FORMAT
    } else {
        IMAGE_TLS_DIRECTORY_FORMAT
    }
}

pub fn tls_struct_size(is_pe_plus: bool) -> usize {
    if is_pe_plus {
        IMAGE_TLS_DIRECTORY64_SIZE
    } else {
        IMAGE_TLS_DIRECTORY_SIZE
    }
}

pub fn tls_format_tuple(is_pe_plus: bool) -> (String, Vec<String>) {
    let format = tls_format(is_pe_plus);
    (
        format.0.to_string(),
        format.1.iter().map(|field| field.to_string()).collect(),
    )
}

pub fn tls_format_py(py: Python<'_>, is_pe_plus: bool) -> PyResult<PyObject> {
    let (name, fields) = tls_format_tuple(is_pe_plus);
    Ok((name, fields).into_pyobject(py)?.into_any().unbind())
}

pub fn invalid_tls_warning(rva: u64) -> String {
    format!("Invalid TLS information. Can't read data at RVA: {rva:#x}")
}

#[pyclass(name = "TlsData", module = "pefile_rs")]
pub struct TlsData {
    pub struct_obj: Option<Py<Structure>>,
    pub extra: HashMap<String, PyObject>,
}

#[pymethods]
impl TlsData {
    #[new]
    #[pyo3(signature = (**kwargs))]
    pub fn new(kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let struct_obj = match kwargs {
            Some(kwargs) => match kwargs.get_item("struct")? {
                Some(value) => Some(value.extract::<Py<Structure>>()?),
                None => None,
            },
            None => None,
        };
        Ok(Self {
            struct_obj,
            extra: HashMap::new(),
        })
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "struct" => Ok(match &self.struct_obj {
                Some(struct_obj) => struct_obj.clone_ref(py).into_any(),
                None => py.None(),
            }),
            _ => self.extra.get(name).cloned().ok_or_else(|| {
                PyAttributeError::new_err(format!(
                    "'TlsData' object has no attribute '{name}'"
                ))
            }),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = Some(value.extract::<Py<Structure>>()?);
            }
            _ => {
                self.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        let _ = py;
        Ok(())
    }
}

impl TlsData {
    pub fn from_struct(py: Python<'_>, struct_obj: Py<Structure>) -> PyResult<Py<Self>> {
        Py::new(
            py,
            Self {
                struct_obj: Some(struct_obj),
                extra: HashMap::new(),
            },
        )
    }
}

/// Parse raw TLS directory bytes into a TlsData, or None when the bytes
/// are shorter than the directory structure. Shared by the module-level
/// parse_directory_tls function and PE.parse_directory_tls.
pub fn parse_tls_bytes(
    py: Python<'_>,
    data: &[u8],
    is_pe_plus: bool,
    file_offset: Option<u64>,
) -> PyResult<Option<Py<TlsData>>> {
    let format = tls_format_tuple(is_pe_plus);
    let mut state = build_state(
        py,
        format.0.clone(),
        &format.1,
        file_offset,
    )?;
    match unpack_state(py, &mut state, data) {
        Ok(()) => {
            let struct_obj = Structure::wrap(py, state)?;
            Ok(Some(TlsData::from_struct(py, struct_obj)?))
        }
        Err(_) => Ok(None),
    }
}

#[pyfunction]
#[pyo3(name = "parse_directory_tls", signature = (data, is_pe_plus=false, file_offset=None))]
pub fn parse_directory_tls_py(
    py: Python<'_>,
    data: Vec<u8>,
    is_pe_plus: bool,
    file_offset: Option<u64>,
) -> PyResult<Option<Py<TlsData>>> {
    parse_tls_bytes(py, &data, is_pe_plus, file_offset)
}

pub fn register_tls(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<TlsData>()?;

    let py = module.py();
    module.add(
        "__IMAGE_TLS_DIRECTORY_format__",
        tls_format_py(py, false)?,
    )?;
    module.add(
        "__IMAGE_TLS_DIRECTORY64_format__",
        tls_format_py(py, true)?,
    )?;

    let parse = wrap_pyfunction!(parse_directory_tls_py, module)?;
    module.add("get_tls", parse.clone())?;
    module.add_function(parse)?;

    Ok(())
}

impl PE {
    pub fn parse_directory_tls_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Py<TlsData>>> {
        let _ = size;
        let is_pe_plus = {
            let inner = self.inner.lock().unwrap();
            inner.pe_type == Some(0x20B)
        };
        let format = tls_format(is_pe_plus);
        let data = match self.get_data_impl(py, rva, Some(tls_struct_size(is_pe_plus) as u64)) {
            Ok(data) => data,
            Err(_) => {
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(invalid_tls_warning(rva));
                return Ok(None);
            }
        };
        let file_offset = match self.get_offset_from_rva_impl(py, rva) {
            Ok(offset) => offset,
            Err(_) => {
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(invalid_tls_warning(rva));
                return Ok(None);
            }
        };
        let tls_struct = match self.unpack_data(py, format, &data, file_offset)? {
            Some(tls_struct) => tls_struct,
            None => return Ok(None),
        };
        TlsData::from_struct(py, tls_struct).map(Some)
    }
}
