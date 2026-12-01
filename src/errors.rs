use std::sync::OnceLock;

use pyo3::ffi::c_str;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyType};

static PE_FORMAT_ERROR_CLASS: OnceLock<Py<PyType>> = OnceLock::new();

pub fn init_pe_format_error(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    let globals = PyDict::new(py);
    globals.set_item("__name__", "pefile_rs")?;
    let locals = PyDict::new(py);
    py.run(
        c_str!("class PEFormatError(Exception):\n    def __init__(self, value):\n        self.value = value\n    def __str__(self):\n        return repr(self.value)\n"),
        Some(&globals),
        Some(&locals),
    )?;
    let cls: Py<PyType> = locals
        .get_item("PEFormatError")?
        .expect("PEFormatError class definition failed")
        .extract()?;
    module.add("PEFormatError", cls.clone_ref(py))?;
    let _ = PE_FORMAT_ERROR_CLASS.set(cls);
    Ok(())
}

pub fn pe_format_error(message: &str) -> PyErr {
    Python::attach(|py| {
        let cls = PE_FORMAT_ERROR_CLASS
            .get()
            .expect("PEFormatError class was not initialized");
        let instance = cls
            .bind(py)
            .call1((message,))
            .expect("PEFormatError construction cannot fail");
        PyErr::from_value(instance)
    })
}

pub fn pe_format_error_owned(message: String) -> PyErr {
    pe_format_error(&message)
}

pub fn is_pe_format_error(py: Python<'_>, error: &PyErr) -> bool {
    match PE_FORMAT_ERROR_CLASS.get() {
        Some(cls) => error
            .value(py)
            .is_instance(cls.bind(py))
            .unwrap_or(false),
        None => false,
    }
}
