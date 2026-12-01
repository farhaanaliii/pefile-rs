use pyo3::create_exception;
use pyo3::prelude::*;

create_exception!(pefile, PEFormatError, pyo3::exceptions::PyException);

#[pymodule]
fn pefile(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", "2024.8.26")?;

    module.add("PEFormatError", module.py().get_type::<PEFormatError>())?;

    Ok(())
}
