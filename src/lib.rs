mod bound_imports;
mod certificates;
mod constants;
mod exceptions;
mod directories;
mod errors;
mod load_config;
mod pe;
mod relocations;
mod sections;
mod debug;
mod exports;
mod helpers;
mod imports;
mod resources;
mod structure;
mod tls;

use pe::{RichHeader, PE};
use pyo3::prelude::*;
use structure::{SectionStructure, Structure, StructureWithBitfields};

#[pymodule]
fn pefile_rs(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", "0.1.0-beta.1")?;
    module.add("__author__", "Ero Carrera")?;
    module.add("__contact__", "ero.carrera@gmail.com")?;
    module.add("fast_load", false)?;

    errors::register_errors(module)?;
    module.add_class::<Structure>()?;
    module.add_class::<StructureWithBitfields>()?;
    module.add_class::<SectionStructure>()?;
    module.add_class::<PE>()?;
    module.add_class::<RichHeader>()?;

    constants::register_constants(module)?;

    certificates::register_certificates(module)?;

    sections::register_sections(module)?;

    directories::register_directories(module)?;

    relocations::register_relocations(module)?;

    tls::register_tls(module)?;

    load_config::register_load_config(module)?;

    debug::register_debug(module)?;

    resources::register_resources(module)?;

    helpers::register_helpers(module)?;

    imports::register_imports(module)?;

    exports::register_exports(module)?;

    bound_imports::register_bound_imports(module)?;

    exceptions::register_exceptions(module)?;

    Ok(())
}
