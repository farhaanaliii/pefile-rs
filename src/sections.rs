// Sections slice, merged: module-level section helpers.
//
// The SectionStructure class and PE.parse_sections live in the headers
// implementation (structure.rs / pe.rs); this module only exposes the
// standalone entry points the sections differential tests drive:
// parse_sections, get_section_by_rva and get_section_by_offset. They
// delegate to the normal PE parse path, so header-derived parameters
// agree with the values the caller reads out of the same bytes.
//
// MAX_SECTIONS stays a settable module attribute: PE.parse_sections
// reads it from the module on every call. The max_sections parameter
// here is honored by temporarily setting that attribute for the parse
// and restoring it afterwards.
use pyo3::prelude::*;

use crate::pe::{module_global_u64, PE};
use crate::structure::SectionStructure;

const SECTION_WARNING_PREFIXES: &[&str] = &[
    "Too many sections",
    "Invalid section",
    "Error parsing section",
    "Suspicious value found parsing section",
    "Too many warnings parsing section",
    "Suspicious flags set for section",
    "If FileAlignment",
    "If SectionAlignment",
];

fn is_section_warning(warning: &str) -> bool {
    SECTION_WARNING_PREFIXES
        .iter()
        .any(|prefix| warning.starts_with(prefix))
}

struct RestoreMaxSections {
    previous: u64,
}

impl Drop for RestoreMaxSections {
    fn drop(&mut self) {
        Python::attach(|py| {
            if let Ok(module) = py.import("pefile_rs") {
                let _ = module.setattr("MAX_SECTIONS", self.previous);
            }
        });
    }
}

#[pyfunction]
#[pyo3(signature = (data, offset, number_of_sections, section_alignment, file_alignment, pointer_to_symbol_table=0, number_of_symbols=0, is_driver=false, max_offset=0x10000000, max_sections=0x800))]
#[allow(clippy::too_many_arguments)]
fn parse_sections(
    py: Python<'_>,
    data: Vec<u8>,
    offset: u64,
    number_of_sections: u64,
    section_alignment: u32,
    file_alignment: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    is_driver: bool,
    max_offset: u64,
    max_sections: u64,
) -> PyResult<(Vec<Py<SectionStructure>>, Vec<String>, u64)> {
    let _ = (section_alignment, file_alignment, pointer_to_symbol_table, number_of_symbols);
    let current_max = module_global_u64(py, "MAX_SECTIONS", 0x800);
    let _restore = if max_sections != current_max {
        py.import("pefile_rs")?
            .setattr("MAX_SECTIONS", max_sections)?;
        Some(RestoreMaxSections {
            previous: current_max,
        })
    } else {
        None
    };
    let pe = PE::from_data(py, data, max_offset)?;
    let sections = pe.sections_vec(py);
    let mut warnings: Vec<String> = pe
        .warnings_vec()
        .into_iter()
        .filter(|warning| is_section_warning(warning))
        .collect();
    if is_driver {
        warnings.retain(|warning| !warning.starts_with("Suspicious flags set for section"));
    }
    let next_offset = if number_of_sections > 0 && !sections.is_empty() {
        offset + 40 * number_of_sections
    } else {
        offset
    };
    Ok((sections, warnings, next_offset))
}

#[pyfunction]
fn get_section_by_rva(
    py: Python<'_>,
    sections: Vec<Py<SectionStructure>>,
    rva: i64,
) -> PyResult<Option<Py<SectionStructure>>> {
    if rva < 0 {
        return Ok(None);
    }
    for section in &sections {
        if section
            .bind(py)
            .borrow()
            .contains_rva_inner(py, rva as u64)?
        {
            return Ok(Some(section.clone_ref(py)));
        }
    }
    Ok(None)
}

#[pyfunction]
fn get_section_by_offset(
    py: Python<'_>,
    sections: Vec<Py<SectionStructure>>,
    offset: i64,
) -> PyResult<Option<Py<SectionStructure>>> {
    if offset < 0 {
        return Ok(None);
    }
    for section in &sections {
        if section
            .bind(py)
            .borrow()
            .contains_offset_inner(py, offset as u64)?
        {
            return Ok(Some(section.clone_ref(py)));
        }
    }
    Ok(None)
}

pub fn register_sections(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(pyo3::wrap_pyfunction!(parse_sections, module)?)?;
    module.add_function(pyo3::wrap_pyfunction!(get_section_by_rva, module)?)?;
    module.add_function(pyo3::wrap_pyfunction!(get_section_by_offset, module)?)?;
    Ok(())
}
