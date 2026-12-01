use std::ffi::CStr;
use std::sync::OnceLock;

use pyo3::exceptions::{PyException, PyNotImplementedError, PyTypeError, PyValueError};
use pyo3::ffi::c_str;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyType};

static PE_FORMAT_ERROR_TYPE: OnceLock<Py<PyType>> = OnceLock::new();

const PE_FORMAT_ERROR_CLASS_DEF: &CStr = c_str!(
    "class PEFormatError(Exception):\n    def __init__(self, value):\n        self.value = value\n    def __str__(self):\n        return repr(self.value)\n"
);

pub fn register_errors(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    let globals = PyDict::new(py);
    globals.set_item("__name__", "pefile_rs")?;
    let locals = PyDict::new(py);
    py.run(PE_FORMAT_ERROR_CLASS_DEF, Some(&globals), Some(&locals))?;
    let cls: Py<PyType> = locals
        .get_item("PEFormatError")?
        .expect("PEFormatError class definition failed")
        .extract()?;
    module.add("PEFormatError", cls.clone_ref(py))?;
    let _ = PE_FORMAT_ERROR_TYPE.set(cls);
    Ok(())
}

fn pe_format_error_type(py: Python<'_>) -> Py<PyType> {
    PE_FORMAT_ERROR_TYPE
        .get()
        .expect("PEFormatError class was not initialized; call register_errors first")
        .clone_ref(py)
}

pub fn pe_format_error(message: &str) -> PyErr {
    Python::attach(|py| {
        let cls = pe_format_error_type(py);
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

pub fn pe_format_error_from_value(py: Python<'_>, value: Bound<'_, PyAny>) -> PyResult<PyErr> {
    let cls = pe_format_error_type(py);
    let instance = cls.bind(py).call1((value,))?;
    Ok(PyErr::from_value(instance))
}

pub fn is_pe_format_error(py: Python<'_>, err: &PyErr) -> bool {
    err.get_type(py).is(pe_format_error_type(py).bind(py))
}

/// Python str(err): the exact text the original interpolates into its
/// warnings. PyErr's Display carries the exception type prefix
/// ("PEFormatError: ..."), which the original never renders.
pub fn py_err_str(py: Python<'_>, err: &PyErr) -> String {
    err.value(py)
        .str()
        .and_then(|text| text.extract::<String>())
        .unwrap_or_else(|_| format!("{err}"))
}

pub fn pe_format_error_value<'py>(py: Python<'py>, err: &PyErr) -> Option<Bound<'py, PyAny>> {
    err.value(py).getattr("value").ok()
}

pub const DATA_LENGTH_LESS_THAN_EXPECTED_HEADER_LENGTH: &str =
    "Data length less than expected header length.";
pub const FILE_IS_EMPTY: &str = "The file is empty";
pub const DOS_HEADER_TRUNCATED: &str = "Unable to read the DOS Header, possibly a truncated file.";
pub const PROBABLY_ZM_EXECUTABLE: &str = "Probably a ZM Executable (not a PE file).";
pub const DOS_HEADER_MAGIC_NOT_FOUND: &str = "DOS Header magic not found.";
pub const INVALID_E_LFANEW: &str = "Invalid e_lfanew value, probably not a PE file";
pub const NT_HEADERS_NOT_FOUND: &str = "NT Headers not found.";
pub const NT_SIGNATURE_NE: &str = "Invalid NT Headers signature. Probably a NE file";
pub const NT_SIGNATURE_LE: &str = "Invalid NT Headers signature. Probably a LE file";
pub const NT_SIGNATURE_LX: &str = "Invalid NT Headers signature. Probably a LX file";
pub const NT_SIGNATURE_TE: &str = "Invalid NT Headers signature. Probably a TE file";
pub const NT_SIGNATURE_INVALID: &str = "Invalid NT Headers signature.";
pub const FILE_HEADER_MISSING: &str = "File Header missing";
pub const NO_OPTIONAL_HEADER: &str = "No Optional Header found, invalid PE32 or PE32+ file.";
pub const BOUND_FORWARDER_REF_CANNOT_BE_READ: &str = "IMAGE_BOUND_FORWARDER_REF cannot be read";
pub const INVALID_ENTRIES_ABORTING: &str = "Invalid entries, aborting parsing.";
pub const TOO_MANY_INVALID_NAMES: &str = "Too many invalid names, aborting parsing.";
pub const DATA_AT_RVA_CANT_BE_FETCHED: &str = "data at RVA can't be fetched. Corrupt header?";
pub const CHAINED_FUNCTION_ENTRY_CANNOT_BE_CHANGED: &str =
    "Chained function entry cannot be changed";
pub const EXPORT_NAME_LONGER: &str = "The export name provided is longer than the existing one.";
pub const FORWARDER_NAME_LONGER: &str =
    "The forwarder name provided is longer than the existing one.";

pub const MUST_SUPPLY_NAME_OR_DATA: &str = "Must supply either name or data";
pub const INVALID_HASHING_ALGORITHM: &str = "Invalid hashing algorithm specified";
pub const DATA_SHOULD_BE_BYTES: &str = "data should be of type: bytes";
pub const BITFIELD_UNIONS_NOT_SUPPORTED: &str =
    "Structures with bitfields do not support unions yet";

pub fn must_supply_name_or_data() -> PyErr {
    PyErr::new::<PyValueError, _>(MUST_SUPPLY_NAME_OR_DATA)
}

pub fn invalid_hashing_algorithm() -> PyErr {
    PyErr::new::<PyException, _>(INVALID_HASHING_ALGORITHM)
}

pub fn data_should_be_bytes() -> PyErr {
    PyErr::new::<PyTypeError, _>(DATA_SHOULD_BE_BYTES)
}

pub fn bitfield_unions_not_supported() -> PyErr {
    PyErr::new::<PyNotImplementedError, _>(BITFIELD_UNIONS_NOT_SUPPORTED)
}

pub fn unable_to_access_file(fname: &str, os_error: &str) -> PyErr {
    PyErr::new::<PyException, _>(unable_to_access_file_message(fname, os_error))
}

pub fn unable_to_access_file_message(fname: &str, os_error: &str) -> String {
    format!("Unable to access file '{fname}': {os_error}")
}

pub fn unable_to_lookup_ordinal_message(dll: &[u8], ordinal: u32) -> String {
    format!(
        "Unable to look up ordinal {}:{ordinal:04x}",
        python_bytes_repr(dll)
    )
}

pub fn unable_to_lookup_ordinal(dll: &[u8], ordinal: u32) -> PyErr {
    pe_format_error(&unable_to_lookup_ordinal_message(dll, ordinal))
}

pub fn data_at_rva_cant_be_fetched_message(rva: u64) -> String {
    format!("data at RVA {rva:#x} can't be fetched")
}

pub fn data_at_rva_cant_be_fetched(rva: u64) -> PyErr {
    pe_format_error(&data_at_rva_cant_be_fetched_message(rva))
}

pub fn python_repr_str(value: &str) -> String {
    let needs_escape = value.chars().any(|c| {
        (c as u32) < 0x20 || (c as u32) == 0x7f || c == '\\' || c == '\n' || c == '\r' || c == '\t'
    });
    if !needs_escape && !value.contains('\'') {
        return format!("'{value}'");
    }
    if !needs_escape && !value.contains('"') {
        return format!("\"{value}\"");
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

pub fn python_bytes_repr(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len() + 3);
    out.push_str("b'");
    for &b in value {
        match b {
            b'\'' => out.push_str("\\'"),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            b => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

#[derive(Clone, Debug, Default)]
pub struct Warnings {
    warnings: Vec<String>,
}

impl Warnings {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, warning: String) {
        self.warnings.push(warning);
    }

    pub fn extend(&mut self, warnings: impl IntoIterator<Item = String>) {
        self.warnings.extend(warnings);
    }

    pub fn get(&self) -> Vec<String> {
        self.warnings.clone()
    }

    pub fn as_slice(&self) -> &[String] {
        &self.warnings
    }

    pub fn len(&self) -> usize {
        self.warnings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.warnings.is_empty()
    }

    pub fn show(&self) {
        for warning in &self.warnings {
            println!("{}", Self::show_line(warning));
        }
    }

    pub fn show_line(warning: &str) -> String {
        format!("> {warning}")
    }

    pub fn corrupt_header(&mut self, format_name: &str, file_offset: u64, message: &str) {
        self.push(corrupt_header_warning(format_name, file_offset, message));
    }

    pub fn failed_to_process_directory(&mut self, entry_name: &str, message: &str) {
        self.push(failed_to_process_directory_warning(entry_name, message));
    }
}

pub fn corrupt_header_warning(format_name: &str, file_offset: u64, message: &str) -> String {
    format!(
        "Corrupt header \"{format_name}\" at file offset {file_offset}. Exception: {}",
        python_repr_str(message)
    )
}

pub fn failed_to_process_directory_warning(entry_name: &str, message: &str) -> String {
    format!(
        "Failed to process directory \"{entry_name}\": {}",
        python_repr_str(message)
    )
}

/// Render the 'Failed to process directory ...' warning for a caught
/// PEFormatError, exactly as the original does: the exception's str()
/// is repr(value), so a string-valued error is quoted once, while a
/// non-string value falls back to the plain str() rendering.
pub fn failed_to_process_directory_warning_for_error(
    py: Python<'_>,
    entry_name: &str,
    error: &PyErr,
) -> String {
    match pe_format_error_value(py, error).and_then(|value| value.extract::<String>().ok()) {
        Some(message) => failed_to_process_directory_warning(entry_name, &message),
        None => format!("Failed to process directory \"{entry_name}\": {error}"),
    }
}

pub fn invalid_optional_header_type_warning(magic: u16) -> String {
    format!("Invalid type {magic:#06x} in Optional Header.")
}

pub fn byte_frequency_warning(byte: u8, byte_count: u64, total: u64) -> String {
    format!(
        "Byte {byte:#04x} makes up {:.4}% of the file's contents. This may indicate truncation / malformation.",
        100.0 * byte_count as f64 / total as f64
    )
}

pub fn invalid_section_null_bytes_warning(index: usize) -> String {
    format!("Invalid section {index}. Contents are null-bytes.")
}

pub fn bad_rva_in_relocation_data_warning(data_rva: u64) -> String {
    format!("Bad RVA in relocation data: {data_rva:#x}")
}

pub fn invalid_data_at_rva_warning(context: &str, rva: u64) -> String {
    format!("{context} Can't read data at RVA: {rva:#x}")
}

pub const RICH_HEADER_MALFORMED: &str = "Rich Header is malformed";
pub const TOO_MANY_WARNINGS_PARSING_SECTION: &str = "Too many warnings parsing section. Aborting.";
pub const BOUND_IMPORTS_CANNOT_BE_PARSED: &str =
    "The Bound Imports directory exists but can't be parsed.";
pub const LOAD_CONFIG_NON_PE: &str =
    "Don't know how to parse LOAD_CONFIG information for non-PE32/PE32+ file";
pub const IMPORTED_SYMBOLS_PACKED: &str =
    "Imported symbols contain entries typical of packed executables.";
pub const IMPORT_TABLE_ENTRIES_BEYOND_BOUNDS: &str =
    "Error parsing the import table. Entries go beyond bounds.";
pub const STRING_FILE_INFO_STRUCT_ERROR: &str = "Error parsing StringFileInfo/VarFileInfo struct";
pub const RELOCATE_WITHOUT_BASERELOC: &str =
    "Relocating image but PE does not have (or pefile cannot parse) a DIRECTORY_ENTRY_BASERELOC";
pub const RICH_HEADER_NOT_MICROSOFT_FORMAT: &str =
    "Rich Header is not in Microsoft format, possibly malformed";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_messages_are_verbatim() {
        assert_eq!(
            DATA_LENGTH_LESS_THAN_EXPECTED_HEADER_LENGTH,
            "Data length less than expected header length."
        );
        assert_eq!(FILE_IS_EMPTY, "The file is empty");
        assert_eq!(
            DOS_HEADER_TRUNCATED,
            "Unable to read the DOS Header, possibly a truncated file."
        );
        assert_eq!(
            PROBABLY_ZM_EXECUTABLE,
            "Probably a ZM Executable (not a PE file)."
        );
        assert_eq!(DOS_HEADER_MAGIC_NOT_FOUND, "DOS Header magic not found.");
        assert_eq!(
            INVALID_E_LFANEW,
            "Invalid e_lfanew value, probably not a PE file"
        );
        assert_eq!(NT_HEADERS_NOT_FOUND, "NT Headers not found.");
        assert_eq!(
            NT_SIGNATURE_NE,
            "Invalid NT Headers signature. Probably a NE file"
        );
        assert_eq!(
            NT_SIGNATURE_LE,
            "Invalid NT Headers signature. Probably a LE file"
        );
        assert_eq!(
            NT_SIGNATURE_LX,
            "Invalid NT Headers signature. Probably a LX file"
        );
        assert_eq!(
            NT_SIGNATURE_TE,
            "Invalid NT Headers signature. Probably a TE file"
        );
        assert_eq!(NT_SIGNATURE_INVALID, "Invalid NT Headers signature.");
        assert_eq!(FILE_HEADER_MISSING, "File Header missing");
        assert_eq!(
            NO_OPTIONAL_HEADER,
            "No Optional Header found, invalid PE32 or PE32+ file."
        );
        assert_eq!(
            BOUND_FORWARDER_REF_CANNOT_BE_READ,
            "IMAGE_BOUND_FORWARDER_REF cannot be read"
        );
        assert_eq!(
            INVALID_ENTRIES_ABORTING,
            "Invalid entries, aborting parsing."
        );
        assert_eq!(
            TOO_MANY_INVALID_NAMES,
            "Too many invalid names, aborting parsing."
        );
        assert_eq!(
            DATA_AT_RVA_CANT_BE_FETCHED,
            "data at RVA can't be fetched. Corrupt header?"
        );
        assert_eq!(
            CHAINED_FUNCTION_ENTRY_CANNOT_BE_CHANGED,
            "Chained function entry cannot be changed"
        );
        assert_eq!(
            EXPORT_NAME_LONGER,
            "The export name provided is longer than the existing one."
        );
        assert_eq!(
            FORWARDER_NAME_LONGER,
            "The forwarder name provided is longer than the existing one."
        );
        assert_eq!(MUST_SUPPLY_NAME_OR_DATA, "Must supply either name or data");
        assert_eq!(
            INVALID_HASHING_ALGORITHM,
            "Invalid hashing algorithm specified"
        );
        assert_eq!(DATA_SHOULD_BE_BYTES, "data should be of type: bytes");
        assert_eq!(
            BITFIELD_UNIONS_NOT_SUPPORTED,
            "Structures with bitfields do not support unions yet"
        );
    }

    #[test]
    fn dynamic_messages_match_python_formatting() {
        assert_eq!(
            unable_to_access_file_message("nope.exe", "[Errno 2] No such file or directory"),
            "Unable to access file 'nope.exe': [Errno 2] No such file or directory"
        );
        assert_eq!(
            unable_to_access_file_message("nope.exe", ""),
            "Unable to access file 'nope.exe': "
        );
        assert_eq!(
            unable_to_lookup_ordinal_message(b"kernel32.dll", 0x123),
            "Unable to look up ordinal b'kernel32.dll':0123"
        );
        assert_eq!(
            data_at_rva_cant_be_fetched_message(0xdead),
            "data at RVA 0xdead can't be fetched"
        );
        assert_eq!(
            data_at_rva_cant_be_fetched_message(0),
            "data at RVA 0x0 can't be fetched"
        );
    }

    #[test]
    fn python_repr_matches_str_of_pe_format_error() {
        assert_eq!(python_repr_str("hello"), "'hello'");
        assert_eq!(
            python_repr_str("Data length less than expected header length."),
            "'Data length less than expected header length.'"
        );
        assert_eq!(python_repr_str("it's"), "\"it's\"");
        assert_eq!(python_repr_str("say \"hi\""), "'say \"hi\"'");
        assert_eq!(python_repr_str("it's \"quoted\""), "'it\\'s \"quoted\"'");
        assert_eq!(python_repr_str("123"), "'123'");
        assert_eq!(python_repr_str("a\nb"), "'a\\nb'");
        assert_eq!(python_bytes_repr(b"kernel32.dll"), "b'kernel32.dll'");
        assert_eq!(python_bytes_repr(b"a\x00b"), "b'a\\x00b'");
    }

    #[test]
    fn warning_builders_match_original() {
        assert_eq!(
            corrupt_header_warning("IMAGE_DOS_HEADER", 0, "Data length less than expected header length."),
            "Corrupt header \"IMAGE_DOS_HEADER\" at file offset 0. Exception: 'Data length less than expected header length.'"
        );
        assert_eq!(
            failed_to_process_directory_warning(
                "IMAGE_DIRECTORY_ENTRY_IMPORT",
                "data at RVA can't be fetched. Corrupt header?"
            ),
            "Failed to process directory \"IMAGE_DIRECTORY_ENTRY_IMPORT\": \"data at RVA can't be fetched. Corrupt header?\""
        );
        assert_eq!(
            invalid_optional_header_type_warning(0x10b),
            "Invalid type 0x010b in Optional Header."
        );
        assert_eq!(
            byte_frequency_warning(0, 600, 1000),
            "Byte 0x00 makes up 60.0000% of the file's contents. This may indicate truncation / malformation."
        );
        assert_eq!(
            invalid_section_null_bytes_warning(2),
            "Invalid section 2. Contents are null-bytes."
        );
        assert_eq!(
            bad_rva_in_relocation_data_warning(0x1000),
            "Bad RVA in relocation data: 0x1000"
        );
        assert_eq!(
            invalid_data_at_rva_warning("Invalid TLS information.", 0x2000),
            "Invalid TLS information. Can't read data at RVA: 0x2000"
        );
    }

    #[test]
    fn warnings_collector_keeps_order_and_lenient_model() {
        let mut warnings = Warnings::new();
        assert!(warnings.is_empty());
        warnings.corrupt_header("IMAGE_FILE_HEADER", 0x40, "File Header missing");
        warnings.failed_to_process_directory("IMAGE_DIRECTORY_ENTRY_EXPORT", "File Header missing");
        warnings.push(RICH_HEADER_MALFORMED.to_string());
        assert_eq!(warnings.len(), 3);
        assert_eq!(
            warnings.get(),
            vec![
                "Corrupt header \"IMAGE_FILE_HEADER\" at file offset 64. Exception: 'File Header missing'".to_string(),
                "Failed to process directory \"IMAGE_DIRECTORY_ENTRY_EXPORT\": 'File Header missing'".to_string(),
                "Rich Header is malformed".to_string(),
            ]
        );
        assert_eq!(
            Warnings::show_line("Rich Header is malformed"),
            "> Rich Header is malformed"
        );
    }

    #[test]
    fn builtin_error_constructors_carry_exact_messages() {
        Python::initialize();
        Python::attach(|py| {
            let check = |err: PyErr, type_name: &str, message: &str| {
                assert_eq!(err.get_type(py).name().unwrap(), type_name);
                let value = err.value(py);
                assert_eq!(value.str().unwrap().extract::<String>().unwrap(), message);
            };
            check(
                must_supply_name_or_data(),
                "ValueError",
                "Must supply either name or data",
            );
            check(
                invalid_hashing_algorithm(),
                "Exception",
                "Invalid hashing algorithm specified",
            );
            check(
                data_should_be_bytes(),
                "TypeError",
                "data should be of type: bytes",
            );
            check(
                bitfield_unions_not_supported(),
                "NotImplementedError",
                "Structures with bitfields do not support unions yet",
            );
            check(
                unable_to_access_file("x.exe", "boom"),
                "Exception",
                "Unable to access file 'x.exe': boom",
            );
        });
    }
}
