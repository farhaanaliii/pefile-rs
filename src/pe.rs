use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use digest::Digest as _;
use pyo3::exceptions::{PyAttributeError, PyFileNotFoundError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyList};

use crate::constants::{
    DLL_CHARACTERISTICS_PAIRS, IMAGE_CHARACTERISTICS_PAIRS, SECTION_CHARACTERISTICS_PAIRS,
};
use crate::directories::{
    directory_attribute_name, visit_data_directories, DirSelector,
};
use crate::errors::{
    failed_to_process_directory_warning_for_error, is_pe_format_error, pe_format_error,
};
use crate::relocations::{BaseRelocationData, RelocationData};
use crate::structure::{
    build_state, pack_state, state_get_u64, unpack_state, PeState, SectionStructure,
    Structure, StructureState,
};

pub static IMAGE_DOS_HEADER_FORMAT: (&str, &[&str]) = (
    "IMAGE_DOS_HEADER",
    &[
        "H,e_magic",
        "H,e_cblp",
        "H,e_cp",
        "H,e_crlc",
        "H,e_cparhdr",
        "H,e_minalloc",
        "H,e_maxalloc",
        "H,e_ss",
        "H,e_sp",
        "H,e_csum",
        "H,e_ip",
        "H,e_cs",
        "H,e_lfarlc",
        "H,e_ovno",
        "8s,e_res",
        "H,e_oemid",
        "H,e_oeminfo",
        "20s,e_res2",
        "I,e_lfanew",
    ],
);

pub static IMAGE_NT_HEADERS_FORMAT: (&str, &[&str]) = ("IMAGE_NT_HEADERS", &["I,Signature"]);

pub static IMAGE_FILE_HEADER_FORMAT: (&str, &[&str]) = (
    "IMAGE_FILE_HEADER",
    &[
        "H,Machine",
        "H,NumberOfSections",
        "I,TimeDateStamp",
        "I,PointerToSymbolTable",
        "I,NumberOfSymbols",
        "H,SizeOfOptionalHeader",
        "H,Characteristics",
    ],
);

pub static IMAGE_OPTIONAL_HEADER_FORMAT: (&str, &[&str]) = (
    "IMAGE_OPTIONAL_HEADER",
    &[
        "H,Magic",
        "B,MajorLinkerVersion",
        "B,MinorLinkerVersion",
        "I,SizeOfCode",
        "I,SizeOfInitializedData",
        "I,SizeOfUninitializedData",
        "I,AddressOfEntryPoint",
        "I,BaseOfCode",
        "I,BaseOfData",
        "I,ImageBase",
        "I,SectionAlignment",
        "I,FileAlignment",
        "H,MajorOperatingSystemVersion",
        "H,MinorOperatingSystemVersion",
        "H,MajorImageVersion",
        "H,MinorImageVersion",
        "H,MajorSubsystemVersion",
        "H,MinorSubsystemVersion",
        "I,Reserved1",
        "I,SizeOfImage",
        "I,SizeOfHeaders",
        "I,CheckSum",
        "H,Subsystem",
        "H,DllCharacteristics",
        "I,SizeOfStackReserve",
        "I,SizeOfStackCommit",
        "I,SizeOfHeapReserve",
        "I,SizeOfHeapCommit",
        "I,LoaderFlags",
        "I,NumberOfRvaAndSizes",
    ],
);

pub static IMAGE_OPTIONAL_HEADER64_FORMAT: (&str, &[&str]) = (
    "IMAGE_OPTIONAL_HEADER64",
    &[
        "H,Magic",
        "B,MajorLinkerVersion",
        "B,MinorLinkerVersion",
        "I,SizeOfCode",
        "I,SizeOfInitializedData",
        "I,SizeOfUninitializedData",
        "I,AddressOfEntryPoint",
        "I,BaseOfCode",
        "Q,ImageBase",
        "I,SectionAlignment",
        "I,FileAlignment",
        "H,MajorOperatingSystemVersion",
        "H,MinorOperatingSystemVersion",
        "H,MajorImageVersion",
        "H,MinorImageVersion",
        "H,MajorSubsystemVersion",
        "H,MinorSubsystemVersion",
        "I,Reserved1",
        "I,SizeOfImage",
        "I,SizeOfHeaders",
        "I,CheckSum",
        "H,Subsystem",
        "H,DllCharacteristics",
        "Q,SizeOfStackReserve",
        "Q,SizeOfStackCommit",
        "Q,SizeOfHeapReserve",
        "Q,SizeOfHeapCommit",
        "I,LoaderFlags",
        "I,NumberOfRvaAndSizes",
    ],
);

pub static IMAGE_DATA_DIRECTORY_FORMAT: (&str, &[&str]) = (
    "IMAGE_DATA_DIRECTORY",
    &["I,VirtualAddress", "I,Size"],
);

pub static IMAGE_SECTION_HEADER_FORMAT: (&str, &[&str]) = (
    "IMAGE_SECTION_HEADER",
    &[
        "8s,Name",
        "I,Misc,Misc_PhysicalAddress,Misc_VirtualSize",
        "I,VirtualAddress",
        "I,SizeOfRawData",
        "I,PointerToRawData",
        "I,PointerToRelocations",
        "I,PointerToLinenumbers",
        "H,NumberOfRelocations",
        "H,NumberOfLinenumbers",
        "I,Characteristics",
    ],
);

pub static IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT: (&str, &[&str]) = (
    "IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION",
    &[
        "I:12,PageRelativeOffset",
        "I:1,IndirectCall",
        "I:19,IATIndex",
    ],
);

pub static IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT: (&str, &[&str]) = (
    "IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION",
    &[
        "H:12,PageRelativeOffset",
        "H:1,IndirectCall",
        "H:1,RexWPrefix",
        "H:1,CfgCheck",
        "H:1,Reserved",
    ],
);

pub static IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION_FORMAT: (&str, &[&str]) = (
    "IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION",
    &[
        "H:12,PageRelativeOffset",
        "H:4,RegisterNumber",
    ],
);

pub fn format_tuple(format: (&str, &[&str])) -> (String, Vec<String>) {
    (
        format.0.to_string(),
        format.1.iter().map(|s| s.to_string()).collect(),
    )
}

pub fn set_flags_on_structure(
    py: Python<'_>,
    structure: &Py<Structure>,
    flag_field: u64,
    prefix: &str,
    pairs: &[(&str, u64)],
) -> PyResult<()> {
    let bound = structure.bind(py);
    let state_ref_1 = bound.borrow();
    let state = state_ref_1.state.lock().unwrap();
    let mut state = state;
    for (name, value) in pairs {
        if name.starts_with(prefix) {
            state.values.insert(
                name.to_string(),
                PyBool::new(py, value & flag_field != 0).to_owned().into_any().unbind(),
            );
        }
    }
    Ok(())
}

pub fn set_flags_on_section(
    py: Python<'_>,
    section: &Py<SectionStructure>,
    flag_field: u64,
    prefix: &str,
    pairs: &[(&str, u64)],
) -> PyResult<()> {
    let bound = section.bind(py);
    let state_ref_2 = bound.borrow();
    let state = state_ref_2.state.lock().unwrap();
    let mut state = state;
    for (name, value) in pairs {
        if name.starts_with(prefix) {
            state.values.insert(
                name.to_string(),
                PyBool::new(py, value & flag_field != 0).to_owned().into_any().unbind(),
            );
        }
    }
    Ok(())
}

pub struct Dump {
    pub text: Vec<String>,
}

impl Dump {
    pub fn new() -> Self {
        Self { text: Vec::new() }
    }

    pub fn add_lines(&mut self, lines: Vec<String>, indent: usize) {
        for line in lines {
            self.add_line(line, indent);
        }
    }

    pub fn add_line(&mut self, txt: String, indent: usize) {
        self.add(format!("{txt}\n"), indent);
    }

    pub fn add(&mut self, txt: String, indent: usize) {
        self.text.push(format!("{}{}", " ".repeat(indent), txt));
    }

    pub fn add_header(&mut self, txt: &str) {
        self.add_line(format!("----------{txt}----------\n"), 0);
    }

    pub fn add_newline(&mut self) {
        self.text.push("\n".to_string());
    }

    pub fn get_text(&self) -> String {
        self.text.concat()
    }
}

pub struct PeInner {
    pub state: Arc<PeState>,
    pub dos_header: Option<Py<Structure>>,
    pub nt_headers: Option<Py<Structure>>,
    pub file_header: Option<Py<Structure>>,
    pub optional_header: Option<Py<Structure>>,
    pub pe_type: Option<u32>,
    pub sections: Vec<Py<SectionStructure>>,
    pub header: Vec<u8>,
    pub fileno: Option<i64>,
    pub max_symbol_exports: u64,
    pub max_repeated_symbol: u64,
    pub max_repeated_import_addresses: u64,
    pub total_import_symbols: u64,
    pub fast_load: bool,
    pub export_parse_attempted: bool,
    pub last_used_section: Option<Py<SectionStructure>>,
    pub from_file: Option<bool>,
    pub structures_py: Vec<Py<PyAny>>,
    pub structures_state: Vec<Arc<Mutex<StructureState>>>,
    pub extra: HashMap<String, PyObject>,
    pub closed: bool,
}

impl PeInner {
    pub fn new_empty() -> Self {
        Self {
            state: Arc::new(PeState::new(Vec::new())),
            dos_header: None,
            nt_headers: None,
            file_header: None,
            optional_header: None,
            pe_type: None,
            sections: Vec::new(),
            header: Vec::new(),
            fileno: None,
            max_symbol_exports: 0x2000,
            max_repeated_symbol: 120,
            max_repeated_import_addresses: 15,
            total_import_symbols: 0,
            fast_load: false,
            export_parse_attempted: false,
            last_used_section: None,
            from_file: None,
            structures_py: Vec::new(),
            structures_state: Vec::new(),
            extra: HashMap::new(),
            closed: false,
        }
    }
}

#[pyclass(name = "PE", module = "pefile_rs")]
pub struct PE {
    pub inner: Mutex<PeInner>,
}

pub fn count_zeroes(data: &[u8]) -> usize {
    data.iter().filter(|b| **b == 0).count()
}

pub fn module_global_u64(py: Python<'_>, name: &str, default: u64) -> u64 {
    py.import("pefile_rs")
        .and_then(|module| module.getattr(name))
        .and_then(|value| value.extract::<u64>())
        .unwrap_or(default)
}

pub fn module_global_bool(py: Python<'_>, name: &str, default: bool) -> bool {
    py.import("pefile_rs")
        .and_then(|module| module.getattr(name))
        .and_then(|value| value.extract::<bool>())
        .unwrap_or(default)
}

impl PE {
    pub fn unpack_data(
        &self,
        py: Python<'_>,
        format: (&str, &[&str]),
        data: &[u8],
        file_offset: u64,
    ) -> PyResult<Option<Py<Structure>>> {
        let mut state = build_state(py, format.0.to_string(), &format.1.iter().map(|s| s.to_string()).collect::<Vec<_>>(), Some(file_offset))?;
        match unpack_state(py, &mut state, data) {
            Ok(()) => {
                let wrapped = Structure::wrap(py, state)?;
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

    fn parse_impl(
        &self,
        py: Python<'_>,
        name: Option<PathBuf>,
        data: Option<Vec<u8>>,
        fast_load: bool,
        max_offset: u64,
    ) -> PyResult<()> {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.fast_load = fast_load;
        }
        let (file_data, fileno, from_file) = if let Some(fname) = name {
            let metadata = std::fs::metadata(&fname).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    PyFileNotFoundError::new_err(format!(
                        "[Errno 2] No such file or directory: '{}'",
                        fname.display()
                    ))
                } else {
                    PyErr::from(err)
                }
            })?;
            if metadata.len() == 0 {
                return Err(pe_format_error("The file is empty"));
            }
            let file = std::fs::File::open(&fname).map_err(|err| {
                let msg = err.to_string();
                let msg = if msg.is_empty() { String::new() } else { msg };
                PyErr::new::<pyo3::exceptions::PyException, _>(format!(
                    "Unable to access file '{}': {msg}",
                    fname.display()
                ))
            })?;
            #[cfg(unix)]
            let fileno = {
                use std::os::unix::io::AsRawFd;
                file.as_raw_fd() as i64
            };
            #[cfg(not(unix))]
            let fileno = 0i64;
            let mut reader = std::io::BufReader::new(file);
            let mut bytes = Vec::new();
            use std::io::Read;
            reader.read_to_end(&mut bytes).map_err(|err| {
                let msg = err.to_string();
                PyErr::new::<pyo3::exceptions::PyException, _>(format!(
                    "Unable to access file '{}': {msg}",
                    fname.display()
                ))
            })?;
            (bytes, Some(fileno), true)
        } else if let Some(data) = data {
            (data, None, false)
        } else {
            return Err(PyValueError::new_err("Must supply either name or data"));
        };
        {
            let mut inner = self.inner.lock().unwrap();
            inner.state = Arc::new(PeState::new(file_data));
            inner.fileno = fileno;
            inner.from_file = Some(from_file);
        }
        let data_len = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_len()
        };
        if !fast_load {
            let mut counts = [0usize; 256];
            let mut order: Vec<u8> = Vec::new();
            {
                let inner = self.inner.lock().unwrap();
                let data = inner.state.data.read().unwrap();
                for byte in data.iter() {
                    if counts[*byte as usize] == 0 {
                        order.push(*byte);
                    }
                    counts[*byte as usize] += 1;
                }
            }
            for byte in &order {
                let byte_count = counts[*byte as usize];
                if (*byte == 0 && byte_count as f64 / data_len as f64 > 0.5)
                    || (*byte != 0 && byte_count as f64 / data_len as f64 > 0.15)
                {
                    let inner = self.inner.lock().unwrap();
                    inner.state.add_warning(format!(
                        "Byte {byte:#04x} makes up {:.4}% of the file's contents. This may indicate truncation / malformation.",
                        100.0 * byte_count as f64 / data_len as f64
                    ));
                }
            }
        }
        let dos_header_data: Vec<u8> = {
            let inner = self.inner.lock().unwrap();
            let data = inner.state.data.read().unwrap();
            data[..64.min(data.len())].to_vec()
        };
        if dos_header_data.len() != 64 {
            return Err(pe_format_error(
                "Unable to read the DOS Header, possibly a truncated file.",
            ));
        }
        let dos_header = self.unpack_data(py, IMAGE_DOS_HEADER_FORMAT, &dos_header_data, 0)?;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.dos_header = dos_header;
        }
        {
            let inner = self.inner.lock().unwrap();
            if inner.dos_header.is_none() {
                return Err(pe_format_error("DOS Header magic not found."));
            }
        }
        let (e_magic, e_lfanew) = {
            let inner = self.inner.lock().unwrap();
            let dos = inner.dos_header.clone().unwrap();
            let dos_bound = dos.bind(py);
            let dos_state_ref_3 = dos_bound.borrow();
            let dos_state = dos_state_ref_3.state.lock().unwrap();
            (
                state_get_u64(py, &dos_state, "e_magic")?,
                state_get_u64(py, &dos_state, "e_lfanew")?,
            )
        };
        if e_magic == 0x4D5A {
            return Err(pe_format_error("Probably a ZM Executable (not a PE file)."));
        }
        {
            let inner = self.inner.lock().unwrap();
            if inner.dos_header.is_none() || e_magic != 0x5A4D {
                return Err(pe_format_error("DOS Header magic not found."));
            }
        }
        if e_lfanew > data_len as u64 {
            return Err(pe_format_error(
                "Invalid e_lfanew value, probably not a PE file",
            ));
        }
        let nt_headers_offset = e_lfanew;
        let nt_data: Vec<u8> = {
            let inner = self.inner.lock().unwrap();
            let data = inner.state.data.read().unwrap();
            let start = nt_headers_offset as usize;
            let end = (start + 4).min(data.len());
            if start >= data.len() {
                Vec::new()
            } else {
                data[start..end].to_vec()
            }
        };
        let nt_headers = self.unpack_data(py, IMAGE_NT_HEADERS_FORMAT, &nt_data, nt_headers_offset)?;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.nt_headers = nt_headers;
        }
        let signature = {
            let inner = self.inner.lock().unwrap();
            match &inner.nt_headers {
                Some(nt) => {
                    let nt_state_bound_4 = nt.bind(py);
                    let nt_state_ref_5 = nt_state_bound_4.borrow();
                    let nt_state = nt_state_ref_5.state.lock().unwrap();
                    Some(state_get_u64(py, &nt_state, "Signature")?)
                }
                None => None,
            }
        };
        match signature {
            None => return Err(pe_format_error("NT Headers not found.")),
            Some(0) => return Err(pe_format_error("NT Headers not found.")),
            Some(sig) => {
                if sig & 0xFFFF == 0x454E {
                    return Err(pe_format_error(
                        "Invalid NT Headers signature. Probably a NE file",
                    ));
                }
                if sig & 0xFFFF == 0x454C {
                    return Err(pe_format_error(
                        "Invalid NT Headers signature. Probably a LE file",
                    ));
                }
                if sig & 0xFFFF == 0x584C {
                    return Err(pe_format_error(
                        "Invalid NT Headers signature. Probably a LX file",
                    ));
                }
                if sig & 0xFFFF == 0x5A56 {
                    return Err(pe_format_error(
                        "Invalid NT Headers signature. Probably a TE file",
                    ));
                }
                if sig != 0x00004550 {
                    return Err(pe_format_error("Invalid NT Headers signature."));
                }
            }
        }
        let file_header_data: Vec<u8> = {
            let inner = self.inner.lock().unwrap();
            let data = inner.state.data.read().unwrap();
            let start = nt_headers_offset as usize + 4;
            let end = (start + 32).min(data.len());
            if start >= data.len() {
                Vec::new()
            } else {
                data[start..end].to_vec()
            }
        };
        let file_header = self.unpack_data(
            py,
            IMAGE_FILE_HEADER_FORMAT,
            &file_header_data,
            nt_headers_offset + 4,
        )?;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.file_header = file_header;
        }
        {
            let inner = self.inner.lock().unwrap();
            if inner.file_header.is_none() {
                return Err(pe_format_error("File Header missing"));
            }
        }
        let file_characteristics = {
            let inner = self.inner.lock().unwrap();
            let file_header = inner.file_header.clone().unwrap();
            let state_bound_6 = file_header.bind(py);
            let state_ref_7 = state_bound_6.borrow();
            let state = state_ref_7.state.lock().unwrap();
            state_get_u64(py, &state, "Characteristics")?
        };
        {
            let inner = self.inner.lock().unwrap();
            let file_header = inner.file_header.clone().unwrap();
            set_flags_on_structure(
                py,
                &file_header,
                file_characteristics,
                "IMAGE_FILE_",
                IMAGE_CHARACTERISTICS_PAIRS,
            )?;
        }
        let (size_of_optional_header, number_of_sections) = {
            let inner = self.inner.lock().unwrap();
            let file_header = inner.file_header.clone().unwrap();
            let state_bound_8 = file_header.bind(py);
            let state_ref_9 = state_bound_8.borrow();
            let state = state_ref_9.state.lock().unwrap();
            (
                state_get_u64(py, &state, "SizeOfOptionalHeader")?,
                state_get_u64(py, &state, "NumberOfSections")?,
            )
        };
        let optional_header_offset = nt_headers_offset + 4 + 20;
        let sections_offset = optional_header_offset + size_of_optional_header;
        let opt_data_256: Vec<u8> = {
            let inner = self.inner.lock().unwrap();
            let data = inner.state.data.read().unwrap();
            let start = optional_header_offset as usize;
            let end = (start + 256).min(data.len());
            if start >= data.len() {
                Vec::new()
            } else {
                data[start..end].to_vec()
            }
        };
        let mut optional_header = self.unpack_data(
            py,
            IMAGE_OPTIONAL_HEADER_FORMAT,
            &opt_data_256,
            optional_header_offset,
        )?;
        if optional_header.is_none() {
            let opt_data_512_len = {
                let inner = self.inner.lock().unwrap();
                let data = inner.state.data.read().unwrap();
                let start = optional_header_offset as usize;
                let end = (start + 0x200).min(data.len());
                if start >= data.len() {
                    0
                } else {
                    end - start
                }
            };
            if opt_data_512_len >= 69 {
                let mut padded: Vec<u8> = {
                    let inner = self.inner.lock().unwrap();
                    let data = inner.state.data.read().unwrap();
                    let start = optional_header_offset as usize;
                    let end = (start + 0x200).min(data.len());
                    data[start..end].to_vec()
                };
                padded.extend_from_slice(&[0u8; 128]);
                optional_header = self.unpack_data(
                    py,
                    IMAGE_OPTIONAL_HEADER_FORMAT,
                    &padded,
                    optional_header_offset,
                )?;
            }
        }
        let mut pe_type: Option<u32> = None;
        if let Some(opt) = &optional_header {
            let magic = {
                let state_bound_10 = opt.bind(py);
                let state_ref_11 = state_bound_10.borrow();
                let state = state_ref_11.state.lock().unwrap();
                state_get_u64(py, &state, "Magic")?
            };
            if magic == 0x10B {
                pe_type = Some(0x10B);
            } else if magic == 0x20B {
                pe_type = Some(0x20B);
                let opt_data_512: Vec<u8> = {
                    let inner = self.inner.lock().unwrap();
                    let data = inner.state.data.read().unwrap();
                    let start = optional_header_offset as usize;
                    let end = (start + 0x200).min(data.len());
                    if start >= data.len() {
                        Vec::new()
                    } else {
                        data[start..end].to_vec()
                    }
                };
                optional_header = self.unpack_data(
                    py,
                    IMAGE_OPTIONAL_HEADER64_FORMAT,
                    &opt_data_512,
                    optional_header_offset,
                )?;
                if optional_header.is_none() {
                    let opt_data_512_len = opt_data_512.len();
                    if opt_data_512_len >= 73 {
                        let mut padded = opt_data_512.clone();
                        padded.extend_from_slice(&[0u8; 128]);
                        optional_header = self.unpack_data(
                            py,
                            IMAGE_OPTIONAL_HEADER64_FORMAT,
                            &padded,
                            optional_header_offset,
                        )?;
                    }
                }
            }
        }
        if optional_header.is_none() {
            return Err(pe_format_error(
                "No Optional Header found, invalid PE32 or PE32+ file.",
            ));
        }
        if pe_type.is_none() {
            let magic = {
                let opt = optional_header.clone().unwrap();
                let state_bound_12 = opt.bind(py);
                let state_ref_13 = state_bound_12.borrow();
                let state = state_ref_13.state.lock().unwrap();
                state_get_u64(py, &state, "Magic")?
            };
            let inner = self.inner.lock().unwrap();
            inner.state.add_warning(format!(
                "Invalid type {magic:#06x} in Optional Header."
            ));
        }
        let (dll_characteristics, number_of_rva_and_sizes, address_of_entry_point, size_of_headers, section_alignment, file_alignment) = {
            let opt = optional_header.clone().unwrap();
            let state_bound_14 = opt.bind(py);
            let state_ref_15 = state_bound_14.borrow();
            let state = state_ref_15.state.lock().unwrap();
            (
                state_get_u64(py, &state, "DllCharacteristics")?,
                state_get_u64(py, &state, "NumberOfRvaAndSizes")?,
                state_get_u64(py, &state, "AddressOfEntryPoint")?,
                state_get_u64(py, &state, "SizeOfHeaders")?,
                state_get_u64(py, &state, "SectionAlignment")?,
                state_get_u64(py, &state, "FileAlignment")?,
            )
        };
        {
            let opt = optional_header.clone().unwrap();
            set_flags_on_structure(
                py,
                &opt,
                dll_characteristics,
                "IMAGE_DLLCHARACTERISTICS_",
                DLL_CHARACTERISTICS_PAIRS,
            )?;
        }
        {
            let mut inner = self.inner.lock().unwrap();
            inner.optional_header = optional_header.clone();
            inner.pe_type = pe_type;
            *inner.state.file_alignment.write().unwrap() = file_alignment as u32;
            *inner.state.section_alignment.write().unwrap() = section_alignment as u32;
        }
        let optional_header_size = {
            let opt = optional_header.clone().unwrap();
            let state_bound_16 = opt.bind(py);
            let state_ref_17 = state_bound_16.borrow();
            let state = state_ref_17.state.lock().unwrap();
            state.format_length as u64
        };
        let mut data_directory_offset = optional_header_offset + optional_header_size;
        {
            let nt = {
                let inner = self.inner.lock().unwrap();
                inner.nt_headers.clone().unwrap()
            };
            let file_header = {
                let inner = self.inner.lock().unwrap();
                inner.file_header.clone().unwrap()
            };
            let opt = optional_header.clone().unwrap();
            let nt_state_bound_18 = nt.bind(py);
            let nt_state = nt_state_bound_18.borrow();
            let mut nt_locked = nt_state.state.lock().unwrap();
            nt_locked
                .values
                .insert("FILE_HEADER".to_string(), file_header.into_any());
            nt_locked
                .values
                .insert("OPTIONAL_HEADER".to_string(), opt.into_any());
        }
        let mut directory_count = (number_of_rva_and_sizes & 0x7FFFFFFF) as u64;
        let directory_delta = ((size_of_optional_header as i64
            - (optional_header_size as i64 + directory_count as i64 * 8))
            / 8)
        .max(0) as u64;
        if directory_delta > 0 && directory_delta <= 16 - directory_count.min(16) {
            let inner = self.inner.lock().unwrap();
            inner.state.add_warning(format!(
                "SizeOfOptionalHeader indicates that NumberOfRvaAndSizes is off by at least {directory_delta}."
            ));
            directory_count += directory_delta;
        }
        if address_of_entry_point < size_of_headers {
            let inner = self.inner.lock().unwrap();
            inner.state.add_warning(
                "SizeOfHeaders is smaller than AddressOfEntryPoint: this file cannot run under Windows 8.".to_string(),
            );
        }
        if number_of_rva_and_sizes > 0x10 {
            let inner = self.inner.lock().unwrap();
            inner.state.add_warning(format!(
                "Suspicious NumberOfRvaAndSizes in the Optional Header. Normal values are never larger than 0x10, the value is: {number_of_rva_and_sizes:#x}"
            ));
        }
        let directory_names: [&str; 16] = [
            "IMAGE_DIRECTORY_ENTRY_EXPORT",
            "IMAGE_DIRECTORY_ENTRY_IMPORT",
            "IMAGE_DIRECTORY_ENTRY_RESOURCE",
            "IMAGE_DIRECTORY_ENTRY_EXCEPTION",
            "IMAGE_DIRECTORY_ENTRY_SECURITY",
            "IMAGE_DIRECTORY_ENTRY_BASERELOC",
            "IMAGE_DIRECTORY_ENTRY_DEBUG",
            "IMAGE_DIRECTORY_ENTRY_COPYRIGHT",
            "IMAGE_DIRECTORY_ENTRY_GLOBALPTR",
            "IMAGE_DIRECTORY_ENTRY_TLS",
            "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG",
            "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT",
            "IMAGE_DIRECTORY_ENTRY_IAT",
            "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
            "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR",
            "IMAGE_DIRECTORY_ENTRY_RESERVED",
        ];
        let mut data_directory: Vec<Py<Structure>> = Vec::new();
        for i in 0..directory_count {
            let remaining = {
                let inner = self.inner.lock().unwrap();
                let data = inner.state.data.read().unwrap();
                data.len() as i64 - data_directory_offset as i64
            };
            if remaining == 0 {
                break;
            }
            let dir_data: Vec<u8> = {
                let inner = self.inner.lock().unwrap();
                let data = inner.state.data.read().unwrap();
                let start = data_directory_offset as usize;
                if remaining < 8 {
                    let mut chunk = if start <= data.len() {
                        data[start..].to_vec()
                    } else {
                        Vec::new()
                    };
                    chunk.extend_from_slice(&[0u8; 8]);
                    chunk
                } else {
                    let end = (start + 0x100).min(data.len());
                    data[start..end].to_vec()
                }
            };
            let dir_entry = self.unpack_data(
                py,
                IMAGE_DATA_DIRECTORY_FORMAT,
                &dir_data,
                data_directory_offset,
            )?;
            let dir_entry = match dir_entry {
                Some(entry) => entry,
                None => break,
            };
            if (i as usize) >= directory_names.len() {
                break;
            }
            {
                let state_bound_19 = dir_entry.bind(py);
                let state = state_bound_19.borrow();
                let mut locked = state.state.lock().unwrap();
                locked.name = directory_names[i as usize].to_string();
            }
            data_directory_offset += 8;
            data_directory.push(dir_entry);
            if data_directory_offset
                >= optional_header_offset + optional_header_size + 16 * 8
            {
                break;
            }
        }
        {
            let opt = optional_header.clone().unwrap();
            let opt_state_bound_20 = opt.bind(py);
            let opt_state = opt_state_bound_20.borrow();
            let mut locked = opt_state.state.lock().unwrap();
            let list = PyList::new(
                py,
                data_directory.iter().map(|d| d.clone_ref(py).into_any()),
            )?;
            locked
                .values
                .insert("DATA_DIRECTORY".to_string(), list.into_any().unbind());
        }
        let sections_end_offset = self.parse_sections_impl(py, sections_offset, max_offset)?;
        let header: Vec<u8> = {
            let inner = self.inner.lock().unwrap();
            let data = inner.state.data.read().unwrap();
            let mut raw_pointers: Vec<u64> = Vec::new();
            for section in &inner.sections {
                let state_bound_21 = section.bind(py);
                let state_ref_22 = state_bound_21.borrow();
                let state = state_ref_22.state.lock().unwrap();
                let pointer_to_raw_data = state_get_u64(py, &state, "PointerToRawData")?;
                if pointer_to_raw_data > 0 {
                    raw_pointers.push(
                        inner
                            .state
                            .adjust_pointer_to_raw_data(pointer_to_raw_data),
                    );
                }
            }
            let lowest = raw_pointers.iter().min().copied();
            let end = match lowest {
                Some(lowest) if lowest != 0 && lowest >= sections_end_offset => {
                    lowest as usize
                }
                _ => sections_end_offset as usize,
            };
            data[..end.min(data.len())].to_vec()
        };
        {
            let mut inner = self.inner.lock().unwrap();
            inner.header = header;
        }
        let entry_point_section = self.get_section_by_rva_impl(py, address_of_entry_point)?;
        if let Some(_section) = entry_point_section {
            let ep_offset = self.get_offset_from_rva_impl(py, address_of_entry_point)?;
            if ep_offset > data_len as u64 {
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Possibly corrupt file. AddressOfEntryPoint lies outside the file. AddressOfEntryPoint: {address_of_entry_point:#x}"
                ));
            }
        } else {
            let inner = self.inner.lock().unwrap();
            inner.state.add_warning(format!(
                "AddressOfEntryPoint lies outside the sections' boundaries. AddressOfEntryPoint: {address_of_entry_point:#x}"
            ));
        }
        if !fast_load {
            self.full_load_impl(py)?;
        }
        let _ = number_of_sections;
        Ok(())
    }
}

pub fn human_readable_size(value: u64) -> String {
    if value == 0 {
        return "0B".to_string();
    }
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"];
    let bit_length = 64 - value.leading_zeros() as usize;
    let i = ((bit_length - 1) / 10).min(units.len() - 1);
    let mut display_value = value as f64 / (1u64 << (10 * i)) as f64;
    let precision: usize;
    if display_value.fract() == 0.0 {
        precision = 0;
    } else {
        precision = 1;
        display_value = ((value * 10) as f64).floor() / 10.0;
    }
    format!("{display_value:.precision$}{}", units[i])
}

pub fn splice_bytes(data: &mut Vec<u8>, offset: usize, replacement: &[u8]) {
    if offset >= data.len() {
        data.extend_from_slice(replacement);
    } else {
        let end = (offset + replacement.len()).min(data.len());
        data.splice(offset..end, replacement.iter().copied());
    }
}

#[pyclass(name = "RichHeader", module = "pefile_rs")]
pub struct RichHeader {
    #[pyo3(get, set)]
    pub checksum: Option<u64>,
    #[pyo3(get, set)]
    pub values: PyObject,
    #[pyo3(get, set)]
    pub key: PyObject,
    #[pyo3(get, set)]
    pub raw_data: PyObject,
    #[pyo3(get, set)]
    pub clear_data: PyObject,
}

impl PE {
    pub fn parse_sections_impl(&self, py: Python<'_>, offset: u64, max_offset: u64) -> PyResult<u64> {
        let (number_of_sections, pointer_to_symbol_table, number_of_symbols, file_alignment) = {
            let inner = self.inner.lock().unwrap();
            let file_header = inner.file_header.clone().unwrap();
            let file_state_bound_23 = file_header.bind(py);
            let file_state_ref_24 = file_state_bound_23.borrow();
            let file_state = file_state_ref_24.state.lock().unwrap();
            let number_of_sections = state_get_u64(py, &file_state, "NumberOfSections")?;
            let pointer_to_symbol_table = state_get_u64(py, &file_state, "PointerToSymbolTable")?;
            let number_of_symbols = state_get_u64(py, &file_state, "NumberOfSymbols")?;
            let file_alignment = *inner.state.file_alignment.read().unwrap() as u64;
            (
                number_of_sections,
                pointer_to_symbol_table as u32,
                number_of_symbols as u32,
                file_alignment,
            )
        };
        let data_len = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_len()
        };
        {
            let mut inner = self.inner.lock().unwrap();
            inner.sections = Vec::new();
        }
        let pe_state = {
            let inner = self.inner.lock().unwrap();
            Arc::clone(&inner.state)
        };
        let max_sections = module_global_u64(py, "MAX_SECTIONS", 0x800);
        for i in 0..number_of_sections {
            if i >= max_sections {
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Too many sections {number_of_sections} (>={max_sections})"
                ));
                break;
            }
            let mut simultaneous_errors = 0u32;
            let section = SectionStructure::new_section(
                py,
                format_tuple(IMAGE_SECTION_HEADER_FORMAT),
                Arc::clone(&pe_state),
                (pointer_to_symbol_table, number_of_symbols),
            )?;
            let section_offset = offset + 40 * i;
            {
                let bound = section.bind(py);
                let state = bound.borrow();
                let mut locked = state.state.lock().unwrap();
                locked.file_offset = Some(section_offset);
            }
            let section_data: Vec<u8> = {
                let inner = self.inner.lock().unwrap();
                let data = inner.state.data.read().unwrap();
                let start = section_offset as usize;
                let end = (start + 40).min(data.len());
                if start >= data.len() {
                    Vec::new()
                } else {
                    data[start..end].to_vec()
                }
            };
            if count_zeroes(&section_data) == 40 {
                let inner = self.inner.lock().unwrap();
                inner
                    .state
                    .add_warning(format!("Invalid section {i}. Contents are null-bytes."));
                break;
            }
            if section_data.is_empty() {
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Invalid section {i}. No data in the file (is this corkami's virtsectblXP?)."
                ));
                break;
            }
            {
                let bound = section.bind(py);
                bound.call_method1("__unpack__", (section_data.clone(),))?;
            }
            let (size_of_raw_data, pointer_to_raw_data, misc_virtual_size, virtual_address, characteristics) = {
                let bound = section.bind(py);
                let state_ref_25 = bound.borrow();
                let state = state_ref_25.state.lock().unwrap();
                (
                    state_get_u64(py, &state, "SizeOfRawData")?,
                    state_get_u64(py, &state, "PointerToRawData")?,
                    state_get_u64(py, &state, "Misc_VirtualSize")?,
                    state_get_u64(py, &state, "VirtualAddress")?,
                    state_get_u64(py, &state, "Characteristics")?,
                )
            };
            if size_of_raw_data + pointer_to_raw_data > data_len as u64 {
                simultaneous_errors += 1;
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Error parsing section {i}. SizeOfRawData is larger than file."
                ));
            }
            if pe_state.adjust_pointer_to_raw_data(pointer_to_raw_data) > data_len as u64 {
                simultaneous_errors += 1;
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Error parsing section {i}. PointerToRawData points beyond the end of the file."
                ));
            }
            if misc_virtual_size > max_offset {
                simultaneous_errors += 1;
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Suspicious value found parsing section {i}. VirtualSize is extremely large > {}.",
                    human_readable_size(max_offset)
                ));
            }
            if pe_state.adjust_section_alignment(virtual_address) > max_offset {
                simultaneous_errors += 1;
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Suspicious value found parsing section {i}. VirtualAddress is beyond {max_offset:#x}."
                ));
            }
            if file_alignment != 0 && pointer_to_raw_data % file_alignment != 0 {
                simultaneous_errors += 1;
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Error parsing section {i}. PointerToRawData should normally be a multiple of FileAlignment, this might imply the file is trying to confuse tools which parse this incorrectly."
                ));
            }
            if simultaneous_errors >= 3 {
                let inner = self.inner.lock().unwrap();
                inner
                    .state
                    .add_warning("Too many warnings parsing section. Aborting.".to_string());
                break;
            }
            set_flags_on_section(
                py,
                &section,
                characteristics,
                "IMAGE_SCN_",
                SECTION_CHARACTERISTICS_PAIRS,
            )?;
            {
                let bound = section.bind(py);
                let state = bound.borrow();
                let mut locked = state.state.lock().unwrap();
                locked
                    .values
                    .insert("index_in_file".to_string(), i.into_pyobject(py)?.into_any().unbind());
            }
            {
                let mut inner = self.inner.lock().unwrap();
                inner
                    .structures_state
                    .push(section.bind(py).borrow().state.clone());
                inner
                    .structures_py
                    .push(section.clone_ref(py).into_any());
                inner.sections.push(section);
            }
        }
        {
            let mut inner = self.inner.lock().unwrap();
            let mut with_va: Vec<(u64, Py<SectionStructure>)> = Vec::new();
            for section in inner.sections.drain(..) {
                let state_bound_26 = section.bind(py);
                let state_ref_27 = state_bound_26.borrow();
                let state = state_ref_27.state.lock().unwrap();
                let va = state_get_u64(py, &state, "VirtualAddress")?;
                with_va.push((va, section));
            }
            with_va.sort_by_key(|(va, _)| *va);
            let sorted: Vec<Py<SectionStructure>> =
                with_va.into_iter().map(|(_, s)| s).collect();
            for (idx, section) in sorted.iter().enumerate() {
                let next_va: Option<u64> = if idx == sorted.len() - 1 {
                    None
                } else {
                    let next = &sorted[idx + 1];
                    let state_bound_28 = next.bind(py);
                    let state_ref_29 = state_bound_28.borrow();
                    let state = state_ref_29.state.lock().unwrap();
                    Some(state_get_u64(py, &state, "VirtualAddress")?)
                };
                let state_bound_30 = section.bind(py);
                let state = state_bound_30.borrow();
                let mut locked = state.state.lock().unwrap();
                locked.values.insert(
                    "next_section_virtual_address".to_string(),
                    match next_va {
                        Some(va) => va.into_pyobject(py)?.into_any().unbind(),
                        None => py.None(),
                    },
                );
            }
            inner.sections = sorted;
        }
        {
            let sections = {
                let inner = self.inner.lock().unwrap();
                inner.sections.clone()
            };
            for section in &sections {
                let (write_flag, execute_flag, name_bytes) = {
                    let bound = section.bind(py);
                    let state_ref_31 = bound.borrow();
                    let state = state_ref_31.state.lock().unwrap();
                    let write_flag = state
                        .values
                        .get("IMAGE_SCN_MEM_WRITE")
                        .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                        .unwrap_or(false);
                    let execute_flag = state
                        .values
                        .get("IMAGE_SCN_MEM_EXECUTE")
                        .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                        .unwrap_or(false);
                    let raw_name = state
                        .values
                        .get("Name")
                        .and_then(|v| v.bind(py).extract::<Vec<u8>>().ok())
                        .unwrap_or_default();
                    (write_flag, execute_flag, raw_name)
                };
                if write_flag && execute_flag {
                    let trimmed: Vec<u8> = {
                        let mut end = name_bytes.len();
                        while end > 0 && name_bytes[end - 1] == 0 {
                            end -= 1;
                        }
                        name_bytes[..end].to_vec()
                    };
                    let is_page = trimmed == b"PAGE";
                    let is_driver = if is_page {
                        self.is_driver_impl(py)?
                    } else {
                        false
                    };
                    if !(is_page && is_driver) {
                        let index_in_file = {
                            let bound = section.bind(py);
                            let state_ref_32 = bound.borrow();
                            let state = state_ref_32.state.lock().unwrap();
                            state
                                .values
                                .get("index_in_file")
                                .and_then(|v| v.bind(py).extract::<u64>().ok())
                                .unwrap_or(0)
                        };
                        let inner = self.inner.lock().unwrap();
                        inner.state.add_warning(format!(
                            "Suspicious flags set for section {index_in_file}. Both IMAGE_SCN_MEM_WRITE and IMAGE_SCN_MEM_EXECUTE are set. This might indicate a packed executable."
                        ));
                    }
                }
            }
        }
        let sections_non_empty = {
            let inner = self.inner.lock().unwrap();
            !inner.sections.is_empty()
        };
        if number_of_sections > 0 && sections_non_empty {
            Ok(offset + 40 * number_of_sections)
        } else {
            Ok(offset)
        }
    }

    pub fn parse_data_directories_impl(
        &self,
        py: Python<'_>,
        directories: Option<Vec<u64>>,
        forwarded_exports_only: bool,
        import_dllnames_only: bool,
    ) -> PyResult<()> {
        self.parse_data_directories_impl_with_pe(
            py,
            directories,
            forwarded_exports_only,
            import_dllnames_only,
            None,
        )
    }

    pub fn parse_data_directories_impl_with_pe(
        &self,
        py: Python<'_>,
        directories: Option<Vec<u64>>,
        forwarded_exports_only: bool,
        import_dllnames_only: bool,
        pe_obj: Option<Py<PE>>,
    ) -> PyResult<()> {
        let snapshots = self.data_directory_snapshots(py)?;
        let selectors = directories.map(|dirs| {
            dirs.into_iter()
                .filter_map(|value| {
                    u32::try_from(value).ok().map(DirSelector::Int)
                })
                .collect::<Vec<_>>()
        });
        let visits = visit_data_directories(
            &snapshots,
            selectors.as_deref(),
            forwarded_exports_only,
            import_dllnames_only,
        );
        for visit in visits {
            if let Some(call) = &visit.parse {
                // The export directory is parsed lazily on first access, so
                // that ExportData can hold a real reference to its owning
                // PE. A construction-time full load (no Py<PE> yet) skips
                // it; explicit full_load / parse_data_directories calls
                // carry the PE object and parse it.
                if visit.entry_name == "IMAGE_DIRECTORY_ENTRY_EXPORT" && pe_obj.is_none() {
                    continue;
                }
                let value = if call.forwarded_only || call.dllnames_only {
                    self.parse_directory_entry(
                        py,
                        visit.entry_name,
                        call.rva,
                        call.size,
                        call.forwarded_only,
                        call.dllnames_only,
                        pe_obj.as_ref(),
                    )?
                } else {
                    match self.parse_directory_entry(
                        py,
                        visit.entry_name,
                        call.rva,
                        call.size,
                        false,
                        false,
                        pe_obj.as_ref(),
                    ) {
                        Ok(value) => value,
                        Err(error) => {
                            if is_pe_format_error(py, &error) {
                                let inner = self.inner.lock().unwrap();
                                inner.state.add_warning(
                                    failed_to_process_directory_warning_for_error(
                                        py,
                                        visit.entry_name,
                                        &error,
                                    ),
                                );
                                None
                            } else {
                                return Err(error);
                            }
                        }
                    }
                };
                if let Some(value) = value {
                    if value.bind(py).is_truthy()? {
                        let mut inner = self.inner.lock().unwrap();
                        inner.extra.insert(
                            directory_attribute_name(visit.entry_name).to_string(),
                            value,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn data_directory_snapshots(&self, py: Python<'_>) -> PyResult<Vec<(u32, u32)>> {
        let optional_header = {
            let inner = self.inner.lock().unwrap();
            inner.optional_header.clone()
        };
        let Some(optional_header) = optional_header else {
            return Ok(Vec::new());
        };
        let bound = optional_header.bind(py);
        let state_ref = bound.borrow();
        let state = state_ref.state.lock().unwrap();
        let Some(list) = state.values.get("DATA_DIRECTORY") else {
            return Ok(Vec::new());
        };
        let mut snapshots = Vec::new();
        for item in list.bind(py).try_iter()? {
            let entry = item?.extract::<Py<Structure>>()?;
            let entry_bound = entry.bind(py);
            let entry_ref = entry_bound.borrow();
            let entry_state = entry_ref.state.lock().unwrap();
            snapshots.push((
                state_get_u64(py, &entry_state, "VirtualAddress")? as u32,
                state_get_u64(py, &entry_state, "Size")? as u32,
            ));
        }
        Ok(snapshots)
    }

    fn parse_directory_entry(
        &self,
        py: Python<'_>,
        entry_name: &str,
        rva: u32,
        size: u32,
        forwarded_only: bool,
        dllnames_only: bool,
        pe_obj: Option<&Py<PE>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        let _ = (py, rva, size, forwarded_only, dllnames_only);
        match entry_name {
            "IMAGE_DIRECTORY_ENTRY_BASERELOC" => {
                let relocations = self.parse_image_base_relocation_list_impl(
                    py,
                    rva as u64,
                    size as u64,
                    None,
                )?;
                Ok(Some(
                    relocations
                        .into_pyobject(py)?
                        .into_any()
                        .unbind(),
                ))
            }
            "IMAGE_DIRECTORY_ENTRY_TLS" => {
                let tls = self.parse_directory_tls_impl(py, rva as u64, size as u64)?;
                Ok(tls.map(|tls| tls.into_any()))
            }
            "IMAGE_DIRECTORY_ENTRY_RESOURCE" => {
                let resources =
                    self.parse_resources_directory_dispatch_impl(py, rva as u64, size as u64)?;
                Ok(resources.map(|resources| resources.into_any()))
            }
            "IMAGE_DIRECTORY_ENTRY_DEBUG" => {
                let debug = self.parse_debug_directory_impl(py, rva as u64, size as u64)?;
                Ok(debug.map(|debug| {
                    debug.into_pyobject(py).unwrap().into_any().unbind()
                }))
            }
            "IMAGE_DIRECTORY_ENTRY_IMPORT" => {
                let imports = self.parse_import_directory_impl(
                    py,
                    pe_obj.cloned(),
                    rva as u64,
                    size as u64,
                    dllnames_only,
                )?;
                Ok(Some(
                    imports.into_pyobject(py)?.into_any().unbind(),
                ))
            }
            "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT" => {
                let imports = self.parse_delay_import_directory_impl(
                    py,
                    pe_obj.cloned(),
                    rva as u64,
                    size as u64,
                )?;
                Ok(Some(
                    imports.into_pyobject(py)?.into_any().unbind(),
                ))
            }
            "IMAGE_DIRECTORY_ENTRY_EXPORT" => {
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.export_parse_attempted = true;
                }
                let exports = self.parse_export_directory_impl(
                    py,
                    pe_obj.cloned(),
                    rva as u64,
                    size as u64,
                    forwarded_only,
                )?;
                Ok(exports.map(|exports| exports.into_any()))
            }
            "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG" => {
                let load_config =
                    self.parse_directory_load_config_impl(py, rva as u64, size as u64)?;
                Ok(load_config.map(|load_config| load_config.into_any()))
            }
            "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT" => {
                let imports = self.parse_directory_bound_imports_impl(py, rva as u64, size as u64)?;
                Ok(imports.map(|imports| {
                    imports.into_pyobject(py).unwrap().into_any().unbind()
                }))
            }
            "IMAGE_DIRECTORY_ENTRY_EXCEPTION" => {
                let exceptions = self.parse_directory_exceptions_impl(py, rva as u64, size as u64)?;
                Ok(exceptions.map(|exceptions| {
                    exceptions.into_pyobject(py).unwrap().into_any().unbind()
                }))
            }
            _ => Ok(None),
        }
    }

    pub fn parse_rich_header_impl(&self, py: Python<'_>) -> PyResult<Option<Py<PyDict>>> {
        let (data, opt_file_offset) = {
            let inner = self.inner.lock().unwrap();
            let data = inner.state.data_clone();
            let opt = inner.optional_header.clone().unwrap();
            let opt_offset_bound_33 = opt.bind(py);
            let opt_offset_ref_34 = opt_offset_bound_33.borrow();
            let opt_offset = opt_offset_ref_34.state.lock().unwrap().file_offset;
            (data, opt_offset.unwrap_or(0) as usize)
        };
        let rich_index = find_subslice(&data, b"Rich", 0x50, opt_file_offset);
        let rich_index = match rich_index {
            Some(idx) => idx,
            None => return Ok(None),
        };
        let mut sub = [0u8; 4];
        if rich_index + 8 > data.len() {
            return Ok(None);
        }
        for i in 0..4 {
            sub[i] = b"DanS"[i] ^ data[rich_index + 4 + i];
        }
        let dans_index = find_subslice(&data, &sub, 0x40, opt_file_offset).unwrap_or(0x80);
        let mut rich_data = if dans_index > rich_index + 8 {
            Vec::new()
        } else {
            data[dans_index..rich_index + 8].to_vec()
        };
        rich_data.truncate(4 * (rich_data.len() / 4));
        let dword_count = rich_data.len() / 4;
        let mut unpacked: Vec<u32> = Vec::with_capacity(dword_count);
        for i in 0..dword_count {
            unpacked.push(u32::from_le_bytes(
                rich_data[i * 4..i * 4 + 4].try_into().unwrap(),
            ));
        }
        const RICH: u32 = 0x68636952;
        const DANS: u32 = 0x536E6144;
        if !unpacked.contains(&RICH) {
            return Ok(None);
        }
        let rich_pos = unpacked.iter().position(|v| *v == RICH).unwrap();
        if rich_pos + 1 >= unpacked.len() || unpacked.len() < 4 {
            return Ok(None);
        }
        let key = unpacked[rich_pos + 1].to_le_bytes();
        let rich_end = find_subslice(&rich_data, b"Rich", 0, rich_data.len()).unwrap_or(rich_data.len());
        let raw_data = rich_data[..rich_end].to_vec();
        let mut clear_data: Vec<u8> = Vec::with_capacity(raw_data.len());
        for (idx, val) in raw_data.iter().enumerate() {
            clear_data.push(val ^ key[idx % key.len()]);
        }
        let checksum = u32::from_le_bytes(key);
        if unpacked[0] != DANS ^ checksum
            || unpacked[1] != checksum
            || unpacked[2] != checksum
            || unpacked[3] != checksum
        {
            let inner = self.inner.lock().unwrap();
            inner.state.add_warning(
                "Rich Header is not in Microsoft format, possibly malformed".to_string(),
            );
        }
        let mut headervalues: Vec<u64> = Vec::new();
        let tail = &unpacked[4..];
        for i in 0..tail.len() / 2 {
            if tail[2 * i] == RICH {
                if tail[2 * i + 1] != checksum {
                    let inner = self.inner.lock().unwrap();
                    inner
                        .state
                        .add_warning("Rich Header is malformed".to_string());
                }
                break;
            }
            headervalues.push((tail[2 * i] ^ checksum) as u64);
            headervalues.push((tail[2 * i + 1] ^ checksum) as u64);
        }
        let dict = PyDict::new(py);
        dict.set_item("checksum", checksum as u64)?;
        dict.set_item("values", headervalues)?;
        dict.set_item("key", PyBytes::new(py, &key))?;
        dict.set_item("raw_data", PyBytes::new(py, &raw_data))?;
        dict.set_item("clear_data", PyBytes::new(py, &clear_data))?;
        Ok(Some(dict.into()))
    }

    pub fn full_load_impl(&self, py: Python<'_>) -> PyResult<()> {
        self.full_load_impl_with_pe(py, None)
    }

    pub fn full_load_impl_with_pe(
        &self,
        py: Python<'_>,
        pe_obj: Option<Py<PE>>,
    ) -> PyResult<()> {
        self.parse_data_directories_impl_with_pe(py, None, false, false, pe_obj)?;
        let rich_header = self.parse_rich_header_impl(py)?;
        let mut inner = self.inner.lock().unwrap();
        match rich_header {
            Some(dict) => {
                let rich = Py::new(
                    py,
                    RichHeader {
                        checksum: Some(
                            dict
                                .bind(py)
                                .get_item("checksum")?
                                .unwrap()
                                .extract::<u64>()?,
                        ),
                        values: dict.bind(py).get_item("values")?.unwrap().into(),
                        key: dict.bind(py).get_item("key")?.unwrap().into(),
                        raw_data: dict.bind(py).get_item("raw_data")?.unwrap().into(),
                        clear_data: dict.bind(py).get_item("clear_data")?.unwrap().into(),
                    },
                )?;
                inner
                    .extra
                    .insert("RICH_HEADER".to_string(), rich.into_any());
            }
            None => {
                inner.extra.insert("RICH_HEADER".to_string(), py.None());
            }
        }
        Ok(())
    }

    pub fn get_section_by_rva_impl(
        &self,
        py: Python<'_>,
        rva: u64,
    ) -> PyResult<Option<Py<SectionStructure>>> {
        {
            let inner = self.inner.lock().unwrap();
            if let Some(last) = &inner.last_used_section {
                let contains = last
                    .bind(py)
                    .call_method1("contains_rva", (rva,))?
                    .extract::<bool>()?;
                if contains {
                    return Ok(Some(last.clone_ref(py)));
                }
            }
        }
        let sections = {
            let inner = self.inner.lock().unwrap();
            inner.sections.clone()
        };
        for section in sections {
            let contains = section
                .bind(py)
                .call_method1("contains_rva", (rva,))?
                .extract::<bool>()?;
            if contains {
                let mut inner = self.inner.lock().unwrap();
                inner.last_used_section = Some(section.clone_ref(py));
                return Ok(Some(section));
            }
        }
        Ok(None)
    }

    pub fn get_section_by_offset_impl(
        &self,
        py: Python<'_>,
        offset: u64,
    ) -> PyResult<Option<Py<SectionStructure>>> {
        let sections = {
            let inner = self.inner.lock().unwrap();
            inner.sections.clone()
        };
        for section in sections {
            let contains = section
                .bind(py)
                .call_method1("contains_offset", (offset,))?
                .extract::<bool>()?;
            if contains {
                return Ok(Some(section));
            }
        }
        Ok(None)
    }

    pub fn get_data_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        length: Option<u64>,
    ) -> PyResult<Vec<u8>> {
        let section = self.get_section_by_rva_impl(py, rva)?;
        match section {
            Some(section) => {
                let result = section.bind(py).call_method(
                    "get_data",
                    (rva, length),
                    None,
                )?;
                result.extract::<Vec<u8>>()
            }
            None => {
                let (header, data) = {
                    let inner = self.inner.lock().unwrap();
                    (
                        inner.header.clone(),
                        inner.state.data_clone(),
                    )
                };
                let end = length.map(|len| rva as usize + len as usize);
                if (rva as usize) < header.len() {
                    let end = end.unwrap_or(header.len()).min(header.len());
                    return Ok(header[rva as usize..end].to_vec());
                }
                if (rva as usize) < data.len() {
                    let end = end.unwrap_or(data.len()).min(data.len());
                    return Ok(data[rva as usize..end].to_vec());
                }
                Err(pe_format_error("data at RVA can't be fetched. Corrupt header?"))
            }
        }
    }

    pub fn get_rva_from_offset_impl(
        &self,
        py: Python<'_>,
        offset: u64,
    ) -> PyResult<Option<u64>> {
        let section = self.get_section_by_offset_impl(py, offset)?;
        match section {
            Some(section) => {
                let result = section
                    .bind(py)
                    .call_method1("get_rva_from_offset", (offset as i64,))?;
                Ok(Some(result.extract::<i64>()? as u64))
            }
            None => {
                let sections = {
                    let inner = self.inner.lock().unwrap();
                    inner.sections.clone()
                };
                if !sections.is_empty() {
                    let mut lowest_rva = u64::MAX;
                    for section in &sections {
                        let bound = section.bind(py);
                        let state_ref_35 = bound.borrow();
                        let state = state_ref_35.state.lock().unwrap();
                        let va = state_get_u64(py, &state, "VirtualAddress")?;
                        let adj = {
                            let inner = self.inner.lock().unwrap();
                            inner.state.adjust_section_alignment(va)
                        };
                        lowest_rva = lowest_rva.min(adj);
                    }
                    if offset < lowest_rva {
                        return Ok(Some(offset));
                    }
                    return Ok(None);
                }
                Ok(Some(offset))
            }
        }
    }

    pub fn get_offset_from_rva_impl(&self, py: Python<'_>, rva: u64) -> PyResult<u64> {
        let section = self.get_section_by_rva_impl(py, rva)?;
        match section {
            Some(section) => {
                let result = section
                    .bind(py)
                    .call_method1("get_offset_from_rva", (rva as i64,))?;
                Ok(result.extract::<i64>()? as u64)
            }
            None => {
                let data_len = {
                    let inner = self.inner.lock().unwrap();
                    inner.state.data_len()
                };
                if (rva as usize) < data_len {
                    Ok(rva)
                } else {
                    Err(pe_format_error(&format!(
                        "data at RVA {rva:#x} can't be fetched"
                    )))
                }
            }
        }
    }

    pub fn get_physical_by_rva_impl(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u64>> {
        match self.get_offset_from_rva_impl(py, rva) {
            Ok(offset) => Ok(Some(offset)),
            Err(_) => Ok(None),
        }
    }

    pub fn get_dword_at_rva_impl(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u32>> {
        match self.get_data_impl(py, rva, Some(4)) {
            Ok(data) => Ok(get_dword_from_data(&data, 0)),
            Err(_) => Ok(None),
        }
    }

    pub fn get_word_at_rva_impl(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u32>> {
        match self.get_data_impl(py, rva, None) {
            Ok(data) => {
                let head: Vec<u8> = data.iter().take(2).copied().collect();
                Ok(get_word_from_data(&head, 0))
            }
            Err(_) => Ok(None),
        }
    }

    pub fn get_qword_at_rva_impl(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u64>> {
        match self.get_data_impl(py, rva, None) {
            Ok(data) => {
                let head: Vec<u8> = data.iter().take(8).copied().collect();
                Ok(get_qword_from_data(&head, 0))
            }
            Err(_) => Ok(None),
        }
    }

    pub fn set_data_bytes_impl(&self, offset: usize, data: &[u8]) {
        let inner = self.inner.lock().unwrap();
        let mut file_data = inner.state.data.write().unwrap();
        splice_bytes(&mut file_data, offset, data);
    }

    pub fn set_bytes_at_offset_impl(
        &self,
        py: Python<'_>,
        offset: i64,
        data: &[u8],
    ) -> PyResult<bool> {
        let _ = py;
        if offset < 0 {
            return Ok(false);
        }
        let data_len = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_len()
        };
        if (offset as usize) < data_len {
            self.set_data_bytes_impl(offset as usize, data);
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    pub fn set_bytes_at_rva_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        data: &[u8],
    ) -> PyResult<bool> {
        let offset = self.get_physical_by_rva_impl(py, rva)?;
        match offset {
            Some(0) | None => Ok(false),
            Some(offset) => self.set_bytes_at_offset_impl(py, offset as i64, data),
        }
    }

    pub fn is_dll_impl(&self, py: Python<'_>) -> PyResult<bool> {
        let characteristics = {
            let inner = self.inner.lock().unwrap();
            let file_header = inner.file_header.clone().unwrap();
            let state_bound_36 = file_header.bind(py);
            let state_ref_37 = state_bound_36.borrow();
            let state = state_ref_37.state.lock().unwrap();
            state_get_u64(py, &state, "Characteristics")?
        };
        Ok(characteristics & 0x2000 != 0)
    }

    pub fn is_driver_impl(&self, py: Python<'_>) -> PyResult<bool> {
        let has_import = {
            let inner = self.inner.lock().unwrap();
            inner.extra.contains_key("DIRECTORY_ENTRY_IMPORT")
        };
        if !has_import {
            self.parse_data_directories_impl(py, Some(vec![1]), false, false)?;
        }
        let has_import = {
            let inner = self.inner.lock().unwrap();
            inner.extra.contains_key("DIRECTORY_ENTRY_IMPORT")
        };
        if !has_import {
            return Ok(false);
        }
        let imports = {
            let inner = self.inner.lock().unwrap();
            inner
                .extra
                .get("DIRECTORY_ENTRY_IMPORT")
                .unwrap()
                .clone_ref(py)
        };
        let system_dlls: [&[u8]; 5] = [
            b"ntoskrnl.exe",
            b"hal.dll",
            b"ndis.sys",
            b"bootvid.dll",
            b"kdcom.dll",
        ];
        for import in imports.bind(py).try_iter()? {
            let import = import?;
            let dll: Vec<u8> = import.getattr("dll")?.extract()?;
            let lower: Vec<u8> = dll.iter().map(|b| b.to_ascii_lowercase()).collect();
            if system_dlls.iter().any(|d| *d == lower.as_slice()) {
                return Ok(true);
            }
        }
        let subsystem = {
            let inner = self.inner.lock().unwrap();
            let opt = inner.optional_header.clone().unwrap();
            let state_bound_38 = opt.bind(py);
            let state_ref_39 = state_bound_38.borrow();
            let state = state_ref_39.state.lock().unwrap();
            state_get_u64(py, &state, "Subsystem")?
        };
        let driver_like: [&[u8]; 2] = [b"page", b"paged"];
        let sections = {
            let inner = self.inner.lock().unwrap();
            inner.sections.clone()
        };
        let mut has_driver_section = false;
        for section in &sections {
            let bound = section.bind(py);
            let state_ref_40 = bound.borrow();
            let state = state_ref_40.state.lock().unwrap();
            let raw_name = state
                .values
                .get("Name")
                .and_then(|v| v.bind(py).extract::<Vec<u8>>().ok())
                .unwrap_or_default();
            let mut end = raw_name.len();
            while end > 0 && raw_name[end - 1] == 0 {
                end -= 1;
            }
            let name: Vec<u8> = raw_name[..end]
                .iter()
                .map(|b| b.to_ascii_lowercase())
                .collect();
            if driver_like.iter().any(|d| *d == name.as_slice()) {
                has_driver_section = true;
                break;
            }
        }
        Ok(has_driver_section && (subsystem == 1 || subsystem == 8))
    }

    pub fn is_exe_impl(&self, py: Python<'_>) -> PyResult<bool> {
        let characteristics = {
            let inner = self.inner.lock().unwrap();
            let file_header = inner.file_header.clone().unwrap();
            let state_bound_41 = file_header.bind(py);
            let state_ref_42 = state_bound_41.borrow();
            let state = state_ref_42.state.lock().unwrap();
            state_get_u64(py, &state, "Characteristics")?
        };
        Ok(characteristics & 0x0002 != 0 && !self.is_dll_impl(py)? && !self.is_driver_impl(py)?)
    }
}

pub fn find_subslice(data: &[u8], needle: &[u8], start: usize, end: usize) -> Option<usize> {
    if needle.is_empty() || start >= data.len() {
        return None;
    }
    let end = end.min(data.len());
    if start >= end {
        return None;
    }
    data[start..end]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|pos| start + pos)
}

pub fn get_dword_from_data(data: &[u8], offset: u64) -> Option<u32> {
    let end = offset.checked_add(1)?.checked_mul(4)?;
    if end > data.len() as u64 {
        return None;
    }
    let start = (offset * 4) as usize;
    Some(u32::from_le_bytes(data[start..start + 4].try_into().unwrap()))
}

pub fn get_word_from_data(data: &[u8], offset: u64) -> Option<u32> {
    let end = offset.checked_add(1)?.checked_mul(2)?;
    if end > data.len() as u64 {
        return None;
    }
    let start = (offset * 2) as usize;
    Some(u16::from_le_bytes(data[start..start + 2].try_into().unwrap()) as u32)
}

pub fn get_qword_from_data(data: &[u8], offset: u64) -> Option<u64> {
    let end = offset.checked_add(1)?.checked_mul(8)?;
    if end > data.len() as u64 {
        return None;
    }
    let start = (offset * 8) as usize;
    Some(u64::from_le_bytes(data[start..start + 8].try_into().unwrap()))
}

pub fn get_string_from_data(offset: usize, data: &[u8]) -> Vec<u8> {
    if offset > data.len() {
        return Vec::new();
    }
    let chunk = &data[offset..];
    match chunk.iter().position(|b| *b == 0) {
        Some(end) => chunk[..end].to_vec(),
        None => chunk.to_vec(),
    }
}

impl PE {
    pub fn get_overlay_data_start_offset_impl(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        let (data_len, opt_file_offset, size_of_optional_header, sections, data_directory) = {
            let inner = self.inner.lock().unwrap();
            let data_len = inner.state.data_len() as u64;
            let opt = inner.optional_header.clone();
            let (opt_file_offset, size_of_optional_header) = match &opt {
                Some(opt) => {
                    let state_bound_43 = opt.bind(py);
                    let state_ref_44 = state_bound_43.borrow();
                    let state = state_ref_44.state.lock().unwrap();
                    let file_header = inner.file_header.clone().unwrap();
                    let file_state_bound_45 = file_header.bind(py);
                    let file_state_ref_46 = file_state_bound_45.borrow();
                    let file_state = file_state_ref_46.state.lock().unwrap();
                    (
                        state.file_offset.unwrap_or(0),
                        state_get_u64(py, &file_state, "SizeOfOptionalHeader")?,
                    )
                }
                None => (0, 0),
            };
            let data_directory: Vec<(u64, u64)> = match &opt {
                Some(opt) => {
                    let state_bound_47 = opt.bind(py);
                    let state_ref_48 = state_bound_47.borrow();
                    let state = state_ref_48.state.lock().unwrap();
                    match state.values.get("DATA_DIRECTORY") {
                        Some(list) => {
                            let mut entries = Vec::new();
                            for item in list.bind(py).try_iter()? {
                                let item = item?;
                                let entry = item.extract::<Py<Structure>>()?;
                                let entry_state_bound_49 = entry.bind(py);
                                let entry_state_ref_50 = entry_state_bound_49.borrow();
                                let entry_state = entry_state_ref_50.state.lock().unwrap();
                                entries.push((
                                    state_get_u64(py, &entry_state, "VirtualAddress")?,
                                    state_get_u64(py, &entry_state, "Size")?,
                                ));
                            }
                            entries
                        }
                        None => Vec::new(),
                    }
                }
                None => Vec::new(),
            };
            (
                data_len,
                opt_file_offset,
                size_of_optional_header,
                inner.sections.clone(),
                data_directory,
            )
        };
        let mut largest: (u64, u64) = (0, 0);
        let update = |largest: (u64, u64), candidate: (u64, u64)| {
            if largest.0 + largest.1 < candidate.0 + candidate.1
                && candidate.0 + candidate.1 <= data_len
            {
                candidate
            } else {
                largest
            }
        };
        if self.inner.lock().unwrap().optional_header.is_some() {
            largest = update(largest, (opt_file_offset, size_of_optional_header));
        }
        for section in &sections {
            let bound = section.bind(py);
            let state_ref_51 = bound.borrow();
            let state = state_ref_51.state.lock().unwrap();
            let pointer_to_raw_data = state_get_u64(py, &state, "PointerToRawData")?;
            let size_of_raw_data = state_get_u64(py, &state, "SizeOfRawData")?;
            if pointer_to_raw_data < data_len
                && data_len < pointer_to_raw_data + size_of_raw_data
            {
                return Ok(None);
            }
            largest = update(largest, (pointer_to_raw_data, size_of_raw_data));
        }
        for (idx, (virtual_address, size)) in data_directory.iter().enumerate() {
            if idx == 4 {
                continue;
            }
            if let Ok(offset) = self.get_offset_from_rva_impl(py, *virtual_address) {
                largest = update(largest, (offset, *size));
            }
        }
        if data_len > largest.0 + largest.1 {
            Ok(Some(largest.0 + largest.1))
        } else {
            Ok(None)
        }
    }

    pub fn get_memory_mapped_image_impl(
        &self,
        py: Python<'_>,
        max_virtual_address: u64,
        image_base: Option<u64>,
    ) -> PyResult<Vec<u8>> {
        let original_data: Option<Vec<u8>> = match image_base {
            Some(base) => {
                let data = {
                    let inner = self.inner.lock().unwrap();
                    inner.state.data_clone()
                };
                self.relocate_image_impl(py, base)?;
                Some(data)
            }
            None => None,
        };
        let (mut mapped_data, sections, data_len) = {
            let inner = self.inner.lock().unwrap();
            (
                inner.header.clone(),
                inner.sections.clone(),
                inner.state.data_len() as u64,
            )
        };
        for section in &sections {
            let (misc_virtual_size, size_of_raw_data, pointer_to_raw_data, virtual_address) = {
                let bound = section.bind(py);
                let state_ref_52 = bound.borrow();
                let state = state_ref_52.state.lock().unwrap();
                (
                    state_get_u64(py, &state, "Misc_VirtualSize")?,
                    state_get_u64(py, &state, "SizeOfRawData")?,
                    state_get_u64(py, &state, "PointerToRawData")?,
                    state_get_u64(py, &state, "VirtualAddress")?,
                )
            };
            if misc_virtual_size == 0 && size_of_raw_data == 0 {
                continue;
            }
            let pe_state = {
                let inner = self.inner.lock().unwrap();
                Arc::clone(&inner.state)
            };
            let prd = pe_state.adjust_pointer_to_raw_data(pointer_to_raw_data);
            let virtual_address_adj = pe_state.adjust_section_alignment(virtual_address);
            if size_of_raw_data > data_len
                || prd > data_len
                || size_of_raw_data + prd > data_len
                || virtual_address_adj >= max_virtual_address
            {
                continue;
            }
            let padding_length = virtual_address_adj as i64 - mapped_data.len() as i64;
            if padding_length > 0 {
                mapped_data.extend(vec![0u8; padding_length as usize]);
            } else if padding_length < 0 {
                let new_len = (mapped_data.len() as i64 + padding_length).max(0) as usize;
                mapped_data.truncate(new_len);
            }
            let mut section_data: Vec<u8> = section
                .bind(py)
                .call_method0("get_data")?
                .extract()?;
            let virtual_size = misc_virtual_size;
            if virtual_size != 0 && section_data.len() as u64 != virtual_size {
                if virtual_size < section_data.len() as u64 {
                    section_data.truncate(virtual_size as usize);
                } else {
                    section_data.resize(virtual_size as usize, 0);
                }
            }
            mapped_data.extend_from_slice(&section_data);
        }
        if let Some(original) = original_data {
            let inner = self.inner.lock().unwrap();
            *inner.state.data.write().unwrap() = original;
        }
        Ok(mapped_data)
    }

    pub fn relocate_image_impl(&self, py: Python<'_>, new_image_base: u64) -> PyResult<()> {
        let (image_base, data_directory_len, dir5_size, pe_type) = {
            let inner = self.inner.lock().unwrap();
            let opt = inner.optional_header.clone().unwrap();
            let state_bound_53 = opt.bind(py);
            let state_ref_54 = state_bound_53.borrow();
            let state = state_ref_54.state.lock().unwrap();
            let image_base = state_get_u64(py, &state, "ImageBase")?;
            let data_directory_len = match state.values.get("DATA_DIRECTORY") {
                Some(list) => list.bind(py).len()?,
                None => 0,
            };
            let dir5_size = if data_directory_len >= 6 {
                match state.values.get("DATA_DIRECTORY") {
                    Some(list) => {
                        let item = list.bind(py).get_item(5)?;
                        if item.is_none() {
                            0
                        } else {
                            let entry = item.extract::<Py<Structure>>()?;
                            let entry_state_bound_55 = entry.bind(py);
                            let entry_state_ref_56 = entry_state_bound_55.borrow();
                            let entry_state = entry_state_ref_56.state.lock().unwrap();
                            state_get_u64(py, &entry_state, "Size")?
                        }
                    }
                    None => 0,
                }
            } else {
                0
            };
            (image_base, data_directory_len, dir5_size, inner.pe_type)
        };
        let relocation_difference = new_image_base as i64 - image_base as i64;
        if data_directory_len >= 6 && dir5_size != 0 {
            let has_basereloc = {
                let inner = self.inner.lock().unwrap();
                inner.extra.contains_key("DIRECTORY_ENTRY_BASERELOC")
            };
            if !has_basereloc {
                self.parse_data_directories_impl(py, Some(vec![5]), false, false)?;
            }
            let has_basereloc = {
                let inner = self.inner.lock().unwrap();
                inner.extra.contains_key("DIRECTORY_ENTRY_BASERELOC")
            };
            if !has_basereloc {
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(
                    "Relocating image but PE does not have (or pefile cannot parse) a DIRECTORY_ENTRY_BASERELOC".to_string(),
                );
            } else {
                let basereloc = {
                    let inner = self.inner.lock().unwrap();
                    inner
                        .extra
                        .get("DIRECTORY_ENTRY_BASERELOC")
                        .unwrap()
                        .clone_ref(py)
                };
                for reloc in basereloc.bind(py).try_iter()? {
                    let reloc = reloc?;
                    let entries: Vec<PyObject> = reloc
                        .getattr("entries")?
                        .extract()?;
                    let mut entry_idx = 0usize;
                    while entry_idx < entries.len() {
                        let entry = entries[entry_idx].bind(py).clone();
                        entry_idx += 1;
                        let entry_type: u64 = entry.getattr("type")?.extract()?;
                        let entry_rva: u64 = entry.getattr("rva")?.extract()?;
                        match entry_type {
                            0 => {}
                            1 => {
                                let word = self
                                    .get_word_at_rva_impl(py, entry_rva)?
                                    .ok_or_else(|| {
                                        PyTypeError::new_err(
                                            "unsupported operand type(s) for +: 'NoneType' and 'int'",
                                        )
                                    })?;
                                let value = (((word as i64 + relocation_difference) >> 16)
                                    & 0xFFFF) as u64;
                                self.set_bytes_at_rva_impl(
                                    py,
                                    entry_rva,
                                    &value.to_le_bytes()[..2],
                                )?;
                            }
                            2 => {
                                let word = self
                                    .get_word_at_rva_impl(py, entry_rva)?
                                    .ok_or_else(|| {
                                        PyTypeError::new_err(
                                            "unsupported operand type(s) for +: 'NoneType' and 'int'",
                                        )
                                    })?;
                                let value =
                                    ((word as i64 + relocation_difference) & 0xFFFF) as u64;
                                self.set_bytes_at_rva_impl(
                                    py,
                                    entry_rva,
                                    &value.to_le_bytes()[..2],
                                )?;
                            }
                            3 => {
                                let dword = self
                                    .get_dword_at_rva_impl(py, entry_rva)?
                                    .ok_or_else(|| {
                                        PyTypeError::new_err(
                                            "unsupported operand type(s) for +: 'NoneType' and 'int'",
                                        )
                                    })?;
                                let value = (dword as i64 + relocation_difference) as u64;
                                self.set_bytes_at_rva_impl(
                                    py,
                                    entry_rva,
                                    &(value & 0xFFFFFFFF).to_le_bytes()[..4],
                                )?;
                            }
                            4 => {
                                if entry_idx == entries.len() {
                                    break;
                                }
                                let next_entry = entries[entry_idx].bind(py).clone();
                                entry_idx += 1;
                                let next_rva: u64 = next_entry.getattr("rva")?.extract()?;
                                let word = self
                                    .get_word_at_rva_impl(py, entry_rva)?
                                    .ok_or_else(|| {
                                        PyTypeError::new_err(
                                            "unsupported operand type(s) for +: 'NoneType' and 'int'",
                                        )
                                    })?;
                                let value = ((((word as i64) << 16) + next_rva as i64
                                    + relocation_difference)
                                    & 0xFFFF0000)
                                    >> 16;
                                self.set_bytes_at_rva_impl(
                                    py,
                                    entry_rva,
                                    &(value as u64).to_le_bytes()[..2],
                                )?;
                            }
                            10 => {
                                let qword = self
                                    .get_qword_at_rva_impl(py, entry_rva)?
                                    .ok_or_else(|| {
                                        PyTypeError::new_err(
                                            "unsupported operand type(s) for +: 'NoneType' and 'int'",
                                        )
                                    })?;
                                let value = qword.wrapping_add(relocation_difference as u64);
                                self.set_bytes_at_rva_impl(
                                    py,
                                    entry_rva,
                                    &value.to_le_bytes(),
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        {
            let inner = self.inner.lock().unwrap();
            let opt = inner.optional_header.clone().unwrap();
            let state_bound_57 = opt.bind(py);
            let state = state_bound_57.borrow();
            let mut locked = state.state.lock().unwrap();
            locked.values.insert(
                "ImageBase".to_string(),
                new_image_base.into_pyobject(py)?.into_any().unbind(),
            );
        }
        let has_import = {
            let inner = self.inner.lock().unwrap();
            inner.extra.contains_key("DIRECTORY_ENTRY_IMPORT")
        };
        if has_import {
            let imports = {
                let inner = self.inner.lock().unwrap();
                inner
                    .extra
                    .get("DIRECTORY_ENTRY_IMPORT")
                    .unwrap()
                    .clone_ref(py)
            };
            for dll in imports.bind(py).try_iter()? {
                let dll = dll?;
                let funcs: Vec<PyObject> = dll.getattr("imports")?.extract()?;
                for func in funcs {
                    let func = func.bind(py);
                    let address: i64 = func.getattr("address")?.extract()?;
                    func.setattr("address", address + relocation_difference)?;
                }
            }
        }
        let has_tls = {
            let inner = self.inner.lock().unwrap();
            inner.extra.contains_key("DIRECTORY_ENTRY_TLS")
        };
        if has_tls {
            let tls = {
                let inner = self.inner.lock().unwrap();
                inner.extra.get("DIRECTORY_ENTRY_TLS").unwrap().clone_ref(py)
            };
            let tls_struct = tls.bind(py).getattr("struct")?;
            for field in [
                "StartAddressOfRawData",
                "EndAddressOfRawData",
                "AddressOfIndex",
                "AddressOfCallBacks",
            ] {
                let value: i64 = tls_struct.getattr(field)?.extract()?;
                tls_struct.setattr(field, value + relocation_difference)?;
            }
        }
        let has_load_config = {
            let inner = self.inner.lock().unwrap();
            inner.extra.contains_key("DIRECTORY_ENTRY_LOAD_CONFIG")
        };
        if has_load_config {
            let load_config = {
                let inner = self.inner.lock().unwrap();
                inner
                    .extra
                    .get("DIRECTORY_ENTRY_LOAD_CONFIG")
                    .unwrap()
                    .clone_ref(py)
            };
            let load_config_struct = load_config.bind(py).getattr("struct")?;
            let bump = |load_config_struct: &Bound<'_, PyAny>, field: &str| -> PyResult<()> {
                if load_config_struct.hasattr(field)? {
                    let value: i64 = load_config_struct.getattr(field)?.extract()?;
                    if value != 0 {
                        load_config_struct.setattr(field, value + relocation_difference)?;
                    }
                }
                Ok(())
            };
            for field in [
                "LockPrefixTable",
                "EditList",
                "SecurityCookie",
                "SEHandlerTable",
                "GuardCFCheckFunctionPointer",
                "GuardCFDispatchFunctionPointer",
                "GuardCFFunctionTable",
                "GuardAddressTakenIatEntryTable",
                "GuardLongJumpTargetTable",
                "DynamicValueRelocTable",
            ] {
                bump(&load_config_struct, field)?;
            }
            if pe_type == Some(0x20B) {
                bump(&load_config_struct, "CHPEMetadataPointer")?;
            }
            if load_config_struct.hasattr("GuardRFFailureRoutineFunctionPointer")?
                && load_config_struct
                    .getattr("GuardRFFailureRoutineFunctionPointer")?
                    .is_truthy()?
            {
                bump(&load_config_struct, "GuardRFVerifyStackPointerFunctionPointer")?;
            }
            for field in [
                "GuardRFFailureRoutine",
                "GuardRFVerifyStackPointerFunctionPointer",
                "EnclaveConfigurationPointer",
                "VolatileMetadataPointer",
                "GuardEHContinuationTable",
                "GuardXFGCheckFunctionPointer",
                "GuardXFGDispatchFunctionPointer",
                "GuardXFGTableDispatchFunctionPointer",
                "CastGuardOsDeterminedFailureMode",
                "GuardMemcpyFunctionPointer",
            ] {
                bump(&load_config_struct, field)?;
            }
        }
        Ok(())
    }

    pub fn generate_checksum_impl(&self, py: Python<'_>) -> PyResult<u64> {
        let new_data = self.write_impl(py, None)?;
        {
            let inner = self.inner.lock().unwrap();
            *inner.state.data.write().unwrap() = new_data;
        }
        let checksum_offset = {
            let inner = self.inner.lock().unwrap();
            let opt = inner.optional_header.clone().unwrap();
            let state_bound_58 = opt.bind(py);
            let state_ref_59 = state_bound_58.borrow();
            let state = state_ref_59.state.lock().unwrap();
            state.file_offset.unwrap_or(0) + 0x40
        };
        let data = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_clone()
        };
        let remainder = data.len() % 4;
        let data_len = data.len() + ((4 - remainder) * (remainder != 0) as usize);
        let mut checksum: u64 = 0;
        for i in 0..data_len / 4 {
            if i as u64 == checksum_offset / 4 {
                continue;
            }
            let dword: u32 = if i + 1 == data_len / 4 && remainder != 0 {
                let start = i * 4;
                let avail = data.len() - start;
                let mut buf = [0u8; 4];
                buf[..avail].copy_from_slice(&data[start..]);
                u32::from_le_bytes(buf)
            } else {
                u32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap())
            };
            checksum += dword as u64;
            if checksum >= 1u64 << 32 {
                checksum = (checksum & 0xFFFFFFFF) + (checksum >> 32);
            }
        }
        checksum = (checksum & 0xFFFF) + (checksum >> 16);
        checksum += checksum >> 16;
        checksum &= 0xFFFF;
        Ok(checksum + data.len() as u64)
    }

    pub fn write_impl(&self, py: Python<'_>, filename: Option<PathBuf>) -> PyResult<Vec<u8>> {
        let (mut file_data, structures) = {
            let inner = self.inner.lock().unwrap();
            (
                inner.state.data_clone(),
                inner.structures_state.clone(),
            )
        };
        let file_size = file_data.len();
        for state_arc in &structures {
            let mut state = state_arc.lock().unwrap();
            let mut struct_data = pack_state(py, &mut state)?;
            let offset = state.file_offset.ok_or_else(|| {
                PyTypeError::new_err("unsupported operand type(s) for -: 'NoneType' and 'int'")
            })? as usize;
            let in_file = file_size.saturating_sub(offset);
            if in_file < struct_data.len() && struct_data[in_file..].iter().all(|b| *b == 0) {
                struct_data.truncate(in_file);
            }
            splice_bytes(&mut file_data, offset, &struct_data);
        }
        crate::resources::apply_version_info_edits(self, py, &mut file_data)?;
        if let Some(filename) = filename {
            std::fs::write(&filename, &file_data)?;
            return Ok(Vec::new());
        }
        Ok(file_data)
    }

    pub fn dump_info_impl(&self, py: Python<'_>, encoding: &str) -> PyResult<String> {
        crate::exports::ensure_export_directory_parsed(self, py, None)?;
        let mut dump = Dump::new();
        let warnings = {
            let inner = self.inner.lock().unwrap();
            inner.state.warnings_clone()
        };
        if !warnings.is_empty() {
            dump.add_header("Parsing Warnings");
            for warning in &warnings {
                dump.add_line(warning.clone(), 0);
                dump.add_newline();
            }
        }
        let (dos_header, nt_headers, file_header, optional_header, sections) = {
            let inner = self.inner.lock().unwrap();
            (
                inner.dos_header.clone().unwrap(),
                inner.nt_headers.clone().unwrap(),
                inner.file_header.clone().unwrap(),
                inner.optional_header.clone(),
                inner.sections.clone(),
            )
        };
        dump.add_header("DOS_HEADER");
        dump.add_lines(dos_header.bind(py).call_method0("dump")?.extract()?, 0);
        dump.add_newline();
        dump.add_header("NT_HEADERS");
        dump.add_lines(nt_headers.bind(py).call_method0("dump")?.extract()?, 0);
        dump.add_newline();
        dump.add_header("FILE_HEADER");
        dump.add_lines(file_header.bind(py).call_method0("dump")?.extract()?, 0);
        let image_flags: Vec<(String, u64)> = IMAGE_CHARACTERISTICS_PAIRS
            .iter()
            .filter(|(name, _)| name.starts_with("IMAGE_FILE_"))
            .map(|(name, value)| (name.to_string(), *value))
            .collect();
        let mut sorted_flags = image_flags.clone();
        sorted_flags.sort();
        dump.add("Flags: ".to_string(), 0);
        let mut flags: Vec<String> = Vec::new();
        for (flag, _) in &sorted_flags {
            let state_bound_60 = file_header.bind(py);
            let state_ref_61 = state_bound_60.borrow();
            let state = state_ref_61.state.lock().unwrap();
            if state
                .values
                .get(flag)
                .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                .unwrap_or(false)
            {
                flags.push(flag.clone());
            }
        }
        dump.add_line(flags.join(", "), 0);
        dump.add_newline();
        if let Some(opt) = &optional_header {
            dump.add_header("OPTIONAL_HEADER");
            dump.add_lines(opt.bind(py).call_method0("dump")?.extract()?, 0);
        }
        let dll_flags: Vec<(String, u64)> = DLL_CHARACTERISTICS_PAIRS
            .iter()
            .filter(|(name, _)| name.starts_with("IMAGE_DLLCHARACTERISTICS_"))
            .map(|(name, value)| (name.to_string(), *value))
            .collect();
        let mut sorted_dll_flags = dll_flags.clone();
        sorted_dll_flags.sort();
        dump.add("DllCharacteristics: ".to_string(), 0);
        let mut flags: Vec<String> = Vec::new();
        if let Some(opt) = &optional_header {
            for (flag, _) in &sorted_dll_flags {
                let state_bound_62 = opt.bind(py);
                let state_ref_63 = state_bound_62.borrow();
                let state = state_ref_63.state.lock().unwrap();
                if state
                    .values
                    .get(flag)
                    .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                    .unwrap_or(false)
                {
                    flags.push(flag.clone());
                }
            }
        }
        dump.add_line(flags.join(", "), 0);
        dump.add_newline();
        dump.add_header("PE Sections");
        let section_flags: Vec<(String, u64)> = SECTION_CHARACTERISTICS_PAIRS
            .iter()
            .filter(|(name, _)| name.starts_with("IMAGE_SCN_"))
            .map(|(name, value)| (name.to_string(), *value))
            .collect();
        let mut sorted_section_flags = section_flags.clone();
        sorted_section_flags.sort();
        for section in &sections {
            dump.add_lines(
                section.bind(py).call_method0("dump")?.extract()?,
                0,
            );
            dump.add("Flags: ".to_string(), 0);
            let mut flags: Vec<String> = Vec::new();
            for (flag, _) in &sorted_section_flags {
                let state_bound_64 = section.bind(py);
                let state_ref_65 = state_bound_64.borrow();
                let state = state_ref_65.state.lock().unwrap();
                if state
                    .values
                    .get(flag)
                    .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                    .unwrap_or(false)
                {
                    flags.push(flag.clone());
                }
            }
            dump.add_line(flags.join(", "), 0);
            let entropy: f64 = section.bind(py).call_method0("get_entropy")?.extract()?;
            dump.add_line(format!("Entropy: {entropy:.6} (Min=0.0, Max=8.0)"), 0);
            let md5: String = section.bind(py).call_method0("get_hash_md5")?.extract()?;
            dump.add_line(format!("MD5     hash: {md5}"), 0);
            let sha1: String = section.bind(py).call_method0("get_hash_sha1")?.extract()?;
            dump.add_line(format!("SHA-1   hash: {sha1}"), 0);
            let sha256: String = section
                .bind(py)
                .call_method0("get_hash_sha256")?
                .extract()?;
            dump.add_line(format!("SHA-256 hash: {sha256}"), 0);
            let sha512: String = section
                .bind(py)
                .call_method0("get_hash_sha512")?
                .extract()?;
            dump.add_line(format!("SHA-512 hash: {sha512}"), 0);
            dump.add_newline();
        }
        if let Some(opt) = &optional_header {
            let has_data_directory = {
                let state_bound_66 = opt.bind(py);
                let state_ref_67 = state_bound_66.borrow();
                let state = state_ref_67.state.lock().unwrap();
                state.values.contains_key("DATA_DIRECTORY")
            };
            if has_data_directory {
                dump.add_header("Directories");
                let directories: Vec<Py<Structure>> = {
                    let state_bound_68 = opt.bind(py);
                    let state_ref_69 = state_bound_68.borrow();
                    let state = state_ref_69.state.lock().unwrap();
                    let list = state.values.get("DATA_DIRECTORY").unwrap().clone_ref(py);
                    let mut entries = Vec::new();
                    for item in list.bind(py).try_iter()? {
                        entries.push(item?.extract::<Py<Structure>>()?);
                    }
                    entries
                };
                for directory in directories {
                    dump.add_lines(
                        directory.bind(py).call_method0("dump")?.extract()?,
                        0,
                    );
                }
                dump.add_newline();
            }
        }
        crate::resources::dump_version_info(self, py, &mut dump, encoding)?;
        crate::exports::dump_export_info(self, py, &mut dump, encoding)?;
        crate::imports::dump_import_info(self, py, &mut dump, encoding)?;
        crate::bound_imports::dump_bound_import_info(self, py, &mut dump, encoding)?;
        crate::imports::dump_delay_import_info(self, py, &mut dump, encoding)?;
        crate::resources::dump_resource_directory_info(self, py, &mut dump, encoding)?;
        let tls = {
            let inner = self.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_TLS").cloned()
        };
        if let Some(tls) = tls {
            let tls_struct = tls.bind(py).getattr("struct")?;
            if !tls_struct.is_none() {
                dump.add_header("TLS");
                dump.add_lines(tls_struct.call_method0("dump")?.extract()?, 0);
                dump.add_newline();
            }
        }
        let load_config = {
            let inner = self.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_LOAD_CONFIG").cloned()
        };
        if let Some(load_config) = load_config {
            let load_config_struct = load_config.bind(py).getattr("struct")?;
            if !load_config_struct.is_none() {
                dump.add_header("LOAD_CONFIG");
                dump.add_lines(load_config_struct.call_method0("dump")?.extract()?, 0);
                dump.add_newline();
            }
        }
        let debug = {
            let inner = self.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_DEBUG").cloned()
        };
        if let Some(debug) = debug {
            dump.add_header("Debug information");
            for entry in debug.bind(py).try_iter()? {
                let entry = entry?;
                let debug_struct = entry.getattr("struct")?;
                dump.add_lines(debug_struct.call_method0("dump")?.extract()?, 0);
                let debug_type: u32 = debug_struct.getattr("Type")?.extract()?;
                match crate::debug::debug_type_name(debug_type) {
                    Some(name) => dump.add_line(format!("Type: {name}"), 0),
                    None => dump.add_line(format!("Type: {debug_type:#x}(Unknown)"), 0),
                }
                dump.add_newline();
                let debug_entry = entry.getattr("entry")?;
                if !debug_entry.is_none() {
                    dump.add_lines(debug_entry.call_method0("dump")?.extract()?, 4);
                    dump.add_newline();
                }
            }
        }
        crate::relocations::dump_relocations_info(self, py, &mut dump)?;
        crate::exceptions::dump_exceptions_info(self, py, &mut dump)?;
        Ok(dump.get_text())
    }

    pub fn dump_dict_impl(&self, py: Python<'_>) -> PyResult<PyObject> {
        crate::exports::ensure_export_directory_parsed(self, py, None)?;
        let dict = PyDict::new(py);
        let warnings = {
            let inner = self.inner.lock().unwrap();
            inner.state.warnings_clone()
        };
        if !warnings.is_empty() {
            dict.set_item("Parsing Warnings", warnings)?;
        }
        let (dos_header, nt_headers, file_header, optional_header, sections) = {
            let inner = self.inner.lock().unwrap();
            (
                inner.dos_header.clone().unwrap(),
                inner.nt_headers.clone().unwrap(),
                inner.file_header.clone().unwrap(),
                inner.optional_header.clone(),
                inner.sections.clone(),
            )
        };
        dict.set_item(
            "DOS_HEADER",
            dos_header.bind(py).call_method0("dump_dict")?,
        )?;
        dict.set_item(
            "NT_HEADERS",
            nt_headers.bind(py).call_method0("dump_dict")?,
        )?;
        dict.set_item(
            "FILE_HEADER",
            file_header.bind(py).call_method0("dump_dict")?,
        )?;
        let image_flags: Vec<(String, u64)> = IMAGE_CHARACTERISTICS_PAIRS
            .iter()
            .filter(|(name, _)| name.starts_with("IMAGE_FILE_"))
            .map(|(name, value)| (name.to_string(), *value))
            .collect();
        let mut flags: Vec<String> = Vec::new();
        for (flag, _) in &image_flags {
            let state_bound_70 = file_header.bind(py);
            let state_ref_71 = state_bound_70.borrow();
            let state = state_ref_71.state.lock().unwrap();
            if state
                .values
                .get(flag)
                .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                .unwrap_or(false)
            {
                flags.push(flag.clone());
            }
        }
        dict.set_item("Flags", flags)?;
        if let Some(opt) = &optional_header {
            dict.set_item(
                "OPTIONAL_HEADER",
                opt.bind(py).call_method0("dump_dict")?,
            )?;
        }
        let dll_flags: Vec<(String, u64)> = DLL_CHARACTERISTICS_PAIRS
            .iter()
            .filter(|(name, _)| name.starts_with("IMAGE_DLLCHARACTERISTICS_"))
            .map(|(name, value)| (name.to_string(), *value))
            .collect();
        let mut dll_flag_names: Vec<String> = Vec::new();
        if let Some(opt) = &optional_header {
            for (flag, _) in &dll_flags {
                let state_bound_72 = opt.bind(py);
                let state_ref_73 = state_bound_72.borrow();
                let state = state_ref_73.state.lock().unwrap();
                if state
                    .values
                    .get(flag)
                    .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                    .unwrap_or(false)
                {
                    dll_flag_names.push(flag.clone());
                }
            }
        }
        dict.set_item("DllCharacteristics", dll_flag_names)?;
        let section_flags: Vec<(String, u64)> = SECTION_CHARACTERISTICS_PAIRS
            .iter()
            .filter(|(name, _)| name.starts_with("IMAGE_SCN_"))
            .map(|(name, value)| (name.to_string(), *value))
            .collect();
        let pe_sections = PyList::empty(py);
        for section in &sections {
            let section_dict: Bound<'_, PyDict> = section
                .bind(py)
                .call_method0("dump_dict")?
                .extract()?;
            let mut flags: Vec<String> = Vec::new();
            for (flag, _) in &section_flags {
                let state_bound_74 = section.bind(py);
                let state_ref_75 = state_bound_74.borrow();
                let state = state_ref_75.state.lock().unwrap();
                if state
                    .values
                    .get(flag)
                    .map(|v| v.bind(py).extract::<bool>().unwrap_or(false))
                    .unwrap_or(false)
                {
                    flags.push(flag.clone());
                }
            }
            section_dict.set_item("Flags", flags)?;
            let entropy: f64 = section.bind(py).call_method0("get_entropy")?.extract()?;
            section_dict.set_item("Entropy", entropy)?;
            let md5: String = section.bind(py).call_method0("get_hash_md5")?.extract()?;
            section_dict.set_item("MD5", md5)?;
            let sha1: String = section.bind(py).call_method0("get_hash_sha1")?.extract()?;
            section_dict.set_item("SHA1", sha1)?;
            let sha256: String = section
                .bind(py)
                .call_method0("get_hash_sha256")?
                .extract()?;
            section_dict.set_item("SHA256", sha256)?;
            let sha512: String = section
                .bind(py)
                .call_method0("get_hash_sha512")?
                .extract()?;
            section_dict.set_item("SHA512", sha512)?;
            pe_sections.append(section_dict)?;
        }
        dict.set_item("PE Sections", pe_sections)?;
        if let Some(opt) = &optional_header {
            let has_data_directory = {
                let state_bound_76 = opt.bind(py);
                let state_ref_77 = state_bound_76.borrow();
                let state = state_ref_77.state.lock().unwrap();
                state.values.contains_key("DATA_DIRECTORY")
            };
            if has_data_directory {
                let directories_list = PyList::empty(py);
                let directories: Vec<Py<Structure>> = {
                    let state_bound_78 = opt.bind(py);
                    let state_ref_79 = state_bound_78.borrow();
                    let state = state_ref_79.state.lock().unwrap();
                    let list = state.values.get("DATA_DIRECTORY").unwrap().clone_ref(py);
                    let mut entries = Vec::new();
                    for item in list.bind(py).try_iter()? {
                        entries.push(item?.extract::<Py<Structure>>()?);
                    }
                    entries
                };
                for directory in directories {
                    directories_list.append(
                        directory.bind(py).call_method0("dump_dict")?,
                    )?;
                }
                dict.set_item("Directories", directories_list)?;
            }
        }
        crate::resources::dump_version_info_dict(self, py, &dict)?;
        crate::exports::dump_export_dict(self, py, &dict)?;
        crate::imports::dump_import_dict(self, py, &dict)?;
        crate::bound_imports::dump_bound_import_dict(self, py, &dict)?;
        crate::imports::dump_delay_import_dict(self, py, &dict)?;
        crate::resources::dump_resource_directory_dict(self, py, &dict)?;
        let tls = {
            let inner = self.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_TLS").cloned()
        };
        if let Some(tls) = tls {
            let tls_struct = tls.bind(py).getattr("struct")?;
            if !tls_struct.is_none() {
                dict.set_item("TLS", tls_struct.call_method0("dump_dict")?)?;
            }
        }
        let load_config = {
            let inner = self.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_LOAD_CONFIG").cloned()
        };
        if let Some(load_config) = load_config {
            let load_config_struct = load_config.bind(py).getattr("struct")?;
            if !load_config_struct.is_none() {
                dict.set_item(
                    "LOAD_CONFIG",
                    load_config_struct.call_method0("dump_dict")?,
                )?;
            }
        }
        let debug = {
            let inner = self.inner.lock().unwrap();
            inner.extra.get("DIRECTORY_ENTRY_DEBUG").cloned()
        };
        if let Some(debug) = debug {
            let debug_list = PyList::empty(py);
            for entry in debug.bind(py).try_iter()? {
                let entry = entry?;
                let debug_struct = entry.getattr("struct")?;
                let dbg_dict: Bound<'_, PyDict> =
                    debug_struct.call_method0("dump_dict")?.extract()?;
                let debug_type: u32 = debug_struct.getattr("Type")?.extract()?;
                match crate::debug::debug_type_name(debug_type) {
                    Some(name) => dbg_dict.set_item("Type", name)?,
                    None => dbg_dict.set_item("Type", debug_type)?,
                }
                debug_list.append(dbg_dict)?;
            }
            dict.set_item("Debug information", debug_list)?;
        }
        crate::relocations::dump_relocations_dict(self, py, &dict)?;
        Ok(dict.into())
    }
}

impl PE {
    pub(crate) fn from_data(py: Python<'_>, data: Vec<u8>, max_offset: u64) -> PyResult<Self> {
        let data_obj = PyBytes::new(py, &data).into_any();
        Self::new(py, None, Some(data_obj), Some(false), 8192, 120, max_offset, 15)
    }

    pub(crate) fn sections_vec(&self, py: Python<'_>) -> Vec<Py<SectionStructure>> {
        let inner = self.inner.lock().unwrap();
        inner
            .sections
            .iter()
            .map(|section| section.clone_ref(py))
            .collect()
    }

    pub(crate) fn warnings_vec(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap();
        inner.state.warnings_clone()
    }
}

pub fn decode_utf16le_lossy(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[pymethods]
impl PE {
    #[new]
    #[pyo3(signature = (name=None, data=None, fast_load=None, max_symbol_exports=8192, max_repeated_symbol=120, *, max_offset=0x10000000, max_repeated_import_addresses=15))]
    fn new(
        py: Python<'_>,
        name: Option<Bound<'_, PyAny>>,
        data: Option<Bound<'_, PyAny>>,
        fast_load: Option<bool>,
        max_symbol_exports: u64,
        max_repeated_symbol: u64,
        max_offset: u64,
        max_repeated_import_addresses: u64,
    ) -> PyResult<Self> {
        if name.is_none() && data.is_none() {
            return Err(PyValueError::new_err("Must supply either name or data"));
        }
        let fast_load = fast_load.unwrap_or_else(|| module_global_bool(py, "fast_load", false));
        let name_path: Option<PathBuf> = match name {
            Some(name) => Some(name.extract::<PathBuf>()?),
            None => None,
        };
        let data_bytes: Option<Vec<u8>> = match data {
            Some(data) => Some(data.extract::<Vec<u8>>()?),
            None => None,
        };
        let pe = Self {
            inner: Mutex::new(PeInner::new_empty()),
        };
        {
            let mut inner = pe.inner.lock().unwrap();
            inner.max_symbol_exports = max_symbol_exports;
            inner.max_repeated_symbol = max_repeated_symbol;
            inner.max_repeated_import_addresses = max_repeated_import_addresses;
        }
        match pe.parse_impl(py, name_path, data_bytes, fast_load, max_offset) {
            Ok(()) => {
                let dynamic_relocation_format_by_symbol = {
                    let dict = PyDict::new(py);
                    for (symbol, format) in [
                        (
                            3u64,
                            IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT,
                        ),
                        (
                            4u64,
                            IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT,
                        ),
                        (
                            5u64,
                            IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION_FORMAT,
                        ),
                    ] {
                        dict.set_item(symbol, format_tuple(format))?;
                    }
                    dict.into_any().unbind()
                };
                {
                    let mut inner = pe.inner.lock().unwrap();
                    inner.extra.insert(
                        "dynamic_relocation_format_by_symbol".to_string(),
                        dynamic_relocation_format_by_symbol,
                    );
                }
                Ok(pe)
            }
            Err(err) => Err(err),
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        let inner = self.inner.lock().unwrap();
        let missing = || {
            PyAttributeError::new_err(format!("'PE' object has no attribute '{name}'"))
        };
        match name {
            "DOS_HEADER" => inner
                .dos_header
                .as_ref()
                .map(|v| v.clone_ref(py).into_any())
                .ok_or_else(missing),
            "NT_HEADERS" => inner
                .nt_headers
                .as_ref()
                .map(|v| v.clone_ref(py).into_any())
                .ok_or_else(missing),
            "FILE_HEADER" => inner
                .file_header
                .as_ref()
                .map(|v| v.clone_ref(py).into_any())
                .ok_or_else(missing),
            "OPTIONAL_HEADER" => inner
                .optional_header
                .as_ref()
                .map(|v| v.clone_ref(py).into_any())
                .ok_or_else(missing),
            "PE_TYPE" => Ok(match inner.pe_type {
                Some(value) => value.into_pyobject(py)?.into_any().unbind(),
                None => py.None(),
            }),
            "sections" => {
                let list = PyList::new(
                    py,
                    inner.sections.iter().map(|s| s.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            "header" => Ok(PyBytes::new(py, &inner.header).into()),
            "fileno" => Ok(match inner.fileno {
                Some(value) => value.into_pyobject(py)?.into_any().unbind(),
                None => py.None(),
            }),
            "max_symbol_exports" => Ok(inner
                .max_symbol_exports
                .into_pyobject(py)?
                .into_any()
                .unbind()),
            "max_repeated_symbol" => Ok(inner
                .max_repeated_symbol
                .into_pyobject(py)?
                .into_any()
                .unbind()),
            "max_repeated_import_addresses" => Ok(inner
                .max_repeated_import_addresses
                .into_pyobject(py)?
                .into_any()
                .unbind()),
            "FileAlignment_Warning" => {
                let value = *inner.state.file_alignment_warning.lock().unwrap();
                Ok(PyBool::new(py, value).to_owned().into_any().unbind())
            }
            "SectionAlignment_Warning" => {
                let value = *inner.state.section_alignment_warning.lock().unwrap();
                Ok(PyBool::new(py, value).to_owned().into_any().unbind())
            }
            "__IMAGE_EXPORT_DIRECTORY_format__" => {
                Ok(crate::exports::export_format_py(py)?)
            }
            "__IMAGE_TLS_DIRECTORY_format__" => Ok(crate::tls::tls_format_py(py, false)?),
            "__IMAGE_TLS_DIRECTORY64_format__" => Ok(crate::tls::tls_format_py(py, true)?),
            "__IMAGE_LOAD_CONFIG_DIRECTORY_format__" => {
                Ok(crate::load_config::load_config_format_py(py, false)?)
            }
            "__IMAGE_LOAD_CONFIG_DIRECTORY64_format__" => {
                Ok(crate::load_config::load_config_format_py(py, true)?)
            }
            "__IMAGE_DEBUG_DIRECTORY_format__" => {
                Ok(crate::debug::image_debug_directory_format_py(py)?)
            }
            "__data__" => {
                let data = inner.state.data.read().unwrap();
                Ok(PyBytes::new(py, &data).into())
            }
            "__warnings" => {
                let warnings = inner.state.warnings.lock().unwrap();
                let list = PyList::new(py, warnings.iter())?;
                Ok(list.into_any().unbind())
            }
            "__structures__" => {
                let list = PyList::new(py, inner.structures_py.iter().map(|s| s.clone_ref(py)))?;
                Ok(list.into_any().unbind())
            }
            "__from_file" => Ok(match inner.from_file {
                Some(value) => PyBool::new(py, value).to_owned().into_any().unbind(),
                None => py.None(),
            }),
            _ => inner.extra.get(name).cloned().ok_or_else(missing),
        }
    }

    fn __setattr__(&self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        let mut inner = self.inner.lock().unwrap();
        match name {
            "DOS_HEADER" => {
                inner.dos_header = Some(value.extract::<Py<Structure>>()?);
            }
            "NT_HEADERS" => {
                inner.nt_headers = Some(value.extract::<Py<Structure>>()?);
            }
            "FILE_HEADER" => {
                inner.file_header = Some(value.extract::<Py<Structure>>()?);
            }
            "OPTIONAL_HEADER" => {
                inner.optional_header = Some(value.extract::<Py<Structure>>()?);
            }
            "PE_TYPE" => {
                inner.pe_type = value.extract::<Option<u32>>()?;
            }
            "sections" => {
                inner.sections = value.extract::<Vec<Py<SectionStructure>>>()?;
            }
            "header" => {
                inner.header = value.extract::<Vec<u8>>()?;
            }
            "fileno" => {
                inner.fileno = value.extract::<Option<i64>>()?;
            }
            "max_symbol_exports" => {
                inner.max_symbol_exports = value.extract::<u64>()?;
            }
            "max_repeated_symbol" => {
                inner.max_repeated_symbol = value.extract::<u64>()?;
            }
            "max_repeated_import_addresses" => {
                inner.max_repeated_import_addresses = value.extract::<u64>()?;
            }
            "FileAlignment_Warning" => {
                *inner.state.file_alignment_warning.lock().unwrap() =
                    value.extract::<bool>()?;
            }
            "SectionAlignment_Warning" => {
                *inner.state.section_alignment_warning.lock().unwrap() =
                    value.extract::<bool>()?;
            }
            "__data__" => {
                let bytes: Vec<u8> = value.extract()?;
                *inner.state.data.write().unwrap() = bytes;
            }
            "__warnings" => {
                let warnings: Vec<String> = value.extract()?;
                *inner.state.warnings.lock().unwrap() = warnings;
            }
            "__from_file" => {
                inner.from_file = value.extract::<Option<bool>>()?;
            }
            _ => {
                inner.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        Ok(())
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_value: &Bound<'_, PyAny>,
        _traceback: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        self.inner.lock().unwrap().closed = true;
        Ok(false)
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        self.dump_info_impl(py, "ascii")
    }

    fn _close_data(&self) {}

    fn close(&self) {
        self.inner.lock().unwrap().closed = true;
    }

    fn get_warnings(slf: &Bound<'_, Self>, py: Python<'_>) -> PyResult<Vec<String>> {
        let pe_obj: Py<PE> = slf.clone().unbind();
        crate::exports::ensure_export_directory_parsed(&slf.borrow(), py, Some(pe_obj))?;
        let borrowed = slf.borrow();
        let inner = borrowed.inner.lock().unwrap();
        Ok(inner.state.warnings_clone())
    }

    fn show_warnings(&self, py: Python<'_>) -> PyResult<()> {
        crate::exports::ensure_export_directory_parsed(self, py, None)?;
        let warnings = {
            let inner = self.inner.lock().unwrap();
            inner.state.warnings_clone()
        };
        let builtins = py.import("builtins")?;
        let print_fn = builtins.getattr("print")?;
        for warning in warnings {
            print_fn.call1((warning,))?;
        }
        Ok(())
    }

    fn full_load(slf: PyRef<'_, Self>, py: Python<'_>) -> PyResult<()> {
        let pe_obj: Py<PE> = slf.into_pyobject(py)?.unbind();
        let borrowed = pe_obj.bind(py).borrow();
        borrowed.full_load_impl_with_pe(py, Some(pe_obj.clone_ref(py)))
    }

    #[pyo3(signature = (filename=None))]
    fn write(&self, py: Python<'_>, filename: Option<PathBuf>) -> PyResult<PyObject> {
        match filename {
            Some(filename) => {
                self.write_impl(py, Some(filename))?;
                Ok(py.None())
            }
            None => {
                let data = self.write_impl(py, None)?;
                Ok(PyBytes::new(py, &data).into())
            }
        }
    }

    #[pyo3(signature = (offset, max_offset=0x10000000))]
    fn parse_sections(&self, py: Python<'_>, offset: u64, max_offset: u64) -> PyResult<u64> {
        self.parse_sections_impl(py, offset, max_offset)
    }

    #[pyo3(signature = (directories=None, forwarded_exports_only=false, import_dllnames_only=false))]
    fn parse_data_directories(
        slf: PyRef<'_, Self>,
        py: Python<'_>,
        directories: Option<Vec<u64>>,
        forwarded_exports_only: bool,
        import_dllnames_only: bool,
    ) -> PyResult<()> {
        let pe_obj: Py<PE> = slf.into_pyobject(py)?.unbind();
        let borrowed = pe_obj.bind(py).borrow();
        borrowed.parse_data_directories_impl_with_pe(
            py,
            directories,
            forwarded_exports_only,
            import_dllnames_only,
            Some(pe_obj.clone_ref(py)),
        )
    }

    fn parse_directory_tls(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Py<crate::tls::TlsData>>> {
        self.parse_directory_tls_impl(py, rva, size)
    }

    fn parse_directory_load_config(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Py<crate::load_config::LoadConfigData>>> {
        self.parse_directory_load_config_impl(py, rva, size)
    }

    fn parse_dynamic_relocations(
        &self,
        py: Python<'_>,
        dynamic_value_reloc_table_offset: u64,
        dynamic_value_reloc_table_section: u64,
    ) -> PyResult<Option<Vec<PyObject>>> {
        self.parse_dynamic_relocations_impl(
            py,
            dynamic_value_reloc_table_offset,
            dynamic_value_reloc_table_section,
        )
    }

    fn parse_function_override_data(
        &self,
        py: Python<'_>,
        rva: u64,
    ) -> PyResult<(
        Vec<Py<crate::load_config::FunctionOverrideDynamicRelocationData>>,
        Vec<Py<crate::load_config::BddDynamicRelocationData>>,
    )> {
        self.parse_function_override_data_impl(py, rva)
    }

    fn parse_debug_directory(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Vec<Py<crate::debug::DebugData>>>> {
        self.parse_debug_directory_impl(py, rva, size)
    }

    fn parse_relocations_directory(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Vec<Py<BaseRelocationData>>> {
        self.parse_image_base_relocation_list_impl(py, rva, size, None)
    }

    fn parse_image_base_relocation_list(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
        fmt: Option<(String, Vec<String>)>,
    ) -> PyResult<Vec<Py<BaseRelocationData>>> {
        self.parse_image_base_relocation_list_impl(py, rva, size, fmt)
    }

    fn parse_relocations(
        &self,
        py: Python<'_>,
        data_rva: u64,
        rva: u64,
        size: u64,
    ) -> PyResult<Vec<Py<RelocationData>>> {
        self.parse_relocations_impl(py, data_rva, rva, size)
    }

    fn parse_relocations_with_format(
        &self,
        py: Python<'_>,
        data_rva: u64,
        rva: u64,
        size: u64,
        format: (String, Vec<String>),
    ) -> PyResult<Vec<Py<RelocationData>>> {
        self.parse_relocations_with_format_impl(py, data_rva, rva, size, format)
    }

    fn parse_rich_header(&self, py: Python<'_>) -> PyResult<Option<Py<PyDict>>> {
        self.parse_rich_header_impl(py)
    }

    #[pyo3(signature = (algorithm="md5"))]
    fn get_rich_header_hash(&self, py: Python<'_>, algorithm: &str) -> PyResult<String> {
        let rich_header = {
            let inner = self.inner.lock().unwrap();
            match inner.extra.get("RICH_HEADER") {
                Some(value) => value.clone_ref(py),
                None => return Ok(String::new()),
            }
        };
        if rich_header.is_none(py) {
            return Ok(String::new());
        }
        let clear_data: Vec<u8> = rich_header
            .bind(py)
            .getattr("clear_data")?
            .extract()?;
        match algorithm {
            "md5" => Ok(format!("{:x}", md5::Md5::digest(&clear_data))),
            "sha1" => Ok(format!("{:x}", sha1::Sha1::digest(&clear_data))),
            "sha256" => Ok(format!("{:x}", sha2::Sha256::digest(&clear_data))),
            "sha512" => Ok(format!("{:x}", sha2::Sha512::digest(&clear_data))),
            _ => Err(PyErr::new::<pyo3::exceptions::PyException, _>(
                "Invalid hashing algorithm specified",
            )),
        }
    }

    #[pyo3(signature = (rva=0, length=None))]
    fn get_data(&self, py: Python<'_>, rva: u64, length: Option<u64>) -> PyResult<Vec<u8>> {
        self.get_data_impl(py, rva, length)
    }

    fn get_rva_from_offset(&self, py: Python<'_>, offset: u64) -> PyResult<Option<u64>> {
        self.get_rva_from_offset_impl(py, offset)
    }

    fn get_offset_from_rva(&self, py: Python<'_>, rva: u64) -> PyResult<u64> {
        self.get_offset_from_rva_impl(py, rva)
    }

    #[pyo3(signature = (rva, max_length=0x100000))]
    fn get_string_at_rva(
        &self,
        py: Python<'_>,
        rva: Option<u64>,
        max_length: u64,
    ) -> PyResult<Option<Vec<u8>>> {
        let rva = match rva {
            Some(rva) => rva,
            None => return Ok(None),
        };
        let section = self.get_section_by_rva_impl(py, rva)?;
        match section {
            Some(section) => {
                let chunk: Vec<u8> = section
                    .bind(py)
                    .call_method("get_data", (rva as i64, max_length as i64), None)?
                    .extract()?;
                Ok(Some(get_string_from_data(0, &chunk)))
            }
            None => {
                let data = {
                    let inner = self.inner.lock().unwrap();
                    inner.state.data_clone()
                };
                let start = rva as usize;
                let end = (start + max_length as usize).min(data.len());
                if start >= data.len() {
                    return Ok(Some(Vec::new()));
                }
                Ok(Some(get_string_from_data(0, &data[start..end])))
            }
        }
    }

    #[staticmethod]
    fn get_bytes_from_data(offset: usize, data: &[u8]) -> Vec<u8> {
        if offset > data.len() {
            return Vec::new();
        }
        data[offset..].to_vec()
    }

    fn get_string_from_data(&self, offset: usize, data: &[u8]) -> Vec<u8> {
        get_string_from_data(offset, data)
    }

    #[pyo3(signature = (rva, max_length=65536, encoding=None))]
    fn get_string_u_at_rva(
        &self,
        py: Python<'_>,
        rva: u64,
        max_length: u64,
        encoding: Option<String>,
    ) -> PyResult<Vec<u8>> {
        if max_length == 0 {
            return Ok(Vec::new());
        }
        let max_length_bytes = max_length << 1;
        let requested = max_length_bytes.min(256);
        let mut data = self.get_data_impl(py, rva, Some(requested))?;
        let mut null_index: i64 = -1;
        let mut requested = requested;
        loop {
            let search_from = (null_index + 1) as usize;
            let found = data[search_from..]
                .windows(2)
                .position(|w| w == b"\x00\x00")
                .map(|pos| search_from + pos);
            match found {
                Some(pos) => {
                    null_index = pos as i64;
                    if null_index % 2 == 0 {
                        null_index >>= 1;
                        break;
                    }
                }
                None => {
                    let data_length = data.len() as u64;
                    if data_length < requested || data_length == max_length_bytes {
                        null_index = (data.len() >> 1) as i64;
                        break;
                    }
                    let more = self.get_data_impl(
                        py,
                        rva + data_length,
                        Some(max_length_bytes - data_length),
                    )?;
                    data.extend_from_slice(&more);
                    null_index = requested as i64 - 1;
                    requested = max_length_bytes;
                }
            }
        }
        let text = decode_utf16le_lossy(&data[..(null_index as usize * 2).min(data.len())]);
        match encoding.as_deref() {
            None | Some("utf-8") | Some("utf8") => Ok(text.into_bytes()),
            Some("utf-16-le") | Some("utf-16le") => {
                let mut out = Vec::new();
                for unit in text.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                Ok(out)
            }
            Some("utf-16-be") | Some("utf-16be") => {
                let mut out = Vec::new();
                for unit in text.encode_utf16() {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
                Ok(out)
            }
            Some("ascii") | Some("latin-1") | Some("latin1") => {
                Ok(text.bytes().collect())
            }
            Some(_) => Ok(text.into_bytes()),
        }
    }

    fn get_section_by_offset(
        &self,
        py: Python<'_>,
        offset: u64,
    ) -> PyResult<Option<Py<SectionStructure>>> {
        self.get_section_by_offset_impl(py, offset)
    }

    fn get_section_by_rva(
        &self,
        py: Python<'_>,
        rva: u64,
    ) -> PyResult<Option<Py<SectionStructure>>> {
        self.get_section_by_rva_impl(py, rva)
    }

    fn has_relocs(&self) -> bool {
        self.inner
            .lock()
            .unwrap()
            .extra
            .contains_key("DIRECTORY_ENTRY_BASERELOC")
    }

    fn has_dynamic_relocs(&self, py: Python<'_>) -> PyResult<bool> {
        let load_config = {
            let inner = self.inner.lock().unwrap();
            match inner.extra.get("DIRECTORY_ENTRY_LOAD_CONFIG") {
                Some(value) => value.clone_ref(py),
                None => return Ok(false),
            }
        };
        let dynamic = load_config.bind(py).getattr("dynamic_relocations")?;
        Ok(dynamic.is_truthy()?)
    }

    #[pyo3(signature = (encoding="utf-8"))]
    fn print_info(slf: &Bound<'_, Self>, py: Python<'_>, encoding: &str) -> PyResult<()> {
        let pe_obj: Py<PE> = slf.clone().unbind();
        crate::exports::ensure_export_directory_parsed(&slf.borrow(), py, Some(pe_obj))?;
        let text = slf.borrow().dump_info_impl(py, encoding)?;
        let builtins = py.import("builtins")?;
        builtins.getattr("print")?.call1((text,))?;
        Ok(())
    }

    #[pyo3(signature = (dump=None, encoding="ascii"))]
    fn dump_info(
        slf: &Bound<'_, Self>,
        py: Python<'_>,
        dump: Option<Bound<'_, PyAny>>,
        encoding: &str,
    ) -> PyResult<String> {
        let _ = dump;
        let pe_obj: Py<PE> = slf.clone().unbind();
        crate::exports::ensure_export_directory_parsed(&slf.borrow(), py, Some(pe_obj))?;
        slf.borrow().dump_info_impl(py, encoding)
    }

    fn dump_dict(slf: &Bound<'_, Self>, py: Python<'_>) -> PyResult<PyObject> {
        let pe_obj: Py<PE> = slf.clone().unbind();
        crate::exports::ensure_export_directory_parsed(&slf.borrow(), py, Some(pe_obj))?;
        slf.borrow().dump_dict_impl(py)
    }

    fn get_physical_by_rva(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u64>> {
        self.get_physical_by_rva_impl(py, rva)
    }

    #[staticmethod]
    fn get_data_from_dword(dword: u64) -> Vec<u8> {
        (dword & 0xFFFFFFFF).to_le_bytes().to_vec()
    }

    #[staticmethod]
    fn get_dword_from_data(data: &[u8], offset: u64) -> Option<u32> {
        get_dword_from_data(data, offset)
    }

    fn get_dword_at_rva(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u32>> {
        self.get_dword_at_rva_impl(py, rva)
    }

    fn get_dword_from_offset(&self, py: Python<'_>, offset: u64) -> PyResult<Option<u32>> {
        let data = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_clone()
        };
        if offset + 4 > data.len() as u64 {
            return Ok(None);
        }
        let start = offset as usize;
        Ok(get_dword_from_data(&data[start..start + 4], 0))
    }

    fn set_dword_at_rva(&self, py: Python<'_>, rva: u64, dword: u64) -> PyResult<bool> {
        self.set_bytes_at_rva_impl(py, rva, &(dword & 0xFFFFFFFF).to_le_bytes())
    }

    fn set_dword_at_offset(&self, py: Python<'_>, offset: i64, dword: u64) -> PyResult<bool> {
        self.set_bytes_at_offset_impl(py, offset, &(dword & 0xFFFFFFFF).to_le_bytes())
    }

    #[staticmethod]
    fn get_data_from_word(word: u64) -> Vec<u8> {
        (word as u16).to_le_bytes().to_vec()
    }

    #[staticmethod]
    fn get_word_from_data(data: &[u8], offset: u64) -> Option<u32> {
        get_word_from_data(data, offset)
    }

    fn get_word_at_rva(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u32>> {
        self.get_word_at_rva_impl(py, rva)
    }

    fn get_word_from_offset(&self, py: Python<'_>, offset: u64) -> PyResult<Option<u32>> {
        let data = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_clone()
        };
        if offset + 2 > data.len() as u64 {
            return Ok(None);
        }
        let start = offset as usize;
        Ok(get_word_from_data(&data[start..start + 2], 0))
    }

    fn set_word_at_rva(&self, py: Python<'_>, rva: u64, word: u64) -> PyResult<bool> {
        self.set_bytes_at_rva_impl(py, rva, &(word as u16).to_le_bytes())
    }

    fn set_word_at_offset(&self, py: Python<'_>, offset: i64, word: u64) -> PyResult<bool> {
        self.set_bytes_at_offset_impl(py, offset, &(word as u16).to_le_bytes())
    }

    #[staticmethod]
    fn get_data_from_qword(word: u64) -> Vec<u8> {
        word.to_le_bytes().to_vec()
    }

    #[staticmethod]
    fn get_qword_from_data(data: &[u8], offset: u64) -> Option<u64> {
        get_qword_from_data(data, offset)
    }

    fn get_qword_at_rva(&self, py: Python<'_>, rva: u64) -> PyResult<Option<u64>> {
        self.get_qword_at_rva_impl(py, rva)
    }

    fn get_qword_from_offset(&self, py: Python<'_>, offset: u64) -> PyResult<Option<u64>> {
        let data = {
            let inner = self.inner.lock().unwrap();
            inner.state.data_clone()
        };
        if offset + 8 > data.len() as u64 {
            return Ok(None);
        }
        let start = offset as usize;
        Ok(get_qword_from_data(&data[start..start + 8], 0))
    }

    fn set_qword_at_rva(&self, py: Python<'_>, rva: u64, qword: u64) -> PyResult<bool> {
        self.set_bytes_at_rva_impl(py, rva, &qword.to_le_bytes())
    }

    fn set_qword_at_offset(&self, py: Python<'_>, offset: i64, qword: u64) -> PyResult<bool> {
        self.set_bytes_at_offset_impl(py, offset, &qword.to_le_bytes())
    }

    fn set_bytes_at_rva(
        &self,
        py: Python<'_>,
        rva: u64,
        data: Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if !data.is_instance_of::<PyBytes>() {
            return Err(PyTypeError::new_err("data should be of type: bytes"));
        }
        let bytes: Vec<u8> = data.extract()?;
        self.set_bytes_at_rva_impl(py, rva, &bytes)
    }

    fn set_bytes_at_offset(
        &self,
        py: Python<'_>,
        offset: i64,
        data: Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if !data.is_instance_of::<PyBytes>() {
            return Err(PyTypeError::new_err("data should be of type: bytes"));
        }
        let bytes: Vec<u8> = data.extract()?;
        self.set_bytes_at_offset_impl(py, offset, &bytes)
    }

    fn set_data_bytes(&self, offset: u64, data: &[u8]) {
        self.set_data_bytes_impl(offset as usize, data);
    }

    fn merge_modified_section_data(&self, py: Python<'_>) -> PyResult<()> {
        let (sections, data_len) = {
            let inner = self.inner.lock().unwrap();
            (
                inner.sections.clone(),
                inner.state.data_len() as u64,
            )
        };
        for section in &sections {
            let (pointer_to_raw_data, size_of_raw_data) = {
                let bound = section.bind(py);
                let state_ref_80 = bound.borrow();
                let state = state_ref_80.state.lock().unwrap();
                (
                    state_get_u64(py, &state, "PointerToRawData")?,
                    state_get_u64(py, &state, "SizeOfRawData")?,
                )
            };
            let pe_state = {
                let inner = self.inner.lock().unwrap();
                Arc::clone(&inner.state)
            };
            let section_data_start = pe_state.adjust_pointer_to_raw_data(pointer_to_raw_data);
            let section_data_end = section_data_start + size_of_raw_data;
            if section_data_start < data_len && section_data_end < data_len {
                let section_data: Vec<u8> =
                    section.bind(py).call_method0("get_data")?.extract()?;
                self.set_data_bytes_impl(section_data_start as usize, &section_data);
            }
        }
        Ok(())
    }

    #[pyo3(signature = (max_virtual_address=0x10000000, ImageBase=None))]
    fn get_memory_mapped_image(
        &self,
        py: Python<'_>,
        max_virtual_address: u64,
        #[allow(non_snake_case)] ImageBase: Option<u64>,
    ) -> PyResult<Vec<u8>> {
        self.get_memory_mapped_image_impl(py, max_virtual_address, ImageBase)
    }

    fn relocate_image(&self, py: Python<'_>, new_image_base: u64) -> PyResult<()> {
        self.relocate_image_impl(py, new_image_base)
    }

    fn verify_checksum(&self, py: Python<'_>) -> PyResult<bool> {
        let checksum = {
            let inner = self.inner.lock().unwrap();
            let opt = inner.optional_header.clone().unwrap();
            let state_bound_81 = opt.bind(py);
            let state_ref_82 = state_bound_81.borrow();
            let state = state_ref_82.state.lock().unwrap();
            state_get_u64(py, &state, "CheckSum")?
        };
        Ok(checksum == self.generate_checksum_impl(py)?)
    }

    fn generate_checksum(&self, py: Python<'_>) -> PyResult<u64> {
        self.generate_checksum_impl(py)
    }

    fn is_exe(&self, py: Python<'_>) -> PyResult<bool> {
        self.is_exe_impl(py)
    }

    fn is_dll(&self, py: Python<'_>) -> PyResult<bool> {
        self.is_dll_impl(py)
    }

    fn is_driver(&self, py: Python<'_>) -> PyResult<bool> {
        self.is_driver_impl(py)
    }

    fn get_overlay_data_start_offset(
        &self,
        py: Python<'_>,
    ) -> PyResult<Option<u64>> {
        self.get_overlay_data_start_offset_impl(py)
    }

    fn get_overlay(&self, py: Python<'_>) -> PyResult<Option<Vec<u8>>> {
        let offset = self.get_overlay_data_start_offset_impl(py)?;
        match offset {
            Some(offset) => {
                let inner = self.inner.lock().unwrap();
                let data = inner.state.data.read().unwrap();
                Ok(Some(data[offset as usize..].to_vec()))
            }
            None => Ok(None),
        }
    }

    fn trim(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let offset = self.get_overlay_data_start_offset_impl(py)?;
        let inner = self.inner.lock().unwrap();
        let data = inner.state.data.read().unwrap();
        match offset {
            Some(offset) => Ok(data[..offset as usize].to_vec()),
            None => Ok(data.clone()),
        }
    }

    fn adjust_PointerToRawData(&self, val: u64) -> u64 {
        let inner = self.inner.lock().unwrap();
        inner.state.adjust_pointer_to_raw_data(val)
    }

    fn adjust_SectionAlignment(
        &self,
        val: u64,
        section_alignment: u64,
        file_alignment: u64,
    ) -> u64 {
        let inner = self.inner.lock().unwrap();
        inner
            .state
            .adjust_section_alignment_with(val, section_alignment, file_alignment)
    }
}
