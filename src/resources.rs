use std::collections::HashMap;
use std::sync::Mutex;

use pyo3::exceptions::{PyAttributeError, PyKeyError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyList};

use crate::pe::{decode_utf16le_lossy, get_word_from_data, PE};
use crate::structure::Structure;

pub const MAX_RESOURCE_ENTRIES: u64 = 0x8000;
pub const MAX_RESOURCE_DEPTH: u64 = 32;
pub const MAX_ALLOWED_ENTRIES: u64 = 4096;
pub const RT_STRING: u64 = 6;
pub const RT_VERSION: u64 = 16;

pub static IMAGE_RESOURCE_DIRECTORY_FORMAT: (&str, &[&str]) = (
    "IMAGE_RESOURCE_DIRECTORY",
    &[
        "I,Characteristics",
        "I,TimeDateStamp",
        "H,MajorVersion",
        "H,MinorVersion",
        "H,NumberOfNamedEntries",
        "H,NumberOfIdEntries",
    ],
);

pub static IMAGE_RESOURCE_DIRECTORY_ENTRY_FORMAT: (&str, &[&str]) = (
    "IMAGE_RESOURCE_DIRECTORY_ENTRY",
    &["I,Name", "I,OffsetToData"],
);

pub static IMAGE_RESOURCE_DATA_ENTRY_FORMAT: (&str, &[&str]) = (
    "IMAGE_RESOURCE_DATA_ENTRY",
    &["I,OffsetToData", "I,Size", "I,CodePage", "I,Reserved"],
);

pub static VS_VERSIONINFO_FORMAT: (&str, &[&str]) =
    ("VS_VERSIONINFO", &["H,Length", "H,ValueLength", "H,Type"]);

pub static VS_FIXEDFILEINFO_FORMAT: (&str, &[&str]) = (
    "VS_FIXEDFILEINFO",
    &[
        "I,Signature",
        "I,StrucVersion",
        "I,FileVersionMS",
        "I,FileVersionLS",
        "I,ProductVersionMS",
        "I,ProductVersionLS",
        "I,FileFlagsMask",
        "I,FileFlags",
        "I,FileOS",
        "I,FileType",
        "I,FileSubtype",
        "I,FileDateMS",
        "I,FileDateLS",
    ],
);

pub static STRING_FILE_INFO_FORMAT: (&str, &[&str]) =
    ("StringFileInfo", &["H,Length", "H,ValueLength", "H,Type"]);

pub static STRING_TABLE_FORMAT: (&str, &[&str]) =
    ("StringTable", &["H,Length", "H,ValueLength", "H,Type"]);

pub static STRING_FORMAT: (&str, &[&str]) = ("String", &["H,Length", "H,ValueLength", "H,Type"]);

pub static VAR_FORMAT: (&str, &[&str]) = ("Var", &["H,Length", "H,ValueLength", "H,Type"]);

fn dword_align(offset: u64, base: u64) -> u64 {
    ((offset.wrapping_add(base).wrapping_add(3)) & 0xFFFFFFFC).wrapping_sub(base & 0xFFFFFFFC)
}

fn field_u64(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<u64> {
    obj.getattr(name)?.extract::<u64>()
}

fn struct_sizeof(obj: &Bound<'_, PyAny>) -> PyResult<u64> {
    obj.call_method0("sizeof")?.extract::<u64>()
}

fn add_warning(pe: &PE, message: String) {
    let inner = pe.inner.lock().unwrap();
    inner.state.add_warning(message);
}

fn data_len(pe: &PE) -> usize {
    pe.inner.lock().unwrap().state.data_len()
}

fn extra_get(pe: &PE, py: Python<'_>, key: &str) -> Option<PyObject> {
    pe.inner
        .lock()
        .unwrap()
        .extra
        .get(key)
        .map(|v| v.clone_ref(py))
}

fn extra_insert(pe: &PE, key: &str, value: PyObject) {
    pe.inner
        .lock()
        .unwrap()
        .extra
        .insert(key.to_string(), value);
}

fn extra_list_append(pe: &PE, py: Python<'_>, key: &str, item: PyObject) -> PyResult<()> {
    match extra_get(pe, py, key) {
        Some(list) => {
            list.bind(py).call_method1("append", (item,))?;
        }
        None => {
            let list = PyList::new(py, [item])?;
            extra_insert(pe, key, list.into_any().unbind());
        }
    }
    Ok(())
}

const COUNTER_ENTRIES: &str = "_rs_total_resource_entries_count";
const COUNTER_BYTES: &str = "_rs_total_resource_bytes";
const COUNTER_LIMIT_REACHED: &str = "_rs_resource_size_limit_reached";

fn counter_get(pe: &PE, py: Python<'_>, key: &str) -> u64 {
    match extra_get(pe, py, key) {
        Some(value) => value.bind(py).extract::<u64>().unwrap_or(0),
        None => 0,
    }
}

fn counter_set(pe: &PE, py: Python<'_>, key: &str, value: u64) {
    extra_insert(
        pe,
        key,
        value.into_pyobject(py).unwrap().into_any().unbind(),
    );
}

fn counter_bool_get(pe: &PE, py: Python<'_>, key: &str) -> bool {
    match extra_get(pe, py, key) {
        Some(value) => value.bind(py).extract::<bool>().unwrap_or(false),
        None => false,
    }
}

fn counter_bool_set(pe: &PE, py: Python<'_>, key: &str, value: bool) {
    extra_insert(
        pe,
        key,
        PyBool::new(py, value).to_owned().into_any().unbind(),
    );
}

fn slice_clamped(data: &[u8], start: usize) -> &[u8] {
    if start >= data.len() {
        return &[];
    }
    &data[start..]
}

fn slice_range_clamped(data: &[u8], start: usize, end: usize) -> &[u8] {
    let start = start.min(data.len());
    let end = end.max(start).min(data.len());
    &data[start..end]
}

fn py_bytes_repr(data: &[u8]) -> String {
    let mut out = String::from("b'");
    for &byte in data {
        match byte {
            b'\'' => out.push_str("\\'"),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(byte as char),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push('\'');
    out
}

fn get_string_u(
    pe: &PE,
    py: Python<'_>,
    rva: u64,
    max_length: u64,
    encoding: Option<&str>,
) -> PyResult<Vec<u8>> {
    if max_length == 0 {
        return Ok(Vec::new());
    }
    let max_length_bytes = max_length << 1;
    let requested = max_length_bytes.min(256);
    let mut data = pe.get_data_impl(py, rva, Some(requested))?;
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
                let more =
                    pe.get_data_impl(py, rva + data_length, Some(max_length_bytes - data_length))?;
                data.extend_from_slice(&more);
                null_index = requested as i64 - 1;
                requested = max_length_bytes;
            }
        }
    }
    let text = decode_utf16le_lossy(&data[..(null_index as usize * 2).min(data.len())]);
    match encoding {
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
        Some("ascii") | Some("latin-1") | Some("latin1") => Ok(text.bytes().collect()),
        Some(_) => Ok(text.into_bytes()),
    }
}

fn parse_strings(
    py: Python<'_>,
    data: &[u8],
    mut counter: i64,
    strings: &Bound<'_, PyDict>,
) -> PyResult<()> {
    let mut i = 0usize;
    let mut error_count = 0;
    while i < data.len() {
        let data_slice = slice_range_clamped(data, i, i + 2);
        if data_slice.len() < 2 {
            break;
        }
        let len_ = i16::from_le_bytes([data_slice[0], data_slice[1]]) as i64;
        i += 2;
        if 0 < len_ * 2 && len_ * 2 <= data.len() as i64 {
            let chunk = slice_range_clamped(data, i, i + (len_ * 2) as usize);
            if chunk.len() % 2 == 1 {
                error_count += 1;
            } else {
                let units: Vec<u16> = chunk
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                match String::from_utf16(&units) {
                    Ok(text) => {
                        strings.set_item(counter, text)?;
                    }
                    Err(_) => {
                        error_count += 1;
                    }
                }
            }
            if error_count >= 3 {
                break;
            }
            i += (len_ * 2) as usize;
        }
        counter += 1;
    }
    Ok(())
}

struct AttrBag {
    attrs: Mutex<HashMap<String, PyObject>>,
}

impl AttrBag {
    fn new() -> Self {
        Self {
            attrs: Mutex::new(HashMap::new()),
        }
    }

    fn from_kwargs(_py: Python<'_>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let bag = Self::new();
        if let Some(kwargs) = kwargs {
            for (key, value) in kwargs.iter() {
                let key: String = key.extract()?;
                bag.attrs
                    .lock()
                    .unwrap()
                    .insert(key, value.into_any().unbind());
            }
        }
        Ok(bag)
    }

    fn from_map(map: HashMap<String, PyObject>) -> Self {
        Self {
            attrs: Mutex::new(map),
        }
    }

    fn getattr(&self, py: Python<'_>, class_name: &str, name: &str) -> PyResult<PyObject> {
        match self.attrs.lock().unwrap().get(name) {
            Some(value) => Ok(value.clone_ref(py)),
            None => Err(PyAttributeError::new_err(format!(
                "'{class_name}' object has no attribute '{name}'"
            ))),
        }
    }

    fn setattr(&self, name: &str, value: Bound<'_, PyAny>) {
        self.attrs
            .lock()
            .unwrap()
            .insert(name.to_string(), value.into_any().unbind());
    }
}

fn container_attr(
    py: Python<'_>,
    class_name: &str,
    attrs: &AttrBag,
    name: &str,
) -> PyResult<PyObject> {
    attrs.getattr(py, class_name, name)
}

#[pyclass(name = "ResourceDirData", module = "pefile_rs")]
pub struct ResourceDirData {
    bag: AttrBag,
}

#[pymethods]
impl ResourceDirData {
    #[new]
    #[pyo3(signature = (**kwargs))]
    fn new(py: Python<'_>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        Ok(Self {
            bag: AttrBag::from_kwargs(py, kwargs)?,
        })
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        container_attr(py, "ResourceDirData", &self.bag, name)
    }

    fn __setattr__(&self, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        self.bag.setattr(name, value);
        Ok(())
    }
}

impl ResourceDirData {
    fn from_map(py: Python<'_>, map: HashMap<String, PyObject>) -> PyResult<Py<Self>> {
        Py::new(
            py,
            Self {
                bag: AttrBag::from_map(map),
            },
        )
    }
}

#[pyclass(name = "ResourceDirEntryData", module = "pefile_rs")]
pub struct ResourceDirEntryData {
    bag: AttrBag,
}

#[pymethods]
impl ResourceDirEntryData {
    #[new]
    #[pyo3(signature = (**kwargs))]
    fn new(py: Python<'_>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        Ok(Self {
            bag: AttrBag::from_kwargs(py, kwargs)?,
        })
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        container_attr(py, "ResourceDirEntryData", &self.bag, name)
    }

    fn __setattr__(&self, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        self.bag.setattr(name, value);
        Ok(())
    }
}

impl ResourceDirEntryData {
    fn from_map(py: Python<'_>, map: HashMap<String, PyObject>) -> PyResult<Py<Self>> {
        Py::new(
            py,
            Self {
                bag: AttrBag::from_map(map),
            },
        )
    }
}

#[pyclass(name = "ResourceDataEntryData", module = "pefile_rs")]
pub struct ResourceDataEntryData {
    bag: AttrBag,
}

#[pymethods]
impl ResourceDataEntryData {
    #[new]
    #[pyo3(signature = (**kwargs))]
    fn new(py: Python<'_>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        Ok(Self {
            bag: AttrBag::from_kwargs(py, kwargs)?,
        })
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        container_attr(py, "ResourceDataEntryData", &self.bag, name)
    }

    fn __setattr__(&self, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        self.bag.setattr(name, value);
        Ok(())
    }
}

impl ResourceDataEntryData {
    fn from_map(py: Python<'_>, map: HashMap<String, PyObject>) -> PyResult<Py<Self>> {
        Py::new(
            py,
            Self {
                bag: AttrBag::from_map(map),
            },
        )
    }
}

struct UnicodeStringState {
    rva_ptr: u64,
    string: Option<Vec<u8>>,
    length: Option<u64>,
}

#[pyclass(name = "UnicodeStringWrapperPostProcessor", module = "pefile_rs")]
pub struct UnicodeStringWrapperPostProcessor {
    pe: Mutex<Option<Py<PE>>>,
    state: Mutex<UnicodeStringState>,
}

impl UnicodeStringWrapperPostProcessor {
    fn new_wrapper(pe: Py<PE>, rva_ptr: u64) -> Self {
        Self::new_wrapper_opt(Some(pe), rva_ptr)
    }

    fn new_wrapper_opt(pe: Option<Py<PE>>, rva_ptr: u64) -> Self {
        Self {
            pe: Mutex::new(pe),
            state: Mutex::new(UnicodeStringState {
                rva_ptr,
                string: None,
                length: None,
            }),
        }
    }

    fn get_word_value_at_rva(&self, py: Python<'_>, rva: u64) -> Option<u64> {
        let pe = self.pe.lock().unwrap().clone()?;
        let pe_ref = pe.bind(py).borrow();
        get_word_value_at_rva_pe(&pe_ref, py, rva)
    }

    fn pascal_16_length(&self, py: Python<'_>) -> Option<u64> {
        let pe = self.pe.lock().unwrap().clone()?;
        let pe_ref = pe.bind(py).borrow();
        self.pascal_16_length_with_pe(py, &pe_ref)
    }

    fn pascal_16_length_with_pe(&self, py: Python<'_>, pe: &PE) -> Option<u64> {
        let rva_ptr = self.state.lock().unwrap().rva_ptr;
        get_word_value_at_rva_pe(pe, py, rva_ptr)
    }

    fn render_pascal_16_impl(&self, py: Python<'_>) -> PyResult<()> {
        let Some(pe) = self.pe.lock().unwrap().clone() else {
            return Ok(());
        };
        let pe_ref = pe.bind(py).borrow();
        self.render_pascal_16_with_pe(py, &pe_ref)
    }

    fn render_pascal_16_with_pe(&self, py: Python<'_>, pe: &PE) -> PyResult<()> {
        let rva_ptr = self.state.lock().unwrap().rva_ptr;
        let max_length = self.pascal_16_length_with_pe(py, pe).unwrap_or(0);
        let result = get_string_u(pe, py, rva_ptr + 2, max_length, None);
        match result {
            Ok(text) => {
                self.state.lock().unwrap().string = Some(text);
            }
            Err(_) => {
                let message = format!(
                    "Failed rendering pascal string, attempting to read from RVA {:#x}",
                    rva_ptr + 2
                );
                pe.inner.lock().unwrap().state.add_warning(message);
            }
        }
        Ok(())
    }
}

#[pymethods]
impl UnicodeStringWrapperPostProcessor {
    #[new]
    fn new(pe: Py<PE>, rva_ptr: u64) -> Self {
        Self::new_wrapper(pe, rva_ptr)
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "pe" => Ok(match self.pe.lock().unwrap().clone() {
                Some(pe) => pe.clone_ref(py).into_any(),
                None => py.None(),
            }),
            "rva_ptr" => Ok(self
                .state
                .lock()
                .unwrap()
                .rva_ptr
                .into_pyobject(py)?
                .into_any()
                .unbind()),
            "string" => match &self.state.lock().unwrap().string {
                Some(text) => Ok(PyBytes::new(py, text).into()),
                None => Ok(py.None()),
            },
            "length" => match self.state.lock().unwrap().length {
                Some(length) => Ok(length.into_pyobject(py)?.into_any().unbind()),
                None => Err(PyAttributeError::new_err(
                    "'UnicodeStringWrapperPostProcessor' object has no attribute 'length'",
                )),
            },
            _ => Err(PyAttributeError::new_err(format!(
                "'UnicodeStringWrapperPostProcessor' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "pe" => {
                *self.pe.lock().unwrap() = Some(value.extract::<Py<PE>>()?);
            }
            "rva_ptr" => {
                self.state.lock().unwrap().rva_ptr = value.extract::<u64>()?;
            }
            "string" => {
                self.state.lock().unwrap().string = value.extract::<Option<Vec<u8>>>()?;
            }
            "length" => {
                self.state.lock().unwrap().length = Some(value.extract::<u64>()?);
            }
            _ => {
                return Err(PyAttributeError::new_err(format!(
                    "'UnicodeStringWrapperPostProcessor' object has no attribute '{name}'"
                )));
            }
        }
        let _ = py;
        Ok(())
    }

    fn get_rva(&self) -> u64 {
        self.state.lock().unwrap().rva_ptr
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        self.decode(
            py,
            Some("utf-8".to_string()),
            Some("backslashreplace_".to_string()),
        )
    }

    #[pyo3(signature = (encoding=None, errors=None))]
    fn decode(
        &self,
        py: Python<'_>,
        encoding: Option<String>,
        errors: Option<String>,
    ) -> PyResult<String> {
        let text = match &self.state.lock().unwrap().string {
            Some(text) => text.clone(),
            None => return Ok(String::new()),
        };
        let encoding = encoding.unwrap_or_else(|| "utf-8".to_string());
        let errors = errors.unwrap_or_else(|| "strict".to_string());
        let bytes_obj = PyBytes::new(py, &text);
        let decoded: String = bytes_obj
            .call_method1("decode", (encoding, errors))?
            .extract()?;
        Ok(decoded)
    }

    fn invalidate(&self) {}

    fn render_pascal_16(&self, py: Python<'_>) -> PyResult<()> {
        self.render_pascal_16_impl(py)
    }

    fn get_pascal_16_length(&self, py: Python<'_>) -> PyResult<PyObject> {
        match self.pascal_16_length(py) {
            Some(length) => Ok(length.into_pyobject(py)?.into_any().unbind()),
            None => Ok(PyBool::new(py, false).to_owned().into_any().unbind()),
        }
    }

    fn ask_unicode_16(&self, py: Python<'_>, next_rva_ptr: u64) -> PyResult<bool> {
        if next_rva_ptr < 2 {
            return Ok(false);
        }
        if self.pe.lock().unwrap().is_none() {
            return Ok(false);
        }
        if self.get_word_value_at_rva(py, next_rva_ptr - 2) == Some(0) {
            let rva_ptr = self.state.lock().unwrap().rva_ptr;
            self.state.lock().unwrap().length = Some(next_rva_ptr - rva_ptr);
            return Ok(true);
        }
        Ok(false)
    }

    fn render_unicode_16(&self, py: Python<'_>) -> PyResult<()> {
        let (pe, rva_ptr) = {
            let Some(pe) = self.pe.lock().unwrap().clone() else {
                return Ok(());
            };
            let rva_ptr = self.state.lock().unwrap().rva_ptr;
            (pe, rva_ptr)
        };
        let result = {
            let pe_ref = pe.bind(py).borrow();
            get_string_u(&pe_ref, py, rva_ptr, 0x10000, None)
        };
        match result {
            Ok(text) => {
                self.state.lock().unwrap().string = Some(text);
            }
            Err(_) => {
                let message = format!(
                    "Failed rendering unicode string, attempting to read from RVA {rva_ptr:#x}"
                );
                let pe_ref = pe.bind(py).borrow();
                pe_ref.inner.lock().unwrap().state.add_warning(message);
            }
        }
        Ok(())
    }
}

fn get_word_value_at_rva_pe(pe: &PE, py: Python<'_>, rva: u64) -> Option<u64> {
    match pe.get_data_impl(py, rva, Some(2)) {
        Ok(data) => {
            if data.len() < 2 {
                return None;
            }
            Some(u16::from_le_bytes([data[0], data[1]]) as u64)
        }
        Err(_) => None,
    }
}

fn parse_resource_entry_impl(pe: &PE, py: Python<'_>, rva: u64) -> PyResult<Option<Py<Structure>>> {
    let data = match pe.get_data_impl(py, rva, Some(8)) {
        Ok(data) => data,
        Err(_) => return Ok(None),
    };
    let file_offset = pe.get_offset_from_rva_impl(py, rva)?;
    let resource = match pe.unpack_data(
        py,
        IMAGE_RESOURCE_DIRECTORY_ENTRY_FORMAT,
        &data,
        file_offset,
    )? {
        Some(resource) => resource,
        None => return Ok(None),
    };
    let bound = resource.bind(py);
    let name = field_u64(bound.as_any(), "Name")?;
    let offset_to_data = field_u64(bound.as_any(), "OffsetToData")?;
    bound.setattr("NameOffset", name & 0x7FFFFFFF)?;
    bound.setattr("NameIsString", (name & 0x80000000) >> 31)?;
    bound.setattr("Id", name & 0x0000FFFF)?;
    bound.setattr("OffsetToDirectory", offset_to_data & 0x7FFFFFFF)?;
    bound.setattr("DataIsDirectory", (offset_to_data & 0x80000000) >> 31)?;
    Ok(Some(resource))
}

fn parse_resource_data_entry_impl(
    pe: &PE,
    py: Python<'_>,
    rva: u64,
) -> PyResult<Option<Py<Structure>>> {
    let data = match pe.get_data_impl(py, rva, Some(16)) {
        Ok(data) => data,
        Err(_) => {
            add_warning(
                pe,
                format!(
                    "Error parsing a resource directory data entry, the RVA is invalid: {rva:#x}"
                ),
            );
            return Ok(None);
        }
    };
    let file_offset = pe.get_offset_from_rva_impl(py, rva)?;
    pe.unpack_data(py, IMAGE_RESOURCE_DATA_ENTRY_FORMAT, &data, file_offset)
}

fn parse_resources_directory_inner(
    pe: &PE,
    pe_obj: Option<&Py<PE>>,
    py: Python<'_>,
    rva: u64,
    size: i64,
    base_rva: u64,
    level: u64,
    dirs: Vec<u64>,
) -> PyResult<Option<Py<ResourceDirData>>> {
    if level > MAX_RESOURCE_DEPTH {
        add_warning(
            pe,
            format!(
                "Error parsing the resources directory. Excessively nested table depth {level} (>{MAX_RESOURCE_DEPTH})"
            ),
        );
        return Ok(None);
    }

    let data = match pe.get_data_impl(py, rva, Some(16)) {
        Ok(data) => data,
        Err(_) => {
            add_warning(
                pe,
                format!("Invalid resources directory. Can't read directory data at RVA: {rva:#x}"),
            );
            return Ok(None);
        }
    };

    let file_offset = pe.get_offset_from_rva_impl(py, rva)?;
    let resource_dir =
        match pe.unpack_data(py, IMAGE_RESOURCE_DIRECTORY_FORMAT, &data, file_offset)? {
            Some(resource_dir) => resource_dir,
            None => {
                add_warning(
                    pe,
                    format!(
                        "Invalid resources directory. Can't parse directory data at RVA: {rva:#x}"
                    ),
                );
                return Ok(None);
            }
        };

    let dir_size = struct_sizeof(resource_dir.bind(py).as_any())?;
    let mut rva = rva + dir_size;
    let dir_bound = resource_dir.bind(py);
    let number_of_entries = field_u64(dir_bound.as_any(), "NumberOfNamedEntries")?
        + field_u64(dir_bound.as_any(), "NumberOfIdEntries")?;

    if number_of_entries > MAX_ALLOWED_ENTRIES {
        add_warning(
            pe,
            format!(
                "Error parsing the resources directory. The directory contains {number_of_entries} entries (>{MAX_ALLOWED_ENTRIES})"
            ),
        );
        return Ok(None);
    }

    let total_entries = counter_get(pe, py, COUNTER_ENTRIES) + number_of_entries;
    counter_set(pe, py, COUNTER_ENTRIES, total_entries);
    if total_entries > MAX_RESOURCE_ENTRIES {
        add_warning(
            pe,
            format!(
                "Error parsing the resources directory. The file contains at least {total_entries} entries (>{MAX_RESOURCE_ENTRIES})"
            ),
        );
        return Ok(None);
    }

    let mut dir_entries: Vec<PyObject> = Vec::new();
    let mut strings_to_postprocess: Vec<Py<UnicodeStringWrapperPostProcessor>> = Vec::new();
    let mut last_name_begin_end: Option<(u64, u64)> = None;
    let upperbounds = data_len(pe) as u64;

    for idx in 0..number_of_entries {
        if !counter_bool_get(pe, py, COUNTER_LIMIT_REACHED)
            && counter_get(pe, py, COUNTER_BYTES) > upperbounds
        {
            counter_bool_set(pe, py, COUNTER_LIMIT_REACHED, true);
            let total_bytes = counter_get(pe, py, COUNTER_BYTES);
            add_warning(
                pe,
                format!(
                    "Resource size {total_bytes:#x} exceeds file size {upperbounds:#x}, overlapping resources found."
                ),
            );
        }

        let res = match parse_resource_entry_impl(pe, py, rva)? {
            Some(res) => res,
            None => {
                add_warning(
                    pe,
                    format!("Error parsing the resources directory, Entry {idx} is invalid, RVA = {rva:#x}. "),
                );
                break;
            }
        };
        let res_bound = res.bind(py);
        let res_any = res_bound.as_any();
        let res_name = field_u64(res_any, "Name")?;
        let name_is_string = field_u64(res_any, "NameIsString")?;
        let res_id = field_u64(res_any, "Id")?;
        let data_is_directory = field_u64(res_any, "DataIsDirectory")?;
        let offset_to_directory = field_u64(res_any, "OffsetToDirectory")?;
        let name_offset = field_u64(res_any, "NameOffset")?;

        let mut entry_name: Option<Py<UnicodeStringWrapperPostProcessor>> = None;
        let mut entry_id: Option<u64> = None;

        if name_is_string == 0 {
            entry_id = Some(res_name);
        } else {
            let ustr_offset = base_rva + name_offset;
            let wrapper_struct = UnicodeStringWrapperPostProcessor::new_wrapper_opt(
                pe_obj.cloned(),
                ustr_offset,
            );
            let pascal_len = wrapper_struct
                .pascal_16_length_with_pe(py, pe)
                .unwrap_or(0);
            counter_set(
                pe,
                py,
                COUNTER_BYTES,
                counter_get(pe, py, COUNTER_BYTES) + pascal_len,
            );
            if let Some((begin, end)) = last_name_begin_end {
                if begin < ustr_offset && ustr_offset <= end {
                    strings_to_postprocess.pop();
                    add_warning(
                        pe,
                        format!(
                            "Error parsing the resources directory, attempting to read entry name. Entry names overlap {ustr_offset:#x}"
                        ),
                    );
                    break;
                }
            }
            last_name_begin_end = Some((ustr_offset, ustr_offset + pascal_len));
            let wrapper = Py::new(py, wrapper_struct)?;
            strings_to_postprocess.push(wrapper.clone_ref(py));
            entry_name = Some(wrapper);
        }

        if data_is_directory != 0 {
            let next_rva = base_rva + offset_to_directory;
            if dirs.contains(&next_rva) {
                break;
            }
            let mut next_dirs = dirs.clone();
            next_dirs.push(next_rva);
            let entry_directory = parse_resources_directory_inner(
                pe,
                pe_obj,
                py,
                next_rva,
                size - (rva as i64 - base_rva as i64),
                base_rva,
                level + 1,
                next_dirs,
            )?;
            let entry_directory = match entry_directory {
                Some(directory) => directory,
                None => break,
            };

            if entry_id == Some(RT_STRING) {
                let entries: Vec<PyObject> =
                    entry_directory.bind(py).getattr("entries")?.extract()?;
                for resource_id_obj in entries {
                    let resource_id = resource_id_obj.bind(py);
                    let resource_id_dir = match resource_id.getattr("directory") {
                        Ok(directory) => directory,
                        Err(_) => continue,
                    };
                    let resource_strings = PyDict::new(py);
                    let lang_entries: Vec<PyObject> =
                        resource_id_dir.getattr("entries")?.extract()?;
                    for resource_lang_obj in lang_entries {
                        let resource_lang = resource_lang_obj.bind(py);
                        let data_obj = match resource_lang.getattr("data") {
                            Ok(data) => data,
                            Err(_) => continue,
                        };
                        let data_struct = match data_obj.getattr("struct") {
                            Ok(structure) => structure,
                            Err(_) => continue,
                        };
                        let string_entry_size = match field_u64(&data_struct, "Size") {
                            Ok(size) => size,
                            Err(_) => continue,
                        };
                        let string_entry_id = match resource_id
                            .getattr("id")
                            .and_then(|id| id.extract::<Option<u64>>())
                        {
                            Ok(Some(id)) => id,
                            _ => continue,
                        };
                        let string_entry_rva = field_u64(&data_struct, "OffsetToData")?;
                        let string_entry_data = match pe.get_data_impl(
                            py,
                            string_entry_rva,
                            Some(string_entry_size),
                        ) {
                            Ok(data) => data,
                            Err(_) => {
                                add_warning(
                                    pe,
                                    format!(
                                        "Error parsing resource of type RT_STRING at RVA {string_entry_rva:#x} with size {string_entry_size}"
                                    ),
                                );
                                continue;
                            }
                        };
                        parse_strings(
                            py,
                            &string_entry_data,
                            (string_entry_id as i64 - 1) * 16,
                            &resource_strings,
                        )?;
                    }
                    resource_id_dir.setattr("strings", resource_strings)?;
                }
            }

            let mut map = HashMap::new();
            map.insert("struct".to_string(), res.clone_ref(py).into_any());
            map.insert(
                "name".to_string(),
                match &entry_name {
                    Some(wrapper) => wrapper.clone_ref(py).into_any(),
                    None => py.None(),
                },
            );
            map.insert(
                "id".to_string(),
                match entry_id {
                    Some(id) => id.into_pyobject(py)?.into_any().unbind(),
                    None => py.None(),
                },
            );
            map.insert(
                "directory".to_string(),
                entry_directory.clone_ref(py).into_any(),
            );
            let entry = ResourceDirEntryData::from_map(py, map)?;
            dir_entries.push(entry.into_any());
        } else {
            let data_struct =
                match parse_resource_data_entry_impl(pe, py, base_rva + offset_to_directory)? {
                    Some(structure) => structure,
                    None => break,
                };
            let data_size = field_u64(data_struct.bind(py).as_any(), "Size")?;
            counter_set(
                pe,
                py,
                COUNTER_BYTES,
                counter_get(pe, py, COUNTER_BYTES) + data_size,
            );
            let mut data_map = HashMap::new();
            data_map.insert("struct".to_string(), data_struct.clone_ref(py).into_any());
            data_map.insert(
                "lang".to_string(),
                (res_name & 0x3FF).into_pyobject(py)?.into_any().unbind(),
            );
            data_map.insert(
                "sublang".to_string(),
                (res_name >> 10).into_pyobject(py)?.into_any().unbind(),
            );
            let entry_data = ResourceDataEntryData::from_map(py, data_map)?;
            let mut map = HashMap::new();
            map.insert("struct".to_string(), res.clone_ref(py).into_any());
            map.insert(
                "name".to_string(),
                match &entry_name {
                    Some(wrapper) => wrapper.clone_ref(py).into_any(),
                    None => py.None(),
                },
            );
            map.insert(
                "id".to_string(),
                match entry_id {
                    Some(id) => id.into_pyobject(py)?.into_any().unbind(),
                    None => py.None(),
                },
            );
            map.insert("data".to_string(), entry_data.clone_ref(py).into_any());
            let entry = ResourceDirEntryData::from_map(py, map)?;
            dir_entries.push(entry.into_any());
        }

        if level == 0 && res_id == RT_VERSION {
            if let Some(last_entry_obj) = dir_entries.last() {
                let last_entry = last_entry_obj.bind(py);
                let version_entries: Option<Vec<PyObject>> = (|| {
                    let directory = last_entry.getattr("directory").ok()?;
                    let level_entries = directory.getattr("entries").ok()?;
                    let level_entries: Vec<PyObject> = level_entries.extract().ok()?;
                    let first = level_entries.first()?;
                    let directory = first.bind(py).getattr("directory").ok()?;
                    let entries = directory.getattr("entries").ok()?;
                    entries.extract().ok()
                })();
                if let Some(version_entries) = version_entries {
                    for version_entry_obj in version_entries {
                        let version_entry = version_entry_obj.bind(py);
                        let rt_version_struct = (|| {
                            let data = version_entry.getattr("data").ok()?;
                            data.getattr("struct").ok()
                        })();
                        if let Some(rt_version_struct) = rt_version_struct {
                            parse_version_information_inner(pe, py, &rt_version_struct)?;
                        }
                    }
                }
            }
        }

        rva += struct_sizeof(res_any)?;
    }

    for wrapper in &strings_to_postprocess {
        wrapper
            .bind(py)
            .borrow()
            .render_pascal_16_with_pe(py, pe)?;
    }

    let mut map = HashMap::new();
    map.insert("struct".to_string(), resource_dir.clone_ref(py).into_any());
    let entries_list = PyList::new(py, dir_entries)?;
    map.insert("entries".to_string(), entries_list.into_any().unbind());
    let dir_data = ResourceDirData::from_map(py, map)?;
    Ok(Some(dir_data))
}

fn parse_version_information_inner(
    pe: &PE,
    py: Python<'_>,
    version_struct: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let offset_to_data = field_u64(version_struct, "OffsetToData")?;
    let size = field_u64(version_struct, "Size")?;
    let start_offset = match pe.get_offset_from_rva_impl(py, offset_to_data) {
        Ok(offset) => offset,
        Err(_) => {
            add_warning(
                pe,
                format!(
                    "Error parsing the version information, attempting to read OffsetToData with RVA: {offset_to_data:#x}"
                ),
            );
            return Ok(());
        }
    };
    let data = pe.inner.lock().unwrap().state.data_clone();
    let raw_start = (start_offset as usize).min(data.len());
    let raw_end = raw_start.saturating_add(size as usize).min(data.len());
    let raw_data = data[raw_start..raw_end].to_vec();

    let versioninfo_struct =
        match pe.unpack_data(py, VS_VERSIONINFO_FORMAT, &raw_data, start_offset)? {
            Some(structure) => structure,
            None => return Ok(()),
        };
    let vinfo_bound = versioninfo_struct.bind(py);
    let vinfo_size = struct_sizeof(vinfo_bound.as_any())?;
    let vinfo_length = field_u64(vinfo_bound.as_any(), "Length")?;
    let ustr_offset = offset_to_data + vinfo_size;
    let section = pe.get_section_by_rva_impl(py, ustr_offset)?;
    let section_end: Option<u64> = match &section {
        Some(section) => {
            let section_bound = section.bind(py);
            let virtual_address = field_u64(section_bound.as_any(), "VirtualAddress")?;
            let size_of_raw_data = field_u64(section_bound.as_any(), "SizeOfRawData")?;
            let misc_virtual_size = field_u64(section_bound.as_any(), "Misc_VirtualSize")?;
            Some(virtual_address + size_of_raw_data.max(misc_virtual_size))
        }
        None => None,
    };
    let mut versioninfo_string: Option<Vec<u8>> = None;
    match section_end {
        None => match get_string_u(pe, py, ustr_offset, 0x10000, Some("ascii")) {
            Ok(text) => versioninfo_string = Some(text),
            Err(_) => {
                add_warning(
                    pe,
                    format!(
                        "Error parsing the version information, attempting to read VS_VERSION_INFO string. Can't read unicode string at offset {ustr_offset:#x}"
                    ),
                );
            }
        },
        Some(section_end) => {
            let max_length = if section_end > ustr_offset {
                (section_end - ustr_offset) >> 1
            } else {
                0
            };
            match get_string_u(pe, py, ustr_offset, max_length, Some("ascii")) {
                Ok(text) => versioninfo_string = Some(text),
                Err(_) => {
                    add_warning(
                        pe,
                        format!(
                            "Error parsing the version information, attempting to read VS_VERSION_INFO string. Can't read unicode string at offset {ustr_offset:#x}"
                        ),
                    );
                }
            }
        }
    }
    let versioninfo_string = match versioninfo_string {
        Some(text) => text,
        None => {
            add_warning(pe, "Invalid VS_VERSION_INFO block: None".to_string());
            return Ok(());
        }
    };
    if versioninfo_string != b"VS_VERSION_INFO" {
        let display: String = if versioninfo_string.len() > 128 {
            let excerpt_bytes = &versioninfo_string[..128];
            let mut excerpt = String::from_utf8_lossy(excerpt_bytes).into_owned();
            if let Some(pos) = excerpt.rfind("\\u") {
                excerpt.truncate(pos);
            }
            let mut text = format!(
                "{excerpt} ... ({} bytes, too long to display)",
                versioninfo_string.len()
            );
            text = text.replace("\\00", "\\\\00");
            text
        } else {
            py_bytes_repr(&versioninfo_string)
        };
        add_warning(pe, format!("Invalid VS_VERSION_INFO block: {display}"));
        return Ok(());
    }

    vinfo_bound.setattr("Key", PyBytes::new(py, &versioninfo_string))?;
    extra_list_append(
        pe,
        py,
        "VS_VERSIONINFO",
        versioninfo_struct.clone_ref(py).into_any(),
    )?;

    let fixedfileinfo_offset = dword_align(
        vinfo_size + 2 * (versioninfo_string.len() as u64 + 1),
        offset_to_data,
    );
    let fixedfileinfo_struct = match pe.unpack_data(
        py,
        VS_FIXEDFILEINFO_FORMAT,
        slice_clamped(&raw_data, fixedfileinfo_offset as usize),
        start_offset + fixedfileinfo_offset,
    )? {
        Some(structure) => structure,
        None => return Ok(()),
    };
    extra_list_append(
        pe,
        py,
        "VS_FIXEDFILEINFO",
        fixedfileinfo_struct.clone_ref(py).into_any(),
    )?;

    let fixed_size = struct_sizeof(fixedfileinfo_struct.bind(py).as_any())?;
    let mut stringfileinfo_offset = dword_align(fixedfileinfo_offset + fixed_size, offset_to_data);
    let mut finfo: Vec<PyObject> = Vec::new();
    loop {
        let stringfileinfo_struct = match pe.unpack_data(
            py,
            STRING_FILE_INFO_FORMAT,
            slice_clamped(&raw_data, stringfileinfo_offset as usize),
            start_offset + stringfileinfo_offset,
        )? {
            Some(structure) => structure,
            None => {
                add_warning(
                    pe,
                    "Error parsing StringFileInfo/VarFileInfo struct".to_string(),
                );
                return Ok(());
            }
        };
        let sfi_bound = stringfileinfo_struct.bind(py);
        let sfi_any = sfi_bound.as_any();
        let sfi_length = field_u64(sfi_any, "Length")?;
        let sfi_type = field_u64(sfi_any, "Type")?;
        let sfi_value_length = field_u64(sfi_any, "ValueLength")?;
        let sfi_size = struct_sizeof(sfi_any)?;
        let ustr_offset = offset_to_data + stringfileinfo_offset + vinfo_size;
        let stringfileinfo_string = match get_string_u(pe, py, ustr_offset, 0x10000, None) {
            Ok(text) => text,
            Err(_) => {
                add_warning(
                    pe,
                    format!(
                        "Error parsing the version information, attempting to read StringFileInfo string. Can't read unicode string at offset {ustr_offset:#x}"
                    ),
                );
                break;
            }
        };
        sfi_bound.setattr("Key", PyBytes::new(py, &stringfileinfo_string))?;
        finfo.push(stringfileinfo_struct.clone_ref(py).into_any());

        if stringfileinfo_string.starts_with(b"StringFileInfo") {
            if (sfi_type == 0 || sfi_type == 1) && sfi_value_length == 0 {
                let mut stringtable_offset = dword_align(
                    stringfileinfo_offset + sfi_size + 2 * (stringfileinfo_string.len() as u64 + 1),
                    offset_to_data,
                );
                let string_tables_list = PyList::new(py, Vec::<PyObject>::new())?;
                sfi_bound.setattr("StringTable", string_tables_list.clone())?;
                loop {
                    let stringtable_struct = match pe.unpack_data(
                        py,
                        STRING_TABLE_FORMAT,
                        slice_clamped(&raw_data, stringtable_offset as usize),
                        start_offset + stringtable_offset,
                    )? {
                        Some(structure) => structure,
                        None => break,
                    };
                    let st_bound = stringtable_struct.bind(py);
                    let st_any = st_bound.as_any();
                    let st_length = field_u64(st_any, "Length")?;
                    let st_size = struct_sizeof(st_any)?;
                    let ustr_offset = offset_to_data + stringtable_offset + st_size;
                    let stringtable_string = match get_string_u(pe, py, ustr_offset, 0x10000, None)
                    {
                        Ok(text) => text,
                        Err(_) => {
                            add_warning(
                                pe,
                                format!(
                                    "Error parsing the version information, attempting to read StringTable string. Can't read unicode string at offset {ustr_offset:#x}"
                                ),
                            );
                            break;
                        }
                    };
                    st_bound.setattr("LangID", PyBytes::new(py, &stringtable_string))?;
                    let entries = PyDict::new(py);
                    let entries_offsets = PyDict::new(py);
                    let entries_lengths = PyDict::new(py);
                    st_bound.setattr("entries", entries.clone())?;
                    st_bound.setattr("entries_offsets", entries_offsets.clone())?;
                    st_bound.setattr("entries_lengths", entries_lengths.clone())?;
                    string_tables_list
                        .call_method1("append", (stringtable_struct.clone_ref(py),))?;
                    let mut entry_offset = dword_align(
                        stringtable_offset + st_size + 2 * (stringtable_string.len() as u64 + 1),
                        offset_to_data,
                    );
                    while entry_offset < stringtable_offset + st_length {
                        let string_struct = match pe.unpack_data(
                            py,
                            STRING_FORMAT,
                            slice_clamped(&raw_data, entry_offset as usize),
                            start_offset + entry_offset,
                        )? {
                            Some(structure) => structure,
                            None => break,
                        };
                        let str_bound = string_struct.bind(py);
                        let str_any = str_bound.as_any();
                        let str_length = field_u64(str_any, "Length")?;
                        let str_value_length = field_u64(str_any, "ValueLength")?;
                        let str_size = struct_sizeof(str_any)?;
                        let ustr_offset = offset_to_data + entry_offset + str_size;
                        let key_result: PyResult<(Vec<u8>, u64)> = (|| {
                            let key = get_string_u(pe, py, ustr_offset, 0x10000, None)?;
                            let key_offset = pe.get_offset_from_rva_impl(py, ustr_offset)?;
                            Ok((key, key_offset))
                        })();
                        let (key, key_offset) = match key_result {
                            Ok(value) => value,
                            Err(_) => {
                                add_warning(
                                    pe,
                                    format!(
                                        "Error parsing the version information, attempting to read StringTable Key string. Can't read unicode string at offset {ustr_offset:#x}"
                                    ),
                                );
                                break;
                            }
                        };
                        let value_offset = dword_align(
                            2 * (key.len() as u64 + 1) + entry_offset + str_size,
                            offset_to_data,
                        );
                        let ustr_offset = offset_to_data + value_offset;
                        let value_result: PyResult<(Vec<u8>, u64)> = (|| {
                            let value = get_string_u(pe, py, ustr_offset, str_value_length, None)?;
                            let value_offset = pe.get_offset_from_rva_impl(py, ustr_offset)?;
                            Ok((value, value_offset))
                        })();
                        let (value, value_offset) = match value_result {
                            Ok(value) => value,
                            Err(_) => {
                                add_warning(
                                    pe,
                                    format!(
                                        "Error parsing the version information, attempting to read StringTable Value string. Can't read unicode string at offset {ustr_offset:#x}"
                                    ),
                                );
                                break;
                            }
                        };
                        if str_length == 0 {
                            entry_offset = stringtable_offset + st_length;
                        } else {
                            entry_offset = dword_align(str_length + entry_offset, offset_to_data);
                        }
                        let key_bytes = PyBytes::new(py, &key);
                        let value_bytes = PyBytes::new(py, &value);
                        entries.set_item(key_bytes.clone(), value_bytes.clone())?;
                        entries_offsets.set_item(key_bytes.clone(), (key_offset, value_offset))?;
                        entries_lengths
                            .set_item(key_bytes, (key.len() as u64, value.len() as u64))?;
                    }
                    let new_stringtable_offset =
                        dword_align(st_length + stringtable_offset, offset_to_data);
                    if new_stringtable_offset == stringtable_offset {
                        break;
                    }
                    stringtable_offset = new_stringtable_offset;
                    if stringtable_offset >= sfi_length {
                        break;
                    }
                }
            }
        } else if stringfileinfo_string.starts_with(b"VarFileInfo") {
            sfi_bound.setattr("name", "VarFileInfo")?;
            if (sfi_type == 0 || sfi_type == 1) && sfi_value_length == 0 {
                let mut var_offset = dword_align(
                    stringfileinfo_offset + sfi_size + 2 * (stringfileinfo_string.len() as u64 + 1),
                    offset_to_data,
                );
                let vars_list = PyList::new(py, Vec::<PyObject>::new())?;
                sfi_bound.setattr("Var", vars_list.clone())?;
                loop {
                    let var_struct = match pe.unpack_data(
                        py,
                        VAR_FORMAT,
                        slice_clamped(&raw_data, var_offset as usize),
                        start_offset + var_offset,
                    )? {
                        Some(structure) => structure,
                        None => break,
                    };
                    let var_bound = var_struct.bind(py);
                    let var_any = var_bound.as_any();
                    let var_length = field_u64(var_any, "Length")?;
                    let var_value_length = field_u64(var_any, "ValueLength")?;
                    let var_size = struct_sizeof(var_any)?;
                    let ustr_offset = offset_to_data + var_offset + var_size;
                    let var_string = match get_string_u(pe, py, ustr_offset, 0x10000, None) {
                        Ok(text) => text,
                        Err(_) => {
                            add_warning(
                                pe,
                                format!(
                                    "Error parsing the version information, attempting to read VarFileInfo Var string. Can't read unicode string at offset {ustr_offset:#x}"
                                ),
                            );
                            break;
                        }
                    };
                    vars_list.call_method1("append", (var_struct.clone_ref(py),))?;
                    let mut varword_offset = dword_align(
                        2 * (var_string.len() as u64 + 1) + var_offset + var_size,
                        offset_to_data,
                    );
                    let orig_varword_offset = varword_offset;
                    while varword_offset < orig_varword_offset + var_value_length {
                        let word1 = get_word_from_data(
                            slice_range_clamped(
                                &raw_data,
                                varword_offset as usize,
                                varword_offset as usize + 2,
                            ),
                            0,
                        );
                        let word2 = get_word_from_data(
                            slice_range_clamped(
                                &raw_data,
                                varword_offset as usize + 2,
                                varword_offset as usize + 4,
                            ),
                            0,
                        );
                        varword_offset += 4;
                        if let (Some(word1), Some(word2)) = (word1, word2) {
                            let entry = PyDict::new(py);
                            entry.set_item(
                                PyBytes::new(py, &var_string),
                                format!("{word1:#06x} {word2:#06x}"),
                            )?;
                            var_bound.setattr("entry", entry)?;
                        }
                    }
                    var_offset = dword_align(var_offset + var_length, offset_to_data);
                    if var_offset <= var_offset.wrapping_add(var_length) {
                        break;
                    }
                }
            }
        }

        stringfileinfo_offset = dword_align(sfi_length + stringfileinfo_offset, offset_to_data);
        if sfi_length == 0 || stringfileinfo_offset >= vinfo_length {
            break;
        }
    }

    let finfo_list = PyList::new(py, finfo)?;
    extra_list_append(pe, py, "FileInfo", finfo_list.into_any().unbind())?;
    Ok(())
}

#[pymethods]
impl PE {
    #[pyo3(signature = (rva, size=0, base_rva=None, level=0, dirs=None))]
    fn parse_resources_directory(
        slf: &Bound<'_, Self>,
        py: Python<'_>,
        rva: u64,
        size: i64,
        base_rva: Option<u64>,
        level: u64,
        dirs: Option<Vec<u64>>,
    ) -> PyResult<Option<Py<ResourceDirData>>> {
        let pe_obj = slf.clone().unbind();
        let pe = slf.borrow();
        let base_rva = base_rva.unwrap_or(rva);
        let dirs = dirs.unwrap_or_else(|| vec![rva]);
        parse_resources_directory_inner(&pe, Some(&pe_obj), py, rva, size, base_rva, level, dirs)
    }

    fn parse_resource_data_entry(
        &self,
        py: Python<'_>,
        rva: u64,
    ) -> PyResult<Option<Py<Structure>>> {
        parse_resource_data_entry_impl(self, py, rva)
    }

    fn parse_resource_entry(&self, py: Python<'_>, rva: u64) -> PyResult<Option<Py<Structure>>> {
        parse_resource_entry_impl(self, py, rva)
    }

    fn parse_version_information(
        &self,
        py: Python<'_>,
        version_struct: Bound<'_, PyAny>,
    ) -> PyResult<()> {
        parse_version_information_inner(self, py, &version_struct)
    }

    fn get_resources_strings(&self, py: Python<'_>) -> PyResult<Vec<String>> {
        let mut resources_strings: Vec<String> = Vec::new();
        let directory = match extra_get(self, py, "DIRECTORY_ENTRY_RESOURCE") {
            Some(directory) => directory,
            None => return Ok(resources_strings),
        };
        let entries: Vec<PyObject> = directory.bind(py).getattr("entries")?.extract()?;
        for res_type_obj in entries {
            let res_type = res_type_obj.bind(py);
            let directory = match res_type.getattr("directory") {
                Ok(directory) => directory,
                Err(_) => continue,
            };
            let id_entries: Vec<PyObject> = directory.getattr("entries")?.extract()?;
            for resource_id_obj in id_entries {
                let resource_id = resource_id_obj.bind(py);
                let lang_directory = match resource_id.getattr("directory") {
                    Ok(directory) => directory,
                    Err(_) => continue,
                };
                let strings = match lang_directory.getattr("strings") {
                    Ok(strings) => strings,
                    Err(_) => continue,
                };
                if !strings.is_truthy()? {
                    continue;
                }
                for value in strings.call_method0("values")?.try_iter()? {
                    resources_strings.push(value?.extract::<String>()?);
                }
            }
        }
        Ok(resources_strings)
    }
}

pub fn register_resources(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<ResourceDirData>()?;
    module.add_class::<ResourceDirEntryData>()?;
    module.add_class::<ResourceDataEntryData>()?;
    module.add_class::<UnicodeStringWrapperPostProcessor>()?;
    Ok(())
}

use crate::constants::{LANG_PAIRS, RESOURCE_TYPE_PAIRS, SUBLANG_PAIRS};
use crate::pe::Dump;

pub fn resource_type_name(id: u64) -> &'static str {
    RESOURCE_TYPE_PAIRS
        .iter()
        .find(|(_, value)| *value == id)
        .map(|(name, _)| *name)
        .unwrap_or("-")
}

pub fn lang_name(lang: u64) -> &'static str {
    LANG_PAIRS
        .iter()
        .rev()
        .find(|(_, value)| *value == lang)
        .map(|(name, _)| *name)
        .unwrap_or("*unknown*")
}

pub fn sublang_name_for_lang(lang: u64, sublang: u64) -> String {
    let lang = lang_name(lang);
    let candidates: Vec<&str> = SUBLANG_PAIRS
        .iter()
        .filter(|(_, value)| *value == sublang)
        .map(|(name, _)| *name)
        .collect();
    for name in &candidates {
        if name.contains(lang) {
            return name.to_string();
        }
    }
    candidates
        .first()
        .map(|name| name.to_string())
        .unwrap_or_else(|| "*unknown*".to_string())
}

/// Decode bytes as ASCII with backslashreplace error handling: every byte
/// >= 0x80 becomes \xNN, mirroring bytes.decode("ascii", "backslashreplace").
pub fn decode_bytes_ascii_backslashreplace(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for &byte in data {
        if byte < 0x80 {
            out.push(byte as char);
        } else {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

/// Decode bytes the way the original's dump_info does for its `encoding`
/// argument: "ascii" escapes every non-ASCII byte, anything else decodes
/// as UTF-8 with backslashreplace.
pub fn decode_bytes_with_encoding(data: &[u8], encoding: &str) -> String {
    if encoding.eq_ignore_ascii_case("ascii") {
        decode_bytes_ascii_backslashreplace(data)
    } else {
        decode_bytes_backslashreplace(data)
    }
}

/// Decode bytes as UTF-8 with backslashreplace error handling: each
/// undecodable byte becomes \xNN, mirroring bytes.decode("utf-8",
/// "backslashreplace").
pub fn decode_bytes_backslashreplace(data: &[u8]) -> String {
    let mut out = String::new();
    let mut index = 0usize;
    while index < data.len() {
        match std::str::from_utf8(&data[index..]) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(error) => {
                let valid_up_to = error.valid_up_to();
                if valid_up_to > 0 {
                    out.push_str(
                        std::str::from_utf8(&data[index..index + valid_up_to]).unwrap(),
                    );
                    index += valid_up_to;
                }
                let bad_len = error.error_len().unwrap_or(data.len() - index);
                for byte in &data[index..index + bad_len] {
                    out.push_str(&format!("\\x{byte:02x}"));
                }
                index += bad_len;
            }
        }
    }
    out
}

/// Python's unicode-escape encoding of a str, as used for [STRINGS] lines.
pub fn unicode_escape(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            _ => {
                let code = ch as u32;
                if (0x20..0x7f).contains(&code) {
                    out.push(ch);
                } else if code < 0x100 {
                    out.push_str(&format!("\\x{code:02x}"));
                } else if code < 0x10000 {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push_str(&format!("\\U{code:08x}"));
                }
            }
        }
    }
    out
}

fn has_attr(obj: &Bound<'_, PyAny>, name: &str) -> bool {
    obj.hasattr(name).unwrap_or(false)
}

fn struct_dump_lines(obj: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    obj.getattr("struct")?
        .call_method0("dump")?
        .extract::<Vec<String>>()
}

fn struct_dump_dict<'a>(obj: &'a Bound<'_, PyAny>) -> PyResult<Bound<'a, PyDict>> {
    obj.getattr("struct")?
        .call_method0("dump_dict")?
        .extract::<Bound<'_, PyDict>>()
}

fn struct_field_u64(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<u64> {
    obj.getattr("struct")?.getattr(name)?.extract::<u64>()
}

fn merge_dict(py: Python<'_>, target: &Bound<'_, PyDict>, source: &Bound<'_, PyDict>) -> PyResult<()> {
    for (key, value) in source.iter() {
        target.set_item(key, value)?;
    }
    let _ = py;
    Ok(())
}

fn entry_name_string(obj: &Bound<'_, PyAny>, encoding: &str) -> PyResult<Option<String>> {
    let name = obj.getattr("name")?;
    if name.is_none() {
        return Ok(None);
    }
    Ok(Some(
        name.call_method1("decode", (encoding, "backslashreplace_"))?
            .extract::<String>()?,
    ))
}

fn sorted_string_entries(
    strings: &Bound<'_, PyDict>,
) -> PyResult<Vec<(u64, String)>> {
    let mut items: Vec<(u64, String)> = Vec::new();
    for (index, text) in strings.iter() {
        items.push((index.extract()?, text.extract()?));
    }
    items.sort_by_key(|(index, _)| *index);
    Ok(items)
}

pub fn dump_resource_directory_info(
    pe: &PE,
    py: Python<'_>,
    dump: &mut Dump,
    encoding: &str,
) -> PyResult<()> {
    let Some(root) = extra_get(pe, py, "DIRECTORY_ENTRY_RESOURCE") else {
        return Ok(());
    };
    let root = root.bind(py);
    dump.add_header("Resource directory");
    dump.add_lines(struct_dump_lines(root)?, 0);
    let entries: Vec<PyObject> = root.getattr("entries")?.extract()?;
    for res_type_obj in entries {
        let res_type = res_type_obj.bind(py);
        match entry_name_string(res_type, encoding)? {
            Some(name) => dump.add_line(format!("Name: [{name}]"), 2),
            None => {
                let id = struct_field_u64(res_type, "Id")?;
                dump.add_line(
                    format!("Id: [0x{id:X}] ({})", resource_type_name(id)),
                    2,
                );
            }
        }
        dump.add_lines(struct_dump_lines(res_type)?, 2);
        if has_attr(res_type, "directory") {
            let directory = res_type.getattr("directory")?;
            dump.add_lines(struct_dump_lines(&directory)?, 4);
            let id_entries: Vec<PyObject> = directory.getattr("entries")?.extract()?;
            for resource_id_obj in id_entries {
                let resource_id = resource_id_obj.bind(py);
                match entry_name_string(resource_id, "utf-8")? {
                    Some(name) => dump.add_line(format!("Name: [{name}]"), 6),
                    None => {
                        let id = struct_field_u64(resource_id, "Id")?;
                        dump.add_line(format!("Id: [0x{id:X}]"), 6);
                    }
                }
                dump.add_lines(struct_dump_lines(resource_id)?, 6);
                if has_attr(resource_id, "directory") {
                    let lang_directory = resource_id.getattr("directory")?;
                    dump.add_lines(struct_dump_lines(&lang_directory)?, 8);
                    let lang_entries: Vec<PyObject> =
                        lang_directory.getattr("entries")?.extract()?;
                    for resource_lang_obj in lang_entries {
                        let resource_lang = resource_lang_obj.bind(py);
                        if has_attr(resource_lang, "data") {
                            let data = resource_lang.getattr("data")?;
                            let lang: u64 = data.getattr("lang")?.extract()?;
                            let sublang: u64 = data.getattr("sublang")?.extract()?;
                            dump.add_line(
                                format!(
                                    "\\--- LANG [{lang},{sublang}][{},{}]",
                                    lang_name(lang),
                                    sublang_name_for_lang(lang, sublang)
                                ),
                                8,
                            );
                            dump.add_lines(struct_dump_lines(resource_lang)?, 10);
                            dump.add_lines(struct_dump_lines(&data)?, 12);
                        }
                    }
                    if let Ok(strings) = lang_directory.getattr("strings") {
                        if !strings.is_none() && strings.is_truthy()? {
                            dump.add_line("[STRINGS]".to_string(), 10);
                            let strings_dict: Bound<'_, PyDict> = strings.extract()?;
                            for (index, text) in sorted_string_entries(&strings_dict)? {
                                dump.add_line(
                                    format!("{index:6}: {}", unicode_escape(&text)),
                                    12,
                                );
                            }
                        }
                    }
                }
            }
        }
        dump.add_newline();
    }
    dump.add_newline();
    Ok(())
}

pub fn dump_version_info(pe: &PE, py: Python<'_>, dump: &mut Dump, encoding: &str) -> PyResult<()> {
    let Some(vs_list) = extra_get(pe, py, "VS_VERSIONINFO") else {
        return Ok(());
    };
    let vs_list = vs_list.bind(py);
    let count = vs_list.len()?;
    let fixed = extra_get(pe, py, "VS_FIXEDFILEINFO");
    let file_info = extra_get(pe, py, "FileInfo");
    for (idx, vinfo_obj) in vs_list.try_iter()?.enumerate() {
        let vinfo = vinfo_obj?;
        if count > 1 {
            dump.add_header(&format!("Version Information {}", idx + 1));
        } else {
            dump.add_header("Version Information");
        }
        if !vinfo.is_none() {
            dump.add_lines(vinfo.call_method0("dump")?.extract()?, 0);
        }
        dump.add_newline();
        if let Some(fixed) = &fixed {
            let fixed_list = fixed.bind(py);
            if fixed_list.len()? > idx {
                dump.add_lines(
                    fixed_list
                        .get_item(idx)?
                        .call_method0("dump")?
                        .extract()?,
                    0,
                );
                dump.add_newline();
            }
        }
        if let Some(file_info) = &file_info {
            let groups = file_info.bind(py);
            if groups.len()? > idx {
                let group = groups.get_item(idx)?;
                for entry_obj in group.try_iter()? {
                    let entry = entry_obj?;
                    dump.add_lines(entry.call_method0("dump")?.extract()?, 0);
                    dump.add_newline();
                    if has_attr(&entry, "StringTable") {
                        for st_obj in entry.getattr("StringTable")?.try_iter()? {
                            let st = st_obj?;
                            for line in st.call_method0("dump")?.extract::<Vec<String>>()? {
                                dump.add_line(format!("  {line}"), 0);
                            }
                            let lang_id: Vec<u8> = st.getattr("LangID")?.extract()?;
                            dump.add_line(
                                format!(
                                    "  LangID: {}",
                                    decode_bytes_with_encoding(&lang_id, encoding)
                                ),
                                0,
                            );
                            dump.add_newline();
                            let mut str_items: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                            let entries_dict: Bound<'_, PyDict> =
                                st.getattr("entries")?.extract()?;
                            for (key, value) in entries_dict.iter() {
                                str_items.push((key.extract()?, value.extract()?));
                            }
                            str_items.sort();
                            for (key, value) in str_items {
                                dump.add_line(
                                    format!(
                                        "    {}: {}",
                                        decode_bytes_with_encoding(&key, encoding),
                                        decode_bytes_with_encoding(&value, encoding)
                                    ),
                                    0,
                                );
                            }
                        }
                        dump.add_newline();
                    } else if has_attr(&entry, "Var") {
                        for var_obj in entry.getattr("Var")?.try_iter()? {
                            let var = var_obj?;
                            if has_attr(&var, "entry") {
                                for line in
                                    var.call_method0("dump")?.extract::<Vec<String>>()?
                                {
                                    dump.add_line(format!("  {line}"), 0);
                                }
                                let entry_dict: Bound<'_, PyDict> =
                                    var.getattr("entry")?.extract()?;
                                if let Some((key, value)) = entry_dict.iter().next() {
                                    let key: Vec<u8> = key.extract()?;
                                    dump.add_line(
                                        format!(
                                            "    {}: {}",
                                            decode_bytes_backslashreplace(&key),
                                            value.str()?.extract::<String>()?
                                        ),
                                        0,
                                    );
                                }
                            }
                        }
                        dump.add_newline();
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn apply_version_info_edits(pe: &PE, py: Python<'_>, file_data: &mut Vec<u8>) -> PyResult<()> {
    let Some(_) = extra_get(pe, py, "VS_VERSIONINFO") else {
        return Ok(());
    };
    let Some(file_info) = extra_get(pe, py, "FileInfo") else {
        return Ok(());
    };
    for group_obj in file_info.bind(py).try_iter()? {
        let group = group_obj?;
        for entry_obj in group.try_iter()? {
            let entry = entry_obj?;
            if !has_attr(&entry, "StringTable") {
                continue;
            }
            for st_obj in entry.getattr("StringTable")?.try_iter()? {
                let st = st_obj?;
                let entries_dict: Bound<'_, PyDict> = st.getattr("entries")?.extract()?;
                let offsets_dict: Bound<'_, PyDict> =
                    st.getattr("entries_offsets")?.extract()?;
                let lengths_dict: Bound<'_, PyDict> =
                    st.getattr("entries_lengths")?.extract()?;
                for (key, value) in entries_dict.iter() {
                    let key_bytes: Vec<u8> = key.extract()?;
                    let value_bytes: Vec<u8> = value.extract()?;
                    let offsets: (u64, u64) = match offsets_dict.get_item(key_bytes.clone())? {
                        Some(item) => item.extract()?,
                        None => return Err(PyKeyError::new_err(key_bytes.clone())),
                    };
                    let lengths: (u64, u64) = match lengths_dict.get_item(key_bytes.clone())? {
                        Some(item) => item.extract()?,
                        None => return Err(PyKeyError::new_err(key_bytes)),
                    };
                    let encoded_data: Vec<u8> = PyBytes::new(py, &value_bytes)
                        .call_method1("decode", ("utf-8",))?
                        .call_method1("encode", ("utf-16le",))?
                        .extract()?;
                    let limit = if (value_bytes.len() as u64) > lengths.1 {
                        lengths.1.saturating_mul(2) as usize
                    } else {
                        encoded_data.len()
                    };
                    let chunk = &encoded_data[..limit.min(encoded_data.len())];
                    write_bytes_at(file_data, offsets.1 as usize, limit, chunk);
                }
            }
        }
    }
    Ok(())
}

fn write_bytes_at(file_data: &mut Vec<u8>, offset: usize, target_len: usize, replacement: &[u8]) {
    if offset >= file_data.len() {
        file_data.resize(offset, 0);
        file_data.extend_from_slice(replacement);
        return;
    }
    let end = (offset + target_len).min(file_data.len());
    file_data.splice(offset..end, replacement.iter().copied());
}

pub fn dump_resource_directory_dict(
    pe: &PE,
    py: Python<'_>,
    dict: &Bound<'_, PyDict>,
) -> PyResult<()> {
    let Some(root) = extra_get(pe, py, "DIRECTORY_ENTRY_RESOURCE") else {
        return Ok(());
    };
    let root = root.bind(py);
    let resource_list = PyList::empty(py);
    resource_list.append(root.getattr("struct")?.call_method0("dump_dict")?)?;
    let entries: Vec<PyObject> = root.getattr("entries")?.extract()?;
    for res_type_obj in entries {
        let res_type = res_type_obj.bind(py);
        let type_dict = PyDict::new(py);
        let name = res_type.getattr("name")?;
        if !name.is_none() {
            type_dict.set_item("Name", name)?;
        } else {
            let id: u64 = struct_field_u64(res_type, "Id")?;
            type_dict.set_item("Id", (id, resource_type_name(id)))?;
        }
        merge_dict(py, &type_dict, &struct_dump_dict(res_type)?)?;
        resource_list.append(type_dict)?;
        if has_attr(res_type, "directory") {
            let directory = res_type.getattr("directory")?;
            let directory_list = PyList::empty(py);
            directory_list.append(directory.getattr("struct")?.call_method0("dump_dict")?)?;
            resource_list.append(&directory_list)?;
            let id_entries: Vec<PyObject> = directory.getattr("entries")?.extract()?;
            for resource_id_obj in id_entries {
                let resource_id = resource_id_obj.bind(py);
                let id_dict = PyDict::new(py);
                let name = resource_id.getattr("name")?;
                if !name.is_none() {
                    id_dict.set_item("Name", name)?;
                } else {
                    let id: u64 = struct_field_u64(resource_id, "Id")?;
                    id_dict.set_item("Id", id)?;
                }
                merge_dict(py, &id_dict, &struct_dump_dict(resource_id)?)?;
                directory_list.append(id_dict)?;
                if has_attr(resource_id, "directory") {
                    let lang_directory = resource_id.getattr("directory")?;
                    let lang_list = PyList::empty(py);
                    lang_list.append(
                        lang_directory
                            .getattr("struct")?
                            .call_method0("dump_dict")?,
                    )?;
                    directory_list.append(&lang_list)?;
                    let lang_entries: Vec<PyObject> =
                        lang_directory.getattr("entries")?.extract()?;
                    for resource_lang_obj in lang_entries {
                        let resource_lang = resource_lang_obj.bind(py);
                        if has_attr(resource_lang, "data") {
                            let data = resource_lang.getattr("data")?;
                            let lang: u64 = data.getattr("lang")?.extract()?;
                            let sublang: u64 = data.getattr("sublang")?.extract()?;
                            let lang_dict = PyDict::new(py);
                            lang_dict.set_item("LANG", lang)?;
                            lang_dict.set_item("SUBLANG", sublang)?;
                            lang_dict.set_item("LANG_NAME", lang_name(lang))?;
                            lang_dict.set_item(
                                "SUBLANG_NAME",
                                sublang_name_for_lang(lang, sublang),
                            )?;
                            merge_dict(py, &lang_dict, &struct_dump_dict(resource_lang)?)?;
                            merge_dict(py, &lang_dict, &struct_dump_dict(&data)?)?;
                            lang_list.append(lang_dict)?;
                        }
                    }
                    if let Ok(strings) = lang_directory.getattr("strings") {
                        if !strings.is_none() && strings.is_truthy()? {
                            let strings_dict: Bound<'_, PyDict> = strings.extract()?;
                            for (_, text) in strings_dict.iter() {
                                lang_list.append(text)?;
                            }
                        }
                    }
                }
            }
        }
    }
    dict.set_item("Resource directory", resource_list)?;
    Ok(())
}

pub fn dump_version_info_dict(
    pe: &PE,
    py: Python<'_>,
    dict: &Bound<'_, PyDict>,
) -> PyResult<()> {
    let Some(vs_list) = extra_get(pe, py, "VS_VERSIONINFO") else {
        return Ok(());
    };
    let vs_list = vs_list.bind(py);
    let fixed = extra_get(pe, py, "VS_FIXEDFILEINFO");
    let file_info = extra_get(pe, py, "FileInfo");
    let version_list = PyList::empty(py);
    for (idx, vinfo_obj) in vs_list.try_iter()?.enumerate() {
        let vinfo = vinfo_obj?;
        let version_info = PyList::empty(py);
        version_info.append(vinfo.call_method0("dump_dict")?)?;
        if let Some(fixed) = &fixed {
            let fixed_list = fixed.bind(py);
            if fixed_list.len()? > idx {
                version_info.append(
                    fixed_list
                        .get_item(idx)?
                        .call_method0("dump_dict")?,
                )?;
            }
        }
        if let Some(file_info) = &file_info {
            let groups = file_info.bind(py);
            if groups.len()? > idx {
                let file_info_list = PyList::empty(py);
                version_info.append(file_info_list.clone())?;
                let group = groups.get_item(idx)?;
                for entry_obj in group.try_iter()? {
                    let entry = entry_obj?;
                    file_info_list.append(entry.call_method0("dump_dict")?)?;
                    if has_attr(&entry, "StringTable") {
                        let stringtable_dict = PyDict::new(py);
                        for st_obj in entry.getattr("StringTable")?.try_iter()? {
                            let st = st_obj?;
                            file_info_list.append(st.call_method0("dump_dict")?)?;
                            stringtable_dict.set_item("LangID", st.getattr("LangID")?)?;
                            let entries_dict: Bound<'_, PyDict> =
                                st.getattr("entries")?.extract()?;
                            for (key, value) in entries_dict.iter() {
                                stringtable_dict.set_item(key, value)?;
                            }
                        }
                        file_info_list.append(stringtable_dict)?;
                    } else if has_attr(&entry, "Var") {
                        for var_obj in entry.getattr("Var")?.try_iter()? {
                            let var = var_obj?;
                            if has_attr(&var, "entry") {
                                file_info_list.append(var.call_method0("dump_dict")?)?;
                                let var_dict = PyDict::new(py);
                                let entry_dict: Bound<'_, PyDict> =
                                    var.getattr("entry")?.extract()?;
                                if let Some((key, value)) = entry_dict.iter().next() {
                                    var_dict.set_item(key, value)?;
                                }
                                file_info_list.append(var_dict)?;
                            }
                        }
                    }
                }
            }
        }
        version_list.append(version_info)?;
    }
    dict.set_item("Version Information", version_list)?;
    Ok(())
}

impl PE {
    pub fn parse_resources_directory_dispatch_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Py<ResourceDirData>>> {
        parse_resources_directory_inner(self, None, py, rva, size as i64, rva, 0, vec![rva])
    }
}
