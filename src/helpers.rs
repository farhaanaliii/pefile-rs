use pyo3::basic::CompareOp;
use pyo3::exceptions::{
    PyKeyError, PyNotImplementedError, PyTypeError, PyUnicodeDecodeError, PyValueError,
};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyDict, PyList, PySlice, PyString, PyTuple};

use crate::constants::{LANG_PAIRS, SUBLANG_PAIRS};

const ALLOWED_FILENAME: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~+,.;=[]:";
const ALLOWED_FUNCTION_NAME: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const FUNCTION_NAME_EXTRA: &[u8] = b"$%&().:<>?@[]_";
const FUNCTION_NAME_EXTRA_RELAXED: &[u8] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

pub(crate) fn extract_bytes(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = obj.downcast::<PyBytes>() {
        return Ok(bytes.as_bytes().to_vec());
    }

    if let Ok(bytearray) = obj.downcast::<PyByteArray>() {
        return Ok(bytearray.to_vec());
    }

    obj.extract::<Vec<u8>>()
}

fn struct_sizeof(t: &str) -> PyResult<i64> {
    match t {
        "x" | "c" | "b" | "B" | "s" => Ok(1),
        "h" | "H" => Ok(2),
        "i" | "I" | "l" | "L" | "f" => Ok(4),
        "q" | "Q" | "d" => Ok(8),
        _ => Err(PyKeyError::new_err(t.to_string())),
    }
}

// The original decorates several helpers with functools.lru_cache, which
// hashes the arguments before the body runs. An unhashable argument
// therefore fails with TypeError even though the body would accept it.
fn require_hashable(py: Python, args: &[Bound<PyAny>]) -> PyResult<()> {
    let owned: Vec<Py<PyAny>> = args.iter().map(|a| a.clone().unbind()).collect();
    let key = PyTuple::new(py, owned)?;
    py.import("builtins")?.getattr("hash")?.call1((key,))?;

    Ok(())
}

fn is_str_bytes_or_bytearray(py: Python, obj: &Bound<PyAny>) -> PyResult<bool> {
    Ok(obj.is_instance(&py.get_type::<PyString>())?
        || obj.is_instance(&py.get_type::<PyBytes>())?
        || obj.is_instance(&py.get_type::<PyByteArray>())?)
}

fn all_chars_in_allowed(py: Python, s: &Bound<PyAny>, allowed: &[u8]) -> PyResult<bool> {
    let allowed_obj = PyBytes::new(py, allowed);
    let set = py.import("builtins")?.getattr("set")?.call1((s,))?;

    for c in set.try_iter()? {
        let c = c?;

        if !allowed_obj
            .call_method1("__contains__", (&c,))?
            .is_truthy()?
        {
            return Ok(false);
        }
    }

    Ok(true)
}

pub fn register_helpers(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(lru_cache_copy, module)?)?;
    module.add_function(wrap_pyfunction!(cache_adjust_section_alignment, module)?)?;
    module.add_function(wrap_pyfunction!(count_zeroes, module)?)?;
    module.add_function(wrap_pyfunction!(two_way_dict, module)?)?;
    module.add_function(wrap_pyfunction!(get_sublang_name_for_lang, module)?)?;
    module.add_function(wrap_pyfunction!(parse_strings, module)?)?;
    module.add_function(wrap_pyfunction!(retrieve_flags, module)?)?;
    module.add_function(wrap_pyfunction!(set_flags, module)?)?;
    module.add_function(wrap_pyfunction!(power_of_two, module)?)?;
    module.add_function(wrap_pyfunction!(sizeof_type, module)?)?;
    module.add_function(wrap_pyfunction!(set_format, module)?)?;
    module.add_function(wrap_pyfunction!(set_bitfields_format, module)?)?;
    module.add_function(wrap_pyfunction!(human_readable_size, module)?)?;
    module.add_function(wrap_pyfunction!(is_valid_dos_filename, module)?)?;
    module.add_function(wrap_pyfunction!(is_valid_function_name, module)?)?;
    module.add_function(wrap_pyfunction!(pefile_main, module)?)?;

    Ok(())
}

#[pyclass]
struct LruCacheCopyFactory {
    maxsize: Py<PyAny>,
    typed: bool,
}

#[pymethods]
impl LruCacheCopyFactory {
    fn __call__(&self, py: Python, f: Py<PyAny>) -> PyResult<Py<CachedFunction>> {
        let functools = py.import("functools")?;
        let cached = functools
            .getattr("lru_cache")?
            .call1((self.maxsize.bind(py), self.typed))?
            .call1((f.clone_ref(py),))?;
        let bound = Bound::new(
            py,
            CachedFunction {
                cached: cached.unbind(),
            },
        )?;
        let f_bound = f.into_bound(py);
        bound.setattr("__wrapped__", &f_bound)?;

        if let Ok(name) = f_bound.getattr("__name__") {
            bound.setattr("__name__", name)?;
        }

        if let Ok(doc) = f_bound.getattr("__doc__") {
            bound.setattr("__doc__", doc)?;
        }

        if let Ok(module) = f_bound.getattr("__module__") {
            bound.setattr("__module__", module)?;
        }

        if let Ok(qualname) = f_bound.getattr("__qualname__") {
            bound.setattr("__qualname__", qualname)?;
        }

        if let Ok(dict) = f_bound.getattr("__dict__") {
            bound.getattr("__dict__")?.call_method1("update", (dict,))?;
        }

        Ok(bound.unbind())
    }
}

#[pyclass(dict)]
struct CachedFunction {
    cached: Py<PyAny>,
}

#[pymethods]
impl CachedFunction {
    #[pyo3(signature = (*args, **kwargs))]
    fn __call__(
        &self,
        py: Python,
        args: &Bound<PyTuple>,
        kwargs: Option<&Bound<PyDict>>,
    ) -> PyResult<Py<PyAny>> {
        let result = self.cached.call(py, args, kwargs)?;
        let copy = py.import("copy")?;

        Ok(copy.getattr("copy")?.call1((result,))?.unbind())
    }
}

#[pyfunction]
#[pyo3(signature = (maxsize=None, typed=false))]
fn lru_cache_copy(
    py: Python,
    maxsize: Option<Py<PyAny>>,
    typed: bool,
) -> PyResult<LruCacheCopyFactory> {
    let maxsize = match maxsize {
        Some(m) => m,
        None => 128i32.into_pyobject(py)?.into_any().unbind(),
    };

    Ok(LruCacheCopyFactory { maxsize, typed })
}

#[pyfunction]
#[pyo3(name = "cache_adjust_SectionAlignment")]
fn cache_adjust_section_alignment(
    py: Python,
    val: Py<PyAny>,
    section_alignment: Py<PyAny>,
    file_alignment: Py<PyAny>,
) -> PyResult<Py<PyAny>> {
    let val = val.into_bound(py);
    let mut section_alignment = section_alignment.into_bound(py);
    let file_alignment = file_alignment.into_bound(py);
    require_hashable(
        py,
        &[
            val.clone(),
            section_alignment.clone(),
            file_alignment.clone(),
        ],
    )?;
    let threshold = 0x1000i32.into_pyobject(py)?;

    if section_alignment
        .rich_compare(&threshold, CompareOp::Lt)?
        .is_truthy()?
    {
        section_alignment = file_alignment;
    }

    if section_alignment.is_truthy()? {
        let remainder = val.rem(&section_alignment)?;

        if remainder.is_truthy()? {
            let quotient = val.floor_div(&section_alignment)?;

            return Ok(quotient.mul(&section_alignment)?.unbind());
        }
    }

    Ok(val.unbind())
}

#[pyfunction]
fn count_zeroes(py: Python, data: Py<PyAny>) -> PyResult<Py<PyAny>> {
    Ok(data
        .into_bound(py)
        .call_method1("count", (0i32.into_pyobject(py)?,))?
        .unbind())
}

#[pyfunction]
fn two_way_dict(py: Python, pairs: Py<PyAny>) -> PyResult<Py<PyAny>> {
    let pairs = pairs.into_bound(py);
    let mut reversed: Vec<(Py<PyAny>, Py<PyAny>)> = Vec::new();

    for item in pairs.try_iter()? {
        let item = item?;
        reversed.push((item.get_item(1)?.unbind(), item.get_item(0)?.unbind()));
    }

    // The original builds dict([...] + pairs), and a list only
    // concatenates with another list.
    if !pairs.is_instance(&py.get_type::<PyList>())? {
        let type_name: String = pairs.get_type().getattr("__name__")?.extract()?;
        return Err(PyTypeError::new_err(format!(
            "can only concatenate list (not \"{type_name}\") to list"
        )));
    }

    let dict = PyDict::new(py);

    for (key, value) in &reversed {
        dict.set_item(key, value)?;
    }

    for item in pairs.try_iter()? {
        let item = item?;
        dict.set_item(item.get_item(0)?, item.get_item(1)?)?;
    }

    Ok(dict.into_any().unbind())
}

#[pyfunction]
fn power_of_two(py: Python, val: Py<PyAny>) -> PyResult<Py<PyAny>> {
    let val = val.into_bound(py);
    let zero = 0i32.into_pyobject(py)?;

    if !val.ne(&zero)? {
        return Ok(PyBool::new(py, false).as_any().to_owned().unbind());
    }

    let one = 1i32.into_pyobject(py)?;
    let decremented = val.sub(&one)?;
    let masked = val.bitand(&decremented)?;
    let is_zero = masked.rich_compare(&zero, CompareOp::Eq)?.is_truthy()?;

    Ok(PyBool::new(py, is_zero).as_any().to_owned().unbind())
}

fn sizeof_type_impl<'py>(py: Python<'py>, t: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let first = t.get_item(0)?;
    let digits = PyString::new(py, "0123456789");

    if digits
        .call_method1("__contains__", (&first,))?
        .is_truthy()?
    {
        let mut digit_chars = String::new();
        let mut rest = String::new();

        for ch in t.try_iter()? {
            let ch = ch?;
            let s: String = ch.extract()?;

            if digits.call_method1("__contains__", (&ch,))?.is_truthy()? {
                digit_chars.push_str(&s);
            } else {
                rest.push_str(&s);
            }
        }

        let count = py
            .import("builtins")?
            .getattr("int")?
            .call1((digit_chars,))?;
        let size = struct_sizeof(&rest)?.into_pyobject(py)?;

        return count.mul(&size);
    }

    let full: String = t.extract()?;
    let size = struct_sizeof(&full)?.into_pyobject(py)?;

    Ok(size.into_any())
}

#[pyfunction]
fn sizeof_type(py: Python, t: Py<PyAny>) -> PyResult<Py<PyAny>> {
    let t = t.into_bound(py);
    require_hashable(py, std::slice::from_ref(&t))?;

    Ok(sizeof_type_impl(py, &t)?.unbind())
}

fn set_format_impl<'py>(
    py: Python<'py>,
    format: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyTuple>> {
    require_hashable(py, std::slice::from_ref(format))?;
    let mut format_str = String::from("<");
    let mut elms: Vec<Py<PyAny>> = Vec::new();
    let offsets = PyDict::new(py);
    let mut keys: Vec<Py<PyAny>> = Vec::new();
    let mut offset = 0i32.into_pyobject(py)?.into_any();
    let comma = PyString::new(py, ",");

    for elm in format.try_iter()? {
        let elm = elm?;

        if !elm.call_method1("__contains__", (&comma,))?.is_truthy()? {
            continue;
        }

        let parts: Vec<Py<PyAny>> = elm.call_method("split", (",", 1), None)?.extract()?;
        let elm_type: String = parts[0].extract(py)?;
        let elm_name: String = parts[1].extract(py)?;
        format_str.push_str(&elm_type);
        elms.push(py.None());

        let mut names: Vec<Py<PyAny>> = Vec::new();

        for name in elm_name.split(',') {
            // The original checks `elm_name in __keys__` here, but __keys__
            // is a list of lists, so a string can never be a member and the
            // rename branch is dead. Names are kept exactly as written.
            names.push(PyString::new(py, name).into_any().unbind());
            offsets.set_item(name, &offset)?;
        }

        let elm_type_obj = PyString::new(py, &elm_type).into_any();
        let size = sizeof_type_impl(py, &elm_type_obj)?;
        offset = offset.add(&size)?;
        keys.push(PyList::new(py, names)?.into_any().unbind());
    }

    let format_length = offset.clone();
    let result: Vec<Py<PyAny>> = vec![
        PyString::new(py, &format_str).into_any().unbind(),
        PyList::new(py, elms)?.into_any().unbind(),
        offsets.into_any().unbind(),
        PyList::new(py, keys)?.into_any().unbind(),
        format_length.into_any().unbind(),
    ];

    PyTuple::new(py, result)
}

#[pyfunction]
fn set_format(py: Python, format: Py<PyAny>) -> PyResult<Py<PyAny>> {
    Ok(set_format_impl(py, &format.into_bound(py))?
        .into_any()
        .unbind())
}

struct BitfieldAccumulator {
    name: String,
    typ: Option<String>,
    bits_left: Py<PyAny>,
    subfields: Vec<(String, Py<PyAny>)>,
}

type CompFields = Vec<(usize, String, Vec<(String, Py<PyAny>)>)>;

fn bitfields_wrap_up(
    py: Python,
    old_fmt: &mut Vec<Py<PyAny>>,
    comp_fields: &mut CompFields,
    acc: &mut BitfieldAccumulator,
) -> PyResult<()> {
    let Some(typ) = acc.typ.take() else {
        return Ok(());
    };
    let name = std::mem::replace(&mut acc.name, "~".to_string());
    let subfields = std::mem::take(&mut acc.subfields);
    old_fmt.push(
        PyString::new(py, &format!("{typ},{name}"))
            .into_any()
            .unbind(),
    );
    comp_fields.push((old_fmt.len() - 1, typ, subfields));

    Ok(())
}

#[pyfunction]
fn set_bitfields_format(py: Python, format: Py<PyAny>) -> PyResult<Py<PyAny>> {
    let format = format.into_bound(py);
    require_hashable(py, std::slice::from_ref(&format))?;
    let fields = format.get_item(1)?;
    let mut old_fmt: Vec<Py<PyAny>> = Vec::new();
    let mut comp_fields: CompFields = Vec::new();
    let mut acc = BitfieldAccumulator {
        name: "~".to_string(),
        typ: None,
        bits_left: 0i32.into_pyobject(py)?.into_any().unbind(),
        subfields: Vec::new(),
    };
    let colon = PyString::new(py, ":");

    for elm in fields.try_iter()? {
        let elm = elm?;

        if !elm.call_method1("__contains__", (&colon,))?.is_truthy()? {
            bitfields_wrap_up(py, &mut old_fmt, &mut comp_fields, &mut acc)?;
            old_fmt.push(elm.unbind());
            continue;
        }

        let parts: Vec<Py<PyAny>> = elm.call_method("split", (",", 1), None)?.extract()?;

        if parts.len() != 2 {
            return Err(PyValueError::new_err(format!(
                "not enough values to unpack (expected 2, got {})",
                parts.len()
            )));
        }

        let elm_type: String = parts[0].extract(py)?;
        let elm_name: String = parts[1].extract(py)?;

        if elm_name.contains(',') {
            return Err(PyNotImplementedError::new_err(
                "Structures with bitfields do not support unions yet",
            ));
        }

        let type_parts: Vec<Py<PyAny>> = PyString::new(py, &elm_type)
            .call_method("split", (":", 1), None)?
            .extract()?;

        if type_parts.len() != 2 {
            return Err(PyValueError::new_err(format!(
                "not enough values to unpack (expected 2, got {})",
                type_parts.len()
            )));
        }

        let base_type: String = type_parts[0].extract(py)?;
        let bits_str: String = type_parts[1].extract(py)?;
        let elm_bits = py.import("builtins")?.getattr("int")?.call1((bits_str,))?;
        let mut start_new = acc.typ.as_ref() != Some(&base_type);

        if !start_new {
            start_new = elm_bits
                .rich_compare(&acc.bits_left, CompareOp::Gt)?
                .is_truthy()?;
        }

        if start_new {
            bitfields_wrap_up(py, &mut old_fmt, &mut comp_fields, &mut acc)?;
            let size = struct_sizeof(&base_type)?;
            acc.bits_left = (size * 8).into_pyobject(py)?.into_any().unbind();
            acc.typ = Some(base_type);
        }

        acc.name.push_str(&elm_name);
        acc.bits_left = acc.bits_left.bind(py).sub(&elm_bits)?.unbind();
        acc.subfields.push((elm_name, elm_bits.unbind()));
    }

    bitfields_wrap_up(py, &mut old_fmt, &mut comp_fields, &mut acc)?;

    let old_tuple = PyTuple::new(py, old_fmt)?;
    let parsed = set_format_impl(py, &old_tuple.into_any())?;
    let format_str = parsed.get_item(0)?;
    let field_offsets = parsed.get_item(2)?.downcast_into::<PyDict>()?;
    let keys = parsed.get_item(3)?;
    let format_length = parsed.get_item(4)?;
    let mut extended_keys: Vec<Py<PyAny>> = Vec::new();

    for (idx, val) in keys.try_iter()?.enumerate() {
        let val = val?;

        match comp_fields.iter().find(|(i, _, _)| *i == idx) {
            Some((_, _, subfields)) => {
                for (name, _) in subfields {
                    let name_list = PyList::new(py, [PyString::new(py, name).into_any().unbind()])?;
                    extended_keys.push(name_list.into_any().unbind());
                    let compound = val.get_item(0)?;
                    let offset = field_offsets
                        .get_item(&compound)?
                        .ok_or_else(|| PyKeyError::new_err(compound.to_string()))?;
                    field_offsets.set_item(name, offset)?;
                }
            }
            None => extended_keys.push(val.unbind()),
        }
    }

    let comp_dict = PyDict::new(py);

    for (idx, typ, subfields) in &comp_fields {
        let subs: Vec<Py<PyAny>> = subfields
            .iter()
            .map(|(name, bits)| {
                PyTuple::new(
                    py,
                    [
                        PyString::new(py, name).into_any().unbind(),
                        bits.clone_ref(py),
                    ],
                )
                .map(|t| t.into_any().unbind())
            })
            .collect::<PyResult<Vec<Py<PyAny>>>>()?;
        let sub_list = PyList::new(py, subs)?;
        let value = PyTuple::new(
            py,
            [
                PyString::new(py, typ).into_any().unbind(),
                sub_list.into_any().unbind(),
            ],
        )?;
        comp_dict.set_item(idx, value)?;
    }

    let result: Vec<Py<PyAny>> = vec![
        format_str.unbind(),
        format_length.unbind(),
        field_offsets.into_any().unbind(),
        keys.unbind(),
        PyList::new(py, extended_keys)?.into_any().unbind(),
        comp_dict.into_any().unbind(),
    ];

    Ok(PyTuple::new(py, result)?.into_any().unbind())
}

#[pyfunction]
fn parse_strings(
    py: Python,
    data: Py<PyAny>,
    counter: Py<PyAny>,
    strings: Py<PyAny>,
) -> PyResult<()> {
    let data = data.into_bound(py);
    let strings = strings.into_bound(py);
    let struct_mod = py.import("struct")?;
    let mut counter = counter.into_bound(py);
    let mut i: usize = 0;
    let mut error_count = 0;

    while i < data.len()? {
        let slice = data.get_item(PySlice::new(py, i as isize, (i + 2) as isize, 1))?;

        if slice.len()? < 2 {
            break;
        }

        let unpacked = struct_mod.call_method1("unpack", ("<h", &slice))?;
        let len_: i64 = unpacked.get_item(0)?.extract()?;
        i += 2;

        let byte_len = len_ * 2;

        if byte_len > 0 && (byte_len as usize) <= data.len()? {
            let chunk = data.get_item(PySlice::new(
                py,
                i as isize,
                (i + byte_len as usize) as isize,
                1,
            ))?;

            match chunk.call_method1("decode", ("utf-16le",)) {
                Ok(s) => {
                    strings.set_item(&counter, s)?;
                }
                Err(e) if e.is_instance_of::<PyUnicodeDecodeError>(py) => {
                    error_count += 1;
                }
                Err(e) => return Err(e),
            }

            if error_count >= 3 {
                break;
            }

            i += byte_len as usize;
        }

        counter = counter.add(&1i32.into_pyobject(py)?)?;
    }

    Ok(())
}

#[pyfunction]
fn retrieve_flags(py: Python, flag_dict: Py<PyAny>, flag_filter: Py<PyAny>) -> PyResult<Py<PyAny>> {
    let flag_filter = flag_filter.into_bound(py);
    let items = flag_dict.into_bound(py).call_method0("items")?;
    let mut out: Vec<Py<PyAny>> = Vec::new();

    for item in items.try_iter()? {
        let item = item?;
        let flag = item.get_item(0)?;
        let value = item.get_item(1)?;
        let is_str = flag.is_instance(&py.get_type::<PyString>())?;
        let is_bytes = flag.is_instance(&py.get_type::<PyBytes>())?;

        if (is_str || is_bytes)
            && flag
                .call_method1("startswith", (&flag_filter,))?
                .is_truthy()?
        {
            out.push(
                PyTuple::new(py, [flag.unbind(), value.unbind()])?
                    .into_any()
                    .unbind(),
            );
        }
    }

    Ok(PyList::new(py, out)?.into_any().unbind())
}

#[pyfunction]
fn set_flags(py: Python, obj: Py<PyAny>, flag_field: Py<PyAny>, flags: Py<PyAny>) -> PyResult<()> {
    let obj = obj.into_bound(py);
    let flag_field = flag_field.into_bound(py);

    for item in flags.into_bound(py).try_iter()? {
        let item = item?;
        let flag = item.get_item(0)?;
        let value = item.get_item(1)?;
        let hit = value.bitand(&flag_field)?.is_truthy()?;
        obj.getattr("__dict__")?
            .set_item(flag, hit.into_pyobject(py)?)?;
    }

    Ok(())
}

static LANG_DICTS: PyOnceLock<(Py<PyDict>, Py<PyDict>)> = PyOnceLock::new();

fn lang_dicts(py: Python<'_>) -> PyResult<&(Py<PyDict>, Py<PyDict>)> {
    LANG_DICTS.get_or_try_init(py, || {
        let lang = PyDict::new(py);

        for (name, value) in LANG_PAIRS {
            lang.set_item(value, name)?;
        }

        for (name, value) in LANG_PAIRS {
            lang.set_item(name, value)?;
        }

        let sublang = PyDict::new(py);

        for (name, value) in SUBLANG_PAIRS {
            sublang.set_item(name, value)?;
        }

        for (name, value) in SUBLANG_PAIRS {
            match sublang.get_item(value)? {
                Some(list) => {
                    list.call_method1("append", (name,))?;
                }
                None => {
                    let list = PyList::new(py, [PyString::new(py, name)])?;
                    sublang.set_item(value, list)?;
                }
            }
        }

        Ok((lang.unbind(), sublang.unbind()))
    })
}

#[pyfunction]
fn get_sublang_name_for_lang(
    py: Python,
    lang_value: Py<PyAny>,
    sublang_value: Py<PyAny>,
) -> PyResult<Py<PyAny>> {
    let (lang, sublang) = lang_dicts(py)?;
    let lang = lang.bind(py);
    let sublang = sublang.bind(py);
    let lang_name = lang.call_method1("get", (&lang_value, "*unknown*"))?;
    let candidates = sublang.call_method1("get", (&sublang_value, PyList::empty(py)))?;

    for name in candidates.try_iter()? {
        let name = name?;

        if name
            .call_method1("__contains__", (&lang_name,))?
            .is_truthy()?
        {
            return Ok(name.unbind());
        }
    }

    let fallback =
        sublang.call_method1("get", (&sublang_value, PyList::new(py, ["*unknown*"])?))?;

    Ok(fallback.get_item(0)?.unbind())
}

#[pyfunction]
fn human_readable_size(py: Python, value: Py<PyAny>) -> PyResult<String> {
    let value = value.into_bound(py);
    let zero = 0i32.into_pyobject(py)?;

    if value.rich_compare(&zero, CompareOp::Eq)?.is_truthy()? {
        return Ok("0B".to_string());
    }

    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", "ZiB", "YiB"];
    let bit_length = value.call_method0("bit_length")?;
    let tmp = bit_length.sub(&1i32.into_pyobject(py)?)?;
    let tmp = tmp.floor_div(&10i32.into_pyobject(py)?)?;
    let max_i = 8i32.into_pyobject(py)?.into_any();
    let i_obj = if tmp.rich_compare(&max_i, CompareOp::Gt)?.is_truthy()? {
        max_i
    } else {
        tmp
    };
    let i: i64 = i_obj.extract()?;

    if i < 0 {
        return Err(PyValueError::new_err("negative shift count"));
    }

    let shift = (10 * i).into_pyobject(py)?;
    let denom = 1i32.into_pyobject(py)?.lshift(&shift)?;
    let display = value.div(&denom)?;
    let (precision, display_value): (usize, f64) =
        if display.call_method0("is_integer")?.is_truthy()? {
            (0, display.extract()?)
        } else {
            // The original floors value * 10 and divides by 10 without
            // scaling by the unit, so e.g. 1500 bytes reads "1500.0KiB".
            // That quirk is reproduced exactly.
            let math = py.import("math")?;
            let scaled = value.mul(&10i32.into_pyobject(py)?)?;
            let floored = math.getattr("floor")?.call1((scaled,))?;
            let scaled_back = floored.div(&10i32.into_pyobject(py)?)?;
            (1, scaled_back.extract()?)
        };

    Ok(format!(
        "{:.prec$}{}",
        display_value,
        units[i as usize],
        prec = precision
    ))
}

#[pyfunction]
fn is_valid_dos_filename(py: Python, s: Py<PyAny>) -> PyResult<bool> {
    let s = s.into_bound(py);

    if s.is_none() || !is_str_bytes_or_bytearray(py, &s)? {
        return Ok(false);
    }

    let mut allowed = ALLOWED_FILENAME.to_vec();
    allowed.extend_from_slice(b"\\/");

    all_chars_in_allowed(py, &s, &allowed)
}

#[pyfunction]
#[pyo3(signature = (s, relax_allowed_characters=false))]
fn is_valid_function_name(
    py: Python,
    s: Py<PyAny>,
    relax_allowed_characters: bool,
) -> PyResult<bool> {
    let s = s.into_bound(py);
    let relax_obj = PyBool::new(py, relax_allowed_characters)
        .as_any()
        .to_owned();
    require_hashable(py, &[s.clone(), relax_obj])?;

    if s.is_none() || !is_str_bytes_or_bytearray(py, &s)? {
        return Ok(false);
    }

    let mut allowed = ALLOWED_FUNCTION_NAME.to_vec();
    allowed.extend_from_slice(if relax_allowed_characters {
        FUNCTION_NAME_EXTRA_RELAXED
    } else {
        FUNCTION_NAME_EXTRA
    });

    all_chars_in_allowed(py, &s, &allowed)
}

#[pyfunction]
#[pyo3(name = "main")]
fn pefile_main(py: Python) -> PyResult<()> {
    let sys = py.import("sys")?;
    let builtins = py.import("builtins")?;
    let argv: Vec<Py<PyAny>> = sys.getattr("argv")?.extract()?;

    if argv.len() < 2 {
        let kwargs = PyDict::new(py);
        kwargs.set_item("sep", "\n")?;
        builtins.getattr("print")?.call(
            ("pefile.py <filename>", "pefile.py exports <filename>"),
            Some(&kwargs),
        )?;

        return Ok(());
    }

    let is_exports = argv[1]
        .bind(py)
        .rich_compare("exports", CompareOp::Eq)?
        .is_truthy()?;

    if is_exports {
        if argv.len() < 3 {
            sys.getattr("exit")?
                .call1(("error: <filename> required",))?;
        }

        let pe_class = py.import("pefile_rs")?.getattr("PE")?;
        let pe = pe_class.call1((argv[2].clone_ref(py),))?;
        let symbols = pe.getattr("DIRECTORY_ENTRY_EXPORT")?.getattr("symbols")?;
        let image_base = pe.getattr("OPTIONAL_HEADER")?.getattr("ImageBase")?;

        for exp in symbols.try_iter()? {
            let exp = exp?;
            let address = exp.getattr("address")?;
            let sum = image_base.call_method1("__add__", (&address,))?;
            let hexed = builtins.getattr("hex")?.call1((sum,))?;
            builtins.getattr("print")?.call1((
                hexed,
                exp.getattr("name")?,
                exp.getattr("ordinal")?,
            ))?;
        }

        return Ok(());
    }

    let pe_class = py.import("pefile_rs")?.getattr("PE")?;
    let pe = pe_class.call1((argv[1].clone_ref(py),))?;
    let info = pe.call_method0("dump_info")?;
    builtins.getattr("print")?.call1((info,))?;

    Ok(())
}
