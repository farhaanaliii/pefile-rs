use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use digest::Digest as _;
use pyo3::exceptions::{PyAttributeError, PyKeyError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList};

use crate::constants::SECTION_CHARACTERISTICS_PAIRS;
use crate::errors::pe_format_error;
use crate::helpers::extract_bytes;

#[derive(Clone, Copy, PartialEq)]
pub enum SlotKind {
    Unsigned,
    Signed,
    Float,
    Bytes,
    Pad,
}

#[derive(Clone, Copy)]
pub struct SlotInfo {
    pub code: char,
    pub count: usize,
    pub size: usize,
    pub kind: SlotKind,
}

pub struct StructureState {
    pub name: String,
    pub parsed: Arc<ParsedFormat>,
    pub field_offsets_extra: HashMap<String, usize>,
    pub file_offset: Option<u64>,
    pub all_zeroes: bool,
    pub values: HashMap<String, PyObject>,
    pub unpacked: Vec<PyObject>,
    pub compound: Arc<HashMap<usize, (char, Vec<(String, u32)>)>>,
    pub keys_ext: Option<Arc<Vec<Vec<String>>>>,
}

impl StructureState {
    pub fn new_empty(name: String) -> Self {
        Self {
            name,
            parsed: Arc::new(ParsedFormat {
                format_str: "<".to_string(),
                field_offsets: HashMap::new(),
                keys: Vec::new(),
                slots: Vec::new(),
                format_length: 0,
            }),
            field_offsets_extra: HashMap::new(),
            file_offset: None,
            all_zeroes: false,
            values: HashMap::new(),
            unpacked: Vec::new(),
            compound: Arc::new(HashMap::new()),
            keys_ext: None,
        }
    }

    pub fn format_length(&self) -> usize {
        self.parsed.format_length
    }

    pub fn field_offset(&self, name: &str) -> Option<usize> {
        self.field_offsets_extra
            .get(name)
            .copied()
            .or_else(|| self.parsed.field_offsets.get(name).copied())
    }
}

pub struct PeState {
    pub data: RwLock<Vec<u8>>,
    pub warnings: Mutex<Vec<String>>,
    pub file_alignment_warning: Mutex<bool>,
    pub section_alignment_warning: Mutex<bool>,
    pub file_alignment: RwLock<u32>,
    pub section_alignment: RwLock<u32>,
}

impl PeState {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data: RwLock::new(data),
            warnings: Mutex::new(Vec::new()),
            file_alignment_warning: Mutex::new(false),
            section_alignment_warning: Mutex::new(false),
            file_alignment: RwLock::new(0),
            section_alignment: RwLock::new(0),
        }
    }

    pub fn add_warning(&self, warning: String) {
        self.warnings.lock().unwrap().push(warning);
    }

    pub fn data_len(&self) -> usize {
        self.data.read().unwrap().len()
    }

    pub fn data_clone(&self) -> Vec<u8> {
        self.data.read().unwrap().clone()
    }

    pub fn warnings_clone(&self) -> Vec<String> {
        self.warnings.lock().unwrap().clone()
    }

    pub fn adjust_pointer_to_raw_data(&self, val: u64) -> u64 {
        let file_alignment = *self.file_alignment.read().unwrap() as u64;
        let section_alignment = *self.section_alignment.read().unwrap() as u64;
        if file_alignment >= 0x200 && !power_of_two(file_alignment) {
            let mut warned = self.file_alignment_warning.lock().unwrap();
            if !*warned {
                self.warnings.lock().unwrap().push(format!(
                    "If FileAlignment > 0x200 it should be a power of 2. Value: {file_alignment:#x}"
                ));
                *warned = true;
            }
        }
        if section_alignment < 0x1000 {
            return val;
        }
        val & !0x1FF
    }

    pub fn adjust_section_alignment_with(&self, val: u64, section_alignment: u64, file_alignment: u64) -> u64 {
        if section_alignment < 0x1000 && file_alignment != section_alignment {
            let mut warned = self.section_alignment_warning.lock().unwrap();
            if !*warned {
                self.warnings.lock().unwrap().push(format!(
                    "If SectionAlignment ({section_alignment:#x}) < 0x1000 it should equal FileAlignment ({file_alignment:#x})"
                ));
                *warned = true;
            }
        }
        cache_adjust_section_alignment(val, section_alignment, file_alignment)
    }

    pub fn adjust_section_alignment(&self, val: u64) -> u64 {
        let section_alignment = *self.section_alignment.read().unwrap() as u64;
        let file_alignment = *self.file_alignment.read().unwrap() as u64;
        self.adjust_section_alignment_with(val, section_alignment, file_alignment)
    }
}

pub fn power_of_two(val: u64) -> bool {
    val != 0 && (val & (val - 1)) == 0
}

pub fn cache_adjust_section_alignment(val: u64, section_alignment: u64, file_alignment: u64) -> u64 {
    let mut section_alignment = section_alignment;
    if section_alignment < 0x1000 {
        section_alignment = file_alignment;
    }
    if section_alignment != 0 && val % section_alignment != 0 {
        return (val / section_alignment) * section_alignment;
    }
    val
}

pub fn sizeof_type(t: &str) -> PyResult<usize> {
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    let count = if digits.is_empty() {
        1
    } else {
        digits.parse::<usize>().map_err(|_| {
            PyValueError::new_err(format!("invalid struct format element: {t}"))
        })?
    };
    let code = t[digits.len()..].chars().next().ok_or_else(|| {
        PyValueError::new_err(format!("invalid struct format element: {t}"))
    })?;
    let base = match code {
        'x' | 'c' | 'b' | 'B' | 's' => 1,
        'h' | 'H' => 2,
        'i' | 'I' | 'l' | 'L' | 'f' => 4,
        'q' | 'Q' | 'd' => 8,
        _ => {
            return Err(PyValueError::new_err(format!(
                "unsupported struct format code: {code}"
            )))
        }
    };
    Ok(base * count)
}

pub fn slot_kind(code: char) -> SlotKind {
    match code {
        'b' | 'h' | 'i' | 'l' | 'q' => SlotKind::Signed,
        'f' | 'd' => SlotKind::Float,
        's' | 'c' => SlotKind::Bytes,
        'x' => SlotKind::Pad,
        _ => SlotKind::Unsigned,
    }
}

pub struct ParsedFormat {
    pub format_str: String,
    pub field_offsets: HashMap<String, usize>,
    pub keys: Vec<Vec<String>>,
    pub slots: Vec<SlotInfo>,
    pub format_length: usize,
}

pub fn parse_format(fields: &[String]) -> PyResult<ParsedFormat> {
    let mut format_str = String::from("<");
    let mut field_offsets: HashMap<String, usize> = HashMap::new();
    let mut keys: Vec<Vec<String>> = Vec::new();
    let mut slots: Vec<SlotInfo> = Vec::new();
    let mut offset: usize = 0;
    let mut format_length: usize = 0;
    for elm in fields {
        if !elm.contains(',') {
            continue;
        }
        let (elm_type, elm_name) = elm.split_once(',').unwrap();
        format_str.push_str(elm_type);
        let elm_names: Vec<String> = elm_name.split(',').map(|s| s.to_string()).collect();
        let mut names: Vec<String> = Vec::new();
        for name in elm_names {
            field_offsets.insert(name.clone(), offset);
            names.push(name);
        }
        let size = sizeof_type(elm_type)?;
        let code = elm_type
            .chars()
            .find(|c| !c.is_ascii_digit())
            .unwrap_or('B');
        let digits: String = elm_type.chars().take_while(|c| c.is_ascii_digit()).collect();
        let count = if digits.is_empty() {
            1
        } else {
            digits.parse::<usize>().unwrap()
        };
        slots.push(SlotInfo {
            code,
            count,
            size,
            kind: slot_kind(code),
        });
        offset += size;
        keys.push(names);
    }
    format_length = calcsize(&format_str);
    Ok(ParsedFormat {
        format_str,
        field_offsets,
        keys,
        slots,
        format_length,
    })
}

pub fn parse_format_cached(fields: &[String]) -> PyResult<Arc<ParsedFormat>> {
    static CACHE: OnceLock<RwLock<HashMap<Vec<String>, Arc<ParsedFormat>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(parsed) = cache.read().unwrap().get(fields) {
        return Ok(Arc::clone(parsed));
    }
    let parsed = Arc::new(parse_format(fields)?);
    cache
        .write()
        .unwrap()
        .insert(fields.to_vec(), Arc::clone(&parsed));
    Ok(parsed)
}

pub fn calcsize(format_str: &str) -> usize {
    let mut size = 0usize;
    let mut digits = String::new();
    for ch in format_str.chars() {
        if ch == '<' || ch == '>' || ch == '=' || ch == '!' || ch == '@' {
            continue;
        }
        if ch.is_ascii_digit() {
            digits.push(ch);
            continue;
        }
        let count = if digits.is_empty() {
            1
        } else {
            digits.parse::<usize>().unwrap_or(1)
        };
        digits.clear();
        let base = match ch {
            'x' | 'c' | 'b' | 'B' | 's' => 1,
            'h' | 'H' => 2,
            'i' | 'I' | 'l' | 'L' | 'f' => 4,
            'q' | 'Q' | 'd' => 8,
            _ => 1,
        };
        size += base * count;
    }
    size
}

pub fn parse_bitfields_format(fields: &[String]) -> PyResult<(Arc<ParsedFormat>, Arc<HashMap<usize, (char, Vec<(String, u32)>)>>, Arc<Vec<Vec<String>>>)> {
    let mut old_fmt: Vec<String> = Vec::new();
    let mut comp_fields: HashMap<usize, (char, Vec<(String, u32)>)> = HashMap::new();
    let mut acc_name = String::from("~");
    let mut acc_type: Option<char> = None;
    let mut acc_bits_left: u32 = 0;
    let mut acc_subfields: Vec<(String, u32)> = Vec::new();
    let mut wrap_up = |old_fmt: &mut Vec<String>,
                       comp_fields: &mut HashMap<usize, (char, Vec<(String, u32)>)>,
                       acc_name: &mut String,
                       acc_type: &mut Option<char>,
                       acc_subfields: &mut Vec<(String, u32)>| {
        if acc_type.is_none() {
            return;
        }
        let tp = acc_type.unwrap();
        old_fmt.push(format!("{tp},{acc_name}"));
        comp_fields.insert(old_fmt.len() - 1, (tp, std::mem::take(acc_subfields)));
        *acc_name = "~".to_string();
        *acc_type = None;
    };
    for elm in fields {
        if !elm.contains(':') {
            wrap_up(
                &mut old_fmt,
                &mut comp_fields,
                &mut acc_name,
                &mut acc_type,
                &mut acc_subfields,
            );
            old_fmt.push(elm.clone());
            continue;
        }
        let (elm_type, elm_name) = elm.split_once(',').unwrap();
        if elm_name.contains(',') {
            return Err(PyTypeError::new_err(
                "Structures with bitfields do not support unions yet",
            ));
        }
        let (elm_type, elm_bits) = elm_type.split_once(':').unwrap();
        let elm_bits: u32 = elm_bits.parse().map_err(|_| {
            PyValueError::new_err(format!("invalid bitfield width in: {elm}"))
        })?;
        let tp = elm_type.chars().next().unwrap();
        if acc_type != Some(tp) || elm_bits > acc_bits_left {
            wrap_up(
                &mut old_fmt,
                &mut comp_fields,
                &mut acc_name,
                &mut acc_type,
                &mut acc_subfields,
            );
            acc_bits_left = (sizeof_type(elm_type)? * 8) as u32;
            acc_type = Some(tp);
        }
        acc_name.push_str(elm_name);
        acc_bits_left -= elm_bits;
        acc_subfields.push((elm_name.to_string(), elm_bits));
    }
    wrap_up(
        &mut old_fmt,
        &mut comp_fields,
        &mut acc_name,
        &mut acc_type,
        &mut acc_subfields,
    );
    let parsed = parse_format_cached(&old_fmt)?;
    let mut extended_keys: Vec<Vec<String>> = Vec::new();
    for (idx, val) in parsed.keys.iter().enumerate() {
        if let Some((_, subfields)) = comp_fields.get(&idx) {
            for (name, _) in subfields {
                extended_keys.push(vec![name.clone()]);
            }
        } else {
            extended_keys.push(val.clone());
        }
    }
    Ok((parsed, Arc::new(comp_fields), Arc::new(extended_keys)))
}

pub fn parse_bitfields_cached(
    fields: &[String],
) -> PyResult<(
    Arc<ParsedFormat>,
    Arc<HashMap<usize, (char, Vec<(String, u32)>)>>,
    Arc<Vec<Vec<String>>>,
)> {
    static CACHE: OnceLock<
        RwLock<
            HashMap<
                Vec<String>,
                (
                    Arc<ParsedFormat>,
                    Arc<HashMap<usize, (char, Vec<(String, u32)>)>>,
                    Arc<Vec<Vec<String>>>,
                ),
            >,
        >,
    > = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Some(cached) = cache.read().unwrap().get(fields) {
        return Ok(cached.clone());
    }
    let parsed = parse_bitfields_format(fields)?;
    cache.write().unwrap().insert(fields.to_vec(), parsed.clone());
    Ok(parsed)
}

pub fn state_get_u64(py: Python<'_>, state: &StructureState, name: &str) -> PyResult<u64> {
    let value = state
        .values
        .get(name)
        .ok_or_else(|| PyAttributeError::new_err(name.to_string()))?;
    value.bind(py).extract::<u64>()
}

pub fn state_get_bytes(py: Python<'_>, state: &StructureState, name: &str) -> PyResult<Vec<u8>> {
    let value = state
        .values
        .get(name)
        .ok_or_else(|| PyAttributeError::new_err(name.to_string()))?;
    value.bind(py).extract::<Vec<u8>>()
}

pub fn state_get_bool(py: Python<'_>, state: &StructureState, name: &str) -> PyResult<bool> {
    let value = state
        .values
        .get(name)
        .ok_or_else(|| PyAttributeError::new_err(name.to_string()))?;
    value.bind(py).extract::<bool>()
}

pub fn unpack_slot(py: Python<'_>, slot: &SlotInfo, chunk: &[u8]) -> PyResult<PyObject> {
    match slot.kind {
        SlotKind::Unsigned => {
            let mut buf = [0u8; 8];
            buf[..slot.size].copy_from_slice(&chunk[..slot.size]);
            Ok((u64::from_le_bytes(buf)).into_pyobject(py)?.into_any().unbind())
        }
        SlotKind::Signed => {
            let mut buf = [0u8; 8];
            buf[..slot.size].copy_from_slice(&chunk[..slot.size]);
            let raw = u64::from_le_bytes(buf);
            let value = match slot.size {
                1 => raw as u8 as i8 as i64,
                2 => raw as u16 as i16 as i64,
                4 => raw as u32 as i32 as i64,
                _ => raw as i64,
            };
            Ok(value.into_pyobject(py)?.into_any().unbind())
        }
        SlotKind::Float => {
            let value = if slot.size == 4 {
                f32::from_le_bytes(chunk[..4].try_into().unwrap()) as f64
            } else {
                f64::from_le_bytes(chunk[..8].try_into().unwrap())
            };
            Ok(value.into_pyobject(py)?.into_any().unbind())
        }
        SlotKind::Bytes => Ok(PyObject::from(
            pyo3::types::PyBytes::new(py, &chunk[..slot.size]),
        )),
        SlotKind::Pad => Ok(py.None()),
    }
}

pub fn pack_slot(py: Python<'_>, slot: &SlotInfo, value: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    match slot.kind {
        SlotKind::Unsigned => {
            let raw: u64 = value.extract()?;
            Ok(raw.to_le_bytes()[..slot.size].to_vec())
        }
        SlotKind::Signed => {
            let raw: i64 = value.extract()?;
            Ok(raw.to_le_bytes()[..slot.size].to_vec())
        }
        SlotKind::Float => {
            let raw: f64 = value.extract()?;
            if slot.size == 4 {
                Ok((raw as f32).to_le_bytes().to_vec())
            } else {
                Ok(raw.to_le_bytes().to_vec())
            }
        }
        SlotKind::Bytes => {
            let mut bytes: Vec<u8> = value.extract()?;
            bytes.resize(slot.size, 0);
            bytes.truncate(slot.size);
            Ok(bytes)
        }
        SlotKind::Pad => Ok(vec![0u8; slot.size]),
    }
}

pub fn unpack_state(py: Python<'_>, state: &mut StructureState, data: &[u8]) -> PyResult<()> {
    let data = if data.len() > state.format_length() {
        &data[..state.format_length()]
    } else {
        data
    };
    if data.len() < state.format_length() {
        return Err(pe_format_error(
            "Data length less than expected header length.",
        ));
    }
    if data.iter().all(|b| *b == 0) {
        state.all_zeroes = true;
    }
    let mut offset = 0usize;
    let mut unpacked: Vec<PyObject> = Vec::with_capacity(state.parsed.slots.len());
    for (idx, slot) in state.parsed.slots.iter().enumerate() {
        let chunk = &data[offset..offset + slot.size];
        offset += slot.size;
        let value = unpack_slot(py, slot, chunk)?;
        unpacked.push(value.clone_ref(py));
        if let Some((_, subfields)) = state.compound.get(&idx) {
            let cval: u64 = value.bind(py).extract()?;
            let mut bit_offset = 0u32;
            for (sub_name, bit_count) in subfields {
                let mask = if *bit_count >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bit_count) - 1
                };
                let sub_val = (cval >> bit_offset) & mask;
                state.values.insert(
                    sub_name.clone(),
                    sub_val.into_pyobject(py)?.into_any().unbind(),
                );
                bit_offset += bit_count;
            }
        } else {
            for key in &state.parsed.keys[idx] {
                state.values.insert(key.clone(), value.clone_ref(py));
            }
        }
    }
    state.unpacked = unpacked;
    Ok(())
}

pub fn pack_state(py: Python<'_>, state: &mut StructureState) -> PyResult<Vec<u8>> {
    if !state.compound.is_empty() {
        let compound_keys: Vec<usize> = state.compound.keys().copied().collect();
        for idx in compound_keys {
            let (_, subfields) = state.compound.get(&idx).unwrap().clone();
            let mut acc: u64 = 0;
            let mut bit_offset = 0u32;
            for (sub_name, bit_count) in &subfields {
                let mask = if *bit_count >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bit_count) - 1
                };
                let field_val = state_get_u64(py, state, sub_name)? & mask;
                acc |= field_val << bit_offset;
                bit_offset += bit_count;
            }
            let compound_key = state.parsed.keys[idx][0].clone();
            state.values.insert(
                compound_key,
                acc.into_pyobject(py)?.into_any().unbind(),
            );
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(state.format_length());
    for (idx, slot) in state.parsed.slots.iter().enumerate() {
        let mut new_val: Option<PyObject> = None;
        for key in &state.parsed.keys[idx] {
            let current = state
                .values
                .get(key)
                .ok_or_else(|| PyAttributeError::new_err(key.to_string()))?;
            let changed = match state.unpacked.get(idx) {
                Some(original) => !current.bind(py).eq(original.bind(py))?,
                None => false,
            };
            new_val = Some(current.clone_ref(py));
            if changed {
                break;
            }
        }
        let new_val = new_val.unwrap();
        out.extend_from_slice(&pack_slot(py, slot, new_val.bind(py))?);
    }
    Ok(out)
}

pub fn gmtime_asctime(value: u64) -> Option<String> {
    if value > 253402300799 {
        return None;
    }
    let secs = value as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let weekday = ((days + 3).rem_euclid(7)) as usize;
    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    Some(format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}",
        WEEKDAYS[weekday],
        MONTHS[(month - 1) as usize],
        day,
        hour,
        minute,
        second,
        year
    ))
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn is_printable_byte(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte)
}

pub fn is_printable_char(byte: u8) -> bool {
    matches!(byte, 0x09..=0x0d | 0x20..=0x7e)
}

pub fn dump_state(py: Python<'_>, state: &StructureState, indentation: usize) -> PyResult<Vec<String>> {
    dump_state_extra(py, state, indentation, None)
}

pub fn dump_state_extra<'a>(py: Python<'_>, state: &'a StructureState, _indentation: usize, extra_key: Option<&'a str>) -> PyResult<Vec<String>> {
    use std::fmt::Write as _;
    let file_offset = state.file_offset.ok_or_else(|| {
        PyTypeError::new_err("unsupported operand type(s) for +: 'NoneType' and 'int'")
    })?;
    let keys: &Vec<Vec<String>> = match &state.keys_ext { Some(keys_ext) => keys_ext, None => &state.parsed.keys };
    let mut dump = Vec::with_capacity(keys.iter().map(|group| group.len()).sum::<usize>() + 2);
    dump.push(format!("[{}]", state.name));
    let mut flat_keys: Vec<&str> = keys.iter().flatten().map(|key| key.as_str()).collect();
    if let Some(extra_key) = extra_key {
        flat_keys.push(extra_key);
    }
    for key in flat_keys {
        let val = state
            .values
            .get(key)
            .ok_or_else(|| PyAttributeError::new_err(key.to_string()))?;
        let field_offset = state.field_offset(key).unwrap();
        let mut line = String::with_capacity(72);
        write!(
            line,
            "0x{:<8X} 0x{:<3X} {key}:",
            field_offset as u64 + file_offset,
            field_offset
        )
        .unwrap();
        for _ in 0..30usize.saturating_sub(key.len() + 1) + 1 {
            line.push(' ');
        }
        if let Ok(int_val) = val.bind(py).extract::<u64>() {
            if key.starts_with("Signature_") {
                write!(line, "{int_val:<8X}").unwrap();
            } else {
                write!(line, "0x{int_val:<8X}").unwrap();
            }
            if key == "TimeDateStamp" || key == "dwTimeStamp" {
                match gmtime_asctime(int_val) {
                    Some(asctime) => write!(line, " [{asctime} UTC]").unwrap(),
                    None => line.push_str(" [INVALID TIME]"),
                }
            }
        } else if let Ok(bytes_val) = extract_bytes(val.bind(py)) {
            let mut end = bytes_val.len();
            while end > 0 && bytes_val[end - 1] == 0 {
                end -= 1;
            }
            let trimmed = &bytes_val[..end];
            if key.starts_with("Signature") {
                for byte in trimmed {
                    write!(line, "{byte:02X}").unwrap();
                }
            } else {
                for byte in trimmed {
                    if is_printable_byte(*byte) {
                        line.push(*byte as char);
                    } else {
                        write!(line, "\\x{byte:02x}").unwrap();
                    }
                }
            }
        } else {
            return Err(PyTypeError::new_err(format!(
                "cannot dump field {key} of unsupported type"
            )));
        }
        dump.push(line);
    }
    Ok(dump)
}

pub fn dump_dict_state(py: Python<'_>, state: &StructureState) -> PyResult<PyObject> {
    dump_dict_state_extra(py, state, None)
}

pub fn dump_dict_state_extra<'a>(py: Python<'_>, state: &'a StructureState, extra_key: Option<&'a str>) -> PyResult<PyObject> {
    let file_offset = state.file_offset.ok_or_else(|| {
        PyTypeError::new_err("unsupported operand type(s) for +: 'NoneType' and 'int'")
    })?;
    let dict = PyDict::new(py);
    dict.set_item("Structure", state.name.clone())?;
    let keys: &Vec<Vec<String>> = match &state.keys_ext { Some(keys_ext) => keys_ext, None => &state.parsed.keys };
    let mut flat_keys: Vec<&str> = keys.iter().flatten().map(|key| key.as_str()).collect();
    if let Some(extra_key) = extra_key {
        flat_keys.push(extra_key);
    }
    for key in flat_keys {
        {
            let val = state
                .values
                .get(key)
                .ok_or_else(|| PyAttributeError::new_err(key.to_string()))?;
            let field_offset = state.field_offset(key).unwrap();
            let value_obj: PyObject = if let Ok(int_val) = val.bind(py).extract::<u64>() {
                if key == "TimeDateStamp" || key == "dwTimeStamp" {
                    let text = match gmtime_asctime(int_val) {
                        Some(asctime) => format!("0x{int_val:8X} [{asctime} UTC]"),
                        None => format!("0x{int_val:8X} [INVALID TIME]"),
                    };
                    text.into_pyobject(py)?.into_any().unbind()
                } else {
                    val.clone_ref(py)
                }
            } else if let Ok(bytes_val) = extract_bytes(val.bind(py)) {
                let mut text = String::new();
                for byte in &bytes_val {
                    if is_printable_char(*byte) {
                        text.push(*byte as char);
                    } else {
                        text.push_str(&format!("\\x{byte:02x}"));
                    }
                }
                text.into_pyobject(py)?.into_any().unbind()
            } else {
                val.clone_ref(py)
            };
            let entry = PyDict::new(py);
            entry.set_item("FileOffset", field_offset as u64 + file_offset)?;
            entry.set_item("Offset", field_offset)?;
            entry.set_item("Value", value_obj)?;
            dict.set_item(key.clone(), entry)?;
        }
    }
    Ok(dict.into())
}

pub fn build_state(py: Python<'_>, name: String, fields: &[String], file_offset: Option<u64>) -> PyResult<StructureState> {
    let mut state = StructureState::new_empty(name);
    state.parsed = parse_format_cached(fields)?;
    state.file_offset = file_offset;
    let _ = py;
    Ok(state)
}

pub fn build_bitfields_state(name: String, fields: &[String], file_offset: Option<u64>) -> PyResult<StructureState> {
    let (parsed, compound, keys_ext) = parse_bitfields_cached(fields)?;
    let mut state = StructureState::new_empty(name);
    for (idx, (_, subfields)) in compound.iter() {
        for (sub_name, _) in subfields {
            let offset = parsed.field_offsets[&parsed.keys[*idx][0]];
            state.field_offsets_extra.insert(sub_name.clone(), offset);
        }
    }
    state.parsed = parsed;
    state.file_offset = file_offset;
    state.compound = compound;
    state.keys_ext = Some(keys_ext);
    Ok(state)
}

pub fn structure_from_format(py: Python<'_>, format: (String, Vec<String>), name: Option<String>, file_offset: Option<u64>) -> PyResult<StructureState> {
    let struct_name = name.unwrap_or_else(|| format.0.clone());
    build_state(py, struct_name, &format.1, file_offset)
}

#[pyclass(name = "Structure", module = "pefile_rs")]
pub struct Structure {
    pub state: Arc<Mutex<StructureState>>,
}

impl Structure {
    pub fn from_state(state: StructureState) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    pub fn wrap(py: Python<'_>, state: StructureState) -> PyResult<Py<Structure>> {
        Py::new(py, Self::from_state(state))
    }

    pub(crate) fn dump_rust(&self, py: Python<'_>, indentation: usize) -> PyResult<Vec<String>> {
        let state = self.state.lock().unwrap();
        dump_state(py, &state, indentation)
    }
}

#[pymethods]
impl Structure {
    #[new]
    #[pyo3(signature = (format, name=None, file_offset=None))]
    fn new(format: (String, Vec<String>), name: Option<String>, file_offset: Option<u64>) -> PyResult<Self> {
        Python::attach(|py| {
            let state = structure_from_format(py, format, name, file_offset)?;
            Ok(Self::from_state(state))
        })
    }

    #[getter("name")]
    fn struct_name(&self) -> String {
        self.state.lock().unwrap().name.clone()
    }

    #[setter("name")]
    fn set_struct_name(&self, name: String) {
        self.state.lock().unwrap().name = name;
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        let state = self.state.lock().unwrap();
        match state.values.get(name) {
            Some(value) => Ok(value.clone_ref(py)),
            None => Err(PyAttributeError::new_err(format!(
                "'Structure' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        let mut state = self.state.lock().unwrap();
        if name == "name" {
            state.name = value.extract::<String>()?;
            return Ok(());
        }
        state.values.insert(name.to_string(), value.into_any().unbind());
        Ok(())
    }

    fn __get_format__(&self) -> String {
        self.state.lock().unwrap().parsed.format_str.clone()
    }

    fn get_field_absolute_offset(&self, field_name: &str) -> PyResult<u64> {
        let state = self.state.lock().unwrap();
        let file_offset = state.file_offset.ok_or_else(|| {
            PyTypeError::new_err("unsupported operand type(s) for +: 'NoneType' and 'int'")
        })?;
        let offset = state
            .field_offset(field_name)
            .ok_or_else(|| PyKeyError::new_err(field_name.to_string()))?;
        Ok(file_offset + offset as u64)
    }

    fn get_field_relative_offset(&self, field_name: &str) -> PyResult<usize> {
        let state = self.state.lock().unwrap();
        state
            .field_offset(field_name)
            .ok_or_else(|| PyKeyError::new_err(field_name.to_string()))
    }

    fn get_file_offset(&self) -> Option<u64> {
        self.state.lock().unwrap().file_offset
    }

    fn set_file_offset(&self, offset: u64) {
        self.state.lock().unwrap().file_offset = Some(offset);
    }

    fn all_zeroes(&self) -> bool {
        self.state.lock().unwrap().all_zeroes
    }

    fn sizeof(&self) -> usize {
        self.state.lock().unwrap().format_length()
    }

    fn __unpack__(&self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        let mut state = self.state.lock().unwrap();
        unpack_state(py, &mut state, data)
    }

    fn __pack__(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let mut state = self.state.lock().unwrap();
        pack_state(py, &mut state)
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        let state = self.state.lock().unwrap();
        Ok(dump_state(py, &state, 0)?.join("\n"))
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let state = self.state.lock().unwrap();
        let lines = dump_state(py, &state, 0)?;
        let joined = lines
            .iter()
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join(" ");
        Ok(format!("<Structure: {joined}>"))
    }

    #[pyo3(signature = (indentation=0))]
    fn dump(&self, py: Python<'_>, indentation: usize) -> PyResult<Vec<String>> {
        let state = self.state.lock().unwrap();
        dump_state(py, &state, indentation)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<PyObject> {
        let state = self.state.lock().unwrap();
        dump_dict_state(py, &state)
    }
}

#[pyclass(name = "StructureWithBitfields", module = "pefile_rs")]
pub struct StructureWithBitfields {
    pub state: Arc<Mutex<StructureState>>,
}

impl StructureWithBitfields {
    pub fn from_state(state: StructureState) -> Self {
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    pub fn wrap(py: Python<'_>, state: StructureState) -> PyResult<Py<StructureWithBitfields>> {
        Py::new(py, Self::from_state(state))
    }

    pub fn unpack_rust(&self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        let mut state = self.state.lock().unwrap();
        unpack_state(py, &mut state, data)
    }

    pub fn pack_rust(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let mut state = self.state.lock().unwrap();
        pack_state(py, &mut state)
    }

    pub fn sizeof_rust(&self) -> usize {
        self.state.lock().unwrap().format_length()
    }
}

#[pymethods]
impl StructureWithBitfields {
    #[new]
    #[pyo3(signature = (format, name=None, file_offset=None))]
    fn new(format: (String, Vec<String>), name: Option<String>, file_offset: Option<u64>) -> PyResult<Self> {
        let struct_name = name.unwrap_or_else(|| format.0.clone());
        let state = build_bitfields_state(struct_name, &format.1, file_offset)?;
        Ok(Self::from_state(state))
    }

    #[getter("name")]
    fn struct_name(&self) -> String {
        self.state.lock().unwrap().name.clone()
    }

    #[setter("name")]
    fn set_struct_name(&self, name: String) {
        self.state.lock().unwrap().name = name;
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        let state = self.state.lock().unwrap();
        match state.values.get(name) {
            Some(value) => Ok(value.clone_ref(py)),
            None => Err(PyAttributeError::new_err(format!(
                "'StructureWithBitfields' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        let mut state = self.state.lock().unwrap();
        if name == "name" {
            state.name = value.extract::<String>()?;
            return Ok(());
        }
        state.values.insert(name.to_string(), value.into_any().unbind());
        Ok(())
    }

    fn __get_format__(&self) -> String {
        self.state.lock().unwrap().parsed.format_str.clone()
    }

    fn get_field_absolute_offset(&self, field_name: &str) -> PyResult<u64> {
        let state = self.state.lock().unwrap();
        let file_offset = state.file_offset.ok_or_else(|| {
            PyTypeError::new_err("unsupported operand type(s) for +: 'NoneType' and 'int'")
        })?;
        let offset = state
            .field_offset(field_name)
            .ok_or_else(|| PyKeyError::new_err(field_name.to_string()))?;
        Ok(file_offset + offset as u64)
    }

    fn get_field_relative_offset(&self, field_name: &str) -> PyResult<usize> {
        let state = self.state.lock().unwrap();
        state
            .field_offset(field_name)
            .ok_or_else(|| PyKeyError::new_err(field_name.to_string()))
    }

    fn get_file_offset(&self) -> Option<u64> {
        self.state.lock().unwrap().file_offset
    }

    fn set_file_offset(&self, offset: u64) {
        self.state.lock().unwrap().file_offset = Some(offset);
    }

    fn all_zeroes(&self) -> bool {
        self.state.lock().unwrap().all_zeroes
    }

    fn sizeof(&self) -> usize {
        self.state.lock().unwrap().format_length()
    }

    fn __unpack__(&self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        let mut state = self.state.lock().unwrap();
        unpack_state(py, &mut state, data)
    }

    fn __pack__(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let mut state = self.state.lock().unwrap();
        pack_state(py, &mut state)
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        let state = self.state.lock().unwrap();
        Ok(dump_state(py, &state, 0)?.join("\n"))
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let state = self.state.lock().unwrap();
        let lines = dump_state(py, &state, 0)?;
        let joined = lines
            .iter()
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join(" ");
        Ok(format!("<StructureWithBitfields: {joined}>"))
    }

    #[pyo3(signature = (indentation=0))]
    fn dump(&self, py: Python<'_>, indentation: usize) -> PyResult<Vec<String>> {
        let state = self.state.lock().unwrap();
        dump_state(py, &state, indentation)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<PyObject> {
        let state = self.state.lock().unwrap();
        dump_dict_state(py, &state)
    }
}

pub struct SectionExtra {
    pub section_min_addr: Option<u64>,
    pub section_max_addr: Option<u64>,
    pub pointer_to_raw_data_adj: Option<u64>,
    pub virtual_address_adj: Option<u64>,
}

impl SectionExtra {
    pub fn new() -> Self {
        Self {
            section_min_addr: None,
            section_max_addr: None,
            pointer_to_raw_data_adj: None,
            virtual_address_adj: None,
        }
    }
}

#[pyclass(name = "SectionStructure", module = "pefile_rs")]
pub struct SectionStructure {
    pub state: Arc<Mutex<StructureState>>,
    pub pe_state: Arc<PeState>,
    pub extra: Mutex<SectionExtra>,
    pub symbol_table: (u32, u32),
}

impl SectionStructure {
    pub fn new_section(
        py: Python<'_>,
        format: (String, Vec<String>),
        pe_state: Arc<PeState>,
        symbol_table: (u32, u32),
    ) -> PyResult<Py<SectionStructure>> {
        let state = structure_from_format(py, format, None, None)?;
        let section = Self {
            state: Arc::new(Mutex::new(state)),
            pe_state,
            extra: Mutex::new(SectionExtra::new()),
            symbol_table,
        };
        {
            let mut locked = section.state.lock().unwrap();
            for name in [
                "Misc_VirtualSize",
                "VirtualAddress",
                "SizeOfRawData",
                "PointerToRawData",
                "VirtualAddress_adj",
                "PointerToRawData_adj",
                "section_min_addr",
                "section_max_addr",
                "index_in_file",
            ] {
                locked.values.insert(name.to_string(), py.None());
            }
        }
        Py::new(py, section)
    }

    pub fn state_arc(&self) -> Arc<Mutex<StructureState>> {
        Arc::clone(&self.state)
    }

    fn get_u64_field(&self, py: Python<'_>, name: &str) -> PyResult<Option<u64>> {
        let state = self.state.lock().unwrap();
        match state.values.get(name) {
            Some(value) if !value.is_none(py) => Ok(Some(value.bind(py).extract::<u64>()?)),
            _ => Ok(None),
        }
    }

    fn get_pointer_to_raw_data_adj(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        let cached = self.extra.lock().unwrap().pointer_to_raw_data_adj;
        if let Some(adj) = cached {
            return Ok(Some(adj));
        }
        let base = self.get_u64_field(py, "PointerToRawData")?;
        if let Some(base) = base {
            let adj = self.pe_state.adjust_pointer_to_raw_data(base);
            self.extra.lock().unwrap().pointer_to_raw_data_adj = Some(adj);
            return Ok(Some(adj));
        }
        Ok(None)
    }

    fn get_virtual_address_adj(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        let cached = self.extra.lock().unwrap().virtual_address_adj;
        if let Some(adj) = cached {
            return Ok(Some(adj));
        }
        let base = self.get_u64_field(py, "VirtualAddress")?;
        if let Some(base) = base {
            let adj = self.pe_state.adjust_section_alignment(base);
            self.extra.lock().unwrap().virtual_address_adj = Some(adj);
            return Ok(Some(adj));
        }
        Ok(None)
    }

    pub fn contains_rva_inner(&self, py: Python<'_>, rva: u64) -> PyResult<bool> {
        {
            let extra = self.extra.lock().unwrap();
            if let (Some(min_addr), Some(max_addr)) = (extra.section_min_addr, extra.section_max_addr) {
                return Ok(min_addr <= rva && rva < max_addr);
            }
        }
        let virtual_address_adj = self.get_virtual_address_adj(py)?.ok_or_else(|| {
            PyTypeError::new_err("unsupported operand type(s) for -: 'NoneType' and 'int'")
        })?;
        let data_len = self.pe_state.data_len() as u64;
        let pointer_to_raw_data_adj = self.get_pointer_to_raw_data_adj(py)?.unwrap_or(0);
        let size_of_raw_data = self.get_u64_field(py, "SizeOfRawData")?.unwrap_or(0);
        let misc_virtual_size = self.get_u64_field(py, "Misc_VirtualSize")?.unwrap_or(0);
        let size = if data_len.saturating_sub(pointer_to_raw_data_adj) < size_of_raw_data {
            misc_virtual_size
        } else {
            size_of_raw_data.max(misc_virtual_size)
        };
        let mut size = size;
        let next_virtual_address = {
            let state = self.state.lock().unwrap();
            match state.values.get("next_section_virtual_address") {
                Some(value) if !value.is_none(py) => Some(value.bind(py).extract::<u64>()?),
                _ => None,
            }
        };
        let virtual_address = self.get_u64_field(py, "VirtualAddress")?.unwrap_or(0);
        if let Some(next_va) = next_virtual_address {
            if virtual_address < next_va && next_va < virtual_address_adj + size {
                size = next_va - virtual_address_adj;
            }
        }
        {
            let mut extra = self.extra.lock().unwrap();
            extra.section_min_addr = Some(virtual_address_adj);
            extra.section_max_addr = Some(virtual_address_adj + size);
        }
        Ok(virtual_address_adj <= rva && rva < virtual_address_adj + size)
    }

    pub fn contains_offset_inner(&self, py: Python<'_>, offset: u64) -> PyResult<bool> {
        let pointer_to_raw_data = self.get_u64_field(py, "PointerToRawData")?;
        if pointer_to_raw_data.is_none() {
            return Ok(false);
        }
        let adj = self.get_pointer_to_raw_data_adj(py)?.unwrap_or(0);
        let size_of_raw_data = self.get_u64_field(py, "SizeOfRawData")?.unwrap_or(0);
        Ok(adj <= offset && offset < adj + size_of_raw_data)
    }

    pub(crate) fn get_data_rust(
        &self,
        py: Python<'_>,
        start: Option<i64>,
        length: Option<i64>,
    ) -> PyResult<Vec<u8>> {
        self.get_data(py, start, length, false)
    }

    pub(crate) fn get_offset_from_rva_rust(&self, py: Python<'_>, rva: i64) -> PyResult<i64> {
        self.get_offset_from_rva(py, rva)
    }

    pub(crate) fn get_rva_from_offset_rust(&self, py: Python<'_>, offset: i64) -> PyResult<i64> {
        self.get_rva_from_offset(py, offset)
    }
}

#[pymethods]
impl SectionStructure {
    #[new]
    #[pyo3(signature = (format, name=None, file_offset=None, pe=None))]
    fn new(
        py: Python<'_>,
        format: (String, Vec<String>),
        name: Option<String>,
        file_offset: Option<u64>,
        pe: Option<PyObject>,
    ) -> PyResult<Self> {
        let _ = pe;
        let state = structure_from_format(py, format, name, file_offset)?;
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            pe_state: Arc::new(PeState::new(Vec::new())),
            extra: Mutex::new(SectionExtra::new()),
            symbol_table: (0, 0),
        })
    }

    #[getter("name")]
    fn struct_name(&self) -> String {
        self.state.lock().unwrap().name.clone()
    }

    #[setter("name")]
    fn set_struct_name(&self, name: String) {
        self.state.lock().unwrap().name = name;
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        let state = self.state.lock().unwrap();
        match state.values.get(name) {
            Some(value) => Ok(value.clone_ref(py)),
            None => Err(PyAttributeError::new_err(format!(
                "'SectionStructure' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        if name == "Characteristics" {
            let val: u64 = value.extract()?;
            let mut state = self.state.lock().unwrap();
            for (flag_name, flag_value) in SECTION_CHARACTERISTICS_PAIRS {
                if flag_name.starts_with("IMAGE_SCN_") {
                    state.values.insert(
                        flag_name.to_string(),
                        PyBool::new(py, val & flag_value != 0).to_owned().into_any().unbind(),
                    );
                }
            }
            state.values.insert(name.to_string(), value.into_any().unbind());
            return Ok(());
        }
        if name.contains("IMAGE_SCN_") {
            let mut state = self.state.lock().unwrap();
            if state.values.contains_key(name) {
                let flag_value = SECTION_CHARACTERISTICS_PAIRS
                    .iter()
                    .find(|(flag_name, _)| *flag_name == name)
                    .map(|(_, v)| *v)
                    .unwrap_or(0);
                let characteristics = state_get_u64(py, &state, "Characteristics")?;
                let truthy: bool = value.is_truthy()?;
                let updated = if truthy {
                    characteristics | flag_value
                } else {
                    characteristics ^ flag_value
                };
                state.values.insert(
                    "Characteristics".to_string(),
                    updated.into_pyobject(py)?.into_any().unbind(),
                );
            }
            state.values.insert(name.to_string(), value.into_any().unbind());
            return Ok(());
        }
        let mut state = self.state.lock().unwrap();
        if name == "name" {
            state.name = value.extract::<String>()?;
            return Ok(());
        }
        state.values.insert(name.to_string(), value.into_any().unbind());
        Ok(())
    }

    fn __get_format__(&self) -> String {
        self.state.lock().unwrap().parsed.format_str.clone()
    }

    fn get_field_absolute_offset(&self, field_name: &str) -> PyResult<u64> {
        let state = self.state.lock().unwrap();
        let file_offset = state.file_offset.ok_or_else(|| {
            PyTypeError::new_err("unsupported operand type(s) for +: 'NoneType' and 'int'")
        })?;
        let offset = state
            .field_offset(field_name)
            .ok_or_else(|| PyKeyError::new_err(field_name.to_string()))?;
        Ok(file_offset + offset as u64)
    }

    fn get_field_relative_offset(&self, field_name: &str) -> PyResult<usize> {
        let state = self.state.lock().unwrap();
        state
            .field_offset(field_name)
            .ok_or_else(|| PyKeyError::new_err(field_name.to_string()))
    }

    fn get_file_offset(&self) -> Option<u64> {
        self.state.lock().unwrap().file_offset
    }

    fn set_file_offset(&self, offset: u64) {
        self.state.lock().unwrap().file_offset = Some(offset);
    }

    fn all_zeroes(&self) -> bool {
        self.state.lock().unwrap().all_zeroes
    }

    fn sizeof(&self) -> usize {
        self.state.lock().unwrap().format_length()
    }

    fn __unpack__(&self, py: Python<'_>, data: &[u8]) -> PyResult<()> {
        let mut state = self.state.lock().unwrap();
        unpack_state(py, &mut state, data)?;
        apply_section_characteristics_flags(py, &mut state);
        Ok(())
    }

    fn __pack__(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let mut state = self.state.lock().unwrap();
        pack_state(py, &mut state)
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        let state = self.state.lock().unwrap();
        Ok(dump_state(py, &state, 0)?.join("\n"))
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let state = self.state.lock().unwrap();
        let lines = dump_state(py, &state, 0)?;
        let joined = lines
            .iter()
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join(" ");
        Ok(format!("<Structure: {joined}>"))
    }

    #[pyo3(signature = (indentation=0))]
    fn dump(&self, py: Python<'_>, indentation: usize) -> PyResult<Vec<String>> {
        let state = self.state.lock().unwrap();
        dump_state(py, &state, indentation)
    }

    fn dump_dict(&self, py: Python<'_>) -> PyResult<PyObject> {
        let state = self.state.lock().unwrap();
        dump_dict_state(py, &state)
    }

    fn get_PointerToRawData_adj(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        self.get_pointer_to_raw_data_adj(py)
    }

    fn get_VirtualAddress_adj(&self, py: Python<'_>) -> PyResult<Option<u64>> {
        self.get_virtual_address_adj(py)
    }

    fn get_name(&self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let raw_name = state_get_bytes(py, &self.state.lock().unwrap(), "Name")?;
        let name: Vec<u8> = raw_name.split(|b| *b == 0).next().unwrap_or(&[]).to_vec();
        if !name.starts_with(b"/") {
            return Ok(name);
        }
        let digits = &name[1..];
        if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
            return Ok(name);
        }
        let (pointer_to_symbol_table, number_of_symbols) = self.symbol_table;
        if pointer_to_symbol_table == 0 {
            return Ok(name);
        }
        let data = self.pe_state.data.read().unwrap();
        let table = pointer_to_symbol_table as usize + number_of_symbols as usize * 18;
        if data.len() < table + 4 {
            return Ok(name);
        }
        let size = u32::from_le_bytes(data[table..table + 4].try_into().unwrap()) as usize;
        let offset: usize = String::from_utf8_lossy(digits).parse().unwrap_or(usize::MAX);
        if size < 4 || data.len() < table + size || !(4..size).contains(&offset) {
            return Ok(name);
        }
        let end = data[table + offset..table + size]
            .iter()
            .position(|b| *b == 0)
            .map(|pos| table + offset + pos);
        match end {
            Some(end) => Ok(data[table + offset..end].to_vec()),
            None => Ok(name),
        }
    }

    #[pyo3(signature = (start=None, length=None, ignore_padding=false))]
    fn get_data(&self, py: Python<'_>, start: Option<i64>, length: Option<i64>, ignore_padding: bool) -> PyResult<Vec<u8>> {
        let offset: i64 = match start {
            None => self
                .get_pointer_to_raw_data_adj(py)?
                .ok_or_else(|| PyTypeError::new_err("unsupported operand type(s)"))?
                as i64,
            Some(start) => {
                let virtual_address_adj = self
                    .get_virtual_address_adj(py)?
                    .ok_or_else(|| PyTypeError::new_err("unsupported operand type(s)"))?
                    as i64;
                let pointer_to_raw_data_adj = self
                    .get_pointer_to_raw_data_adj(py)?
                    .ok_or_else(|| PyTypeError::new_err("unsupported operand type(s)"))?
                    as i64;
                (start - virtual_address_adj) + pointer_to_raw_data_adj
            }
        };
        let mut end: i64 = match length {
            Some(length) => offset + length,
            None => {
                let size_of_raw_data = self.get_u64_field(py, "SizeOfRawData")?;
                match size_of_raw_data {
                    Some(size) => offset + size as i64,
                    None => offset,
                }
            }
        };
        if ignore_padding {
            let misc_virtual_size = self.get_u64_field(py, "Misc_VirtualSize")?;
            if let Some(misc) = misc_virtual_size {
                end = end.min(offset + misc as i64);
            }
        }
        let pointer_to_raw_data = self.get_u64_field(py, "PointerToRawData")?;
        let size_of_raw_data = self.get_u64_field(py, "SizeOfRawData")?;
        if let (Some(prd), Some(srd)) = (pointer_to_raw_data, size_of_raw_data) {
            end = end.min(prd as i64 + srd as i64);
        }
        if offset < 0 || end < offset {
            return Ok(Vec::new());
        }
        let data = self.pe_state.data.read().unwrap();
        let end = (end as usize).min(data.len());
        let offset = offset as usize;
        if offset > data.len() {
            return Ok(Vec::new());
        }
        Ok(data[offset..end].to_vec())
    }

    fn get_rva_from_offset(&self, py: Python<'_>, offset: i64) -> PyResult<i64> {
        let pointer_to_raw_data_adj = self
            .get_pointer_to_raw_data_adj(py)?
            .ok_or_else(|| PyTypeError::new_err("unsupported operand type(s)"))?
            as i64;
        let virtual_address_adj = self
            .get_virtual_address_adj(py)?
            .ok_or_else(|| PyTypeError::new_err("unsupported operand type(s)"))?
            as i64;
        Ok(offset - pointer_to_raw_data_adj + virtual_address_adj)
    }

    fn get_offset_from_rva(&self, py: Python<'_>, rva: i64) -> PyResult<i64> {
        let virtual_address_adj = self
            .get_virtual_address_adj(py)?
            .ok_or_else(|| PyTypeError::new_err("unsupported operand type(s)"))?
            as i64;
        let pointer_to_raw_data_adj = self
            .get_pointer_to_raw_data_adj(py)?
            .ok_or_else(|| PyTypeError::new_err("unsupported operand type(s)"))?
            as i64;
        Ok(rva - virtual_address_adj + pointer_to_raw_data_adj)
    }

    fn contains_offset(&self, py: Python<'_>, offset: u64) -> PyResult<bool> {
        self.contains_offset_inner(py, offset)
    }

    fn contains_rva(&self, py: Python<'_>, rva: u64) -> PyResult<bool> {
        self.contains_rva_inner(py, rva)
    }

    fn contains(&self, py: Python<'_>, rva: u64) -> PyResult<bool> {
        self.contains_rva_inner(py, rva)
    }

    fn get_entropy(&self, py: Python<'_>) -> PyResult<f64> {
        let data = self.get_data(py, None, None, false)?;
        Ok(entropy_h(&data))
    }

    fn get_hash_md5(&self, py: Python<'_>) -> PyResult<String> {
        let data = self.get_data(py, None, None, false)?;
        Ok(format!("{:x}", md5::Md5::digest(&data)))
    }

    fn get_hash_sha1(&self, py: Python<'_>) -> PyResult<String> {
        let data = self.get_data(py, None, None, false)?;
        Ok(format!("{:x}", sha1::Sha1::digest(&data)))
    }

    fn get_hash_sha256(&self, py: Python<'_>) -> PyResult<String> {
        let data = self.get_data(py, None, None, false)?;
        Ok(format!("{:x}", sha2::Sha256::digest(&data)))
    }

    fn get_hash_sha512(&self, py: Python<'_>) -> PyResult<String> {
        let data = self.get_data(py, None, None, false)?;
        Ok(format!("{:x}", sha2::Sha512::digest(&data)))
    }

    #[staticmethod]
    fn entropy_H(py: Python<'_>, data: PyObject) -> PyResult<f64> {
        let bytes: Vec<u8> = if let Ok(bytes) = data.extract::<Vec<u8>>(py) {
            bytes
        } else {
            let sequence = data.bind(py).downcast::<PyList>()?;
            let mut bytes = Vec::with_capacity(sequence.len());
            for item in sequence.iter() {
                bytes.push(item.extract::<u8>()?);
            }
            bytes
        };
        Ok(entropy_h(&bytes))
    }
}

pub fn apply_section_characteristics_flags(py: Python<'_>, state: &mut StructureState) {
    let value = match state_get_u64(py, state, "Characteristics") {
        Ok(value) => value,
        Err(_) => return,
    };
    for (flag_name, flag_value) in SECTION_CHARACTERISTICS_PAIRS {
        if flag_name.starts_with("IMAGE_SCN_") {
            state.values.insert(
                flag_name.to_string(),
                PyBool::new(py, value & flag_value != 0)
                    .to_owned()
                    .into_any()
                    .unbind(),
            );
        }
    }
}

pub fn entropy_h(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut occurrences = [0u64; 256];
    let mut order: Vec<u8> = Vec::new();
    for byte in data {
        if occurrences[*byte as usize] == 0 {
            order.push(*byte);
        }
        occurrences[*byte as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for byte in order {
        let p = occurrences[byte as usize] as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}
