use std::collections::HashMap;

use pyo3::exceptions::PyAttributeError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyList};

use crate::errors::{pe_format_error, py_err_str};
use crate::pe::PE;
use crate::structure::{
    build_bitfields_state, dump_dict_state, dump_dict_state_extra, dump_state, dump_state_extra,
    state_get_u64, Structure,
    StructureWithBitfields,
};

pub static RUNTIME_FUNCTION_FORMAT: (&str, &[&str]) = (
    "RUNTIME_FUNCTION",
    &["I,BeginAddress", "I,EndAddress", "I,UnwindData"],
);

pub static UNWIND_INFO_FORMAT: (&str, &[&str]) = (
    "UNWIND_INFO",
    &[
        "B:3,Version",
        "B:5,Flags",
        "B,SizeOfProlog",
        "B,CountOfCodes",
        "B:4,FrameRegister",
        "B:4,FrameOffset",
    ],
);

pub static UNWIND_CODE_FORMAT: (&str, &[&str]) = (
    "UNWIND_CODE",
    &["B,CodeOffset", "B:4,UnwindOp", "B:4,OpInfo"],
);

pub static UNWIND_INFO_FLAGS: &[(&str, u64)] = &[
    ("UNW_FLAG_EHANDLER", 0x01),
    ("UNW_FLAG_UHANDLER", 0x02),
    ("UNW_FLAG_CHAININFO", 0x04),
];

pub static REGISTERS: &[&str] = &[
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11",
    "R12", "R13", "R14", "R15",
];

const UWOP_PUSH_NONVOL: u64 = 0;
const UWOP_ALLOC_LARGE: u64 = 1;
const UWOP_ALLOC_SMALL: u64 = 2;
const UWOP_SET_FPREG: u64 = 3;
const UWOP_SAVE_NONVOL: u64 = 4;
const UWOP_SAVE_NONVOL_FAR: u64 = 5;
const UWOP_EPILOG: u64 = 6;
const UWOP_SAVE_XMM128: u64 = 8;
const UWOP_SAVE_XMM128_FAR: u64 = 9;
const UWOP_PUSH_MACHFRAME: u64 = 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpKind {
    PushNonvol,
    AllocLarge,
    AllocSmall,
    SetFpreg,
    SaveNonvol,
    SaveNonvolFar,
    Epilog,
    SaveXmm128,
    SaveXmm128Far,
    PushMachframe,
}

pub fn op_kind_for(unw_op: u64) -> Option<OpKind> {
    match unw_op {
        UWOP_PUSH_NONVOL => Some(OpKind::PushNonvol),
        UWOP_ALLOC_LARGE => Some(OpKind::AllocLarge),
        UWOP_ALLOC_SMALL => Some(OpKind::AllocSmall),
        UWOP_SET_FPREG => Some(OpKind::SetFpreg),
        UWOP_SAVE_NONVOL => Some(OpKind::SaveNonvol),
        UWOP_SAVE_NONVOL_FAR => Some(OpKind::SaveNonvolFar),
        UWOP_EPILOG => Some(OpKind::Epilog),
        UWOP_SAVE_XMM128 => Some(OpKind::SaveXmm128),
        UWOP_SAVE_XMM128_FAR => Some(OpKind::SaveXmm128Far),
        UWOP_PUSH_MACHFRAME => Some(OpKind::PushMachframe),
        _ => None,
    }
}

fn code_info_u64(code_info: &Py<StructureWithBitfields>, py: Python<'_>, field: &str) -> PyResult<u64> {
    let borrowed = code_info.bind(py).borrow();
    let state = borrowed.state.lock().unwrap();
    state_get_u64(py, &state, field)
}

fn struct_u64(struct_obj: &Py<Structure>, py: Python<'_>, field: &str) -> PyResult<u64> {
    let borrowed = struct_obj.bind(py).borrow();
    let state = borrowed.state.lock().unwrap();
    state_get_u64(py, &state, field)
}

fn op_struct_u64(op: &PrologEpilogOp, py: Python<'_>, field: &str) -> PyResult<u64> {
    let struct_obj = op.struct_obj.as_ref().ok_or_else(|| {
        PyAttributeError::new_err("'PrologEpilogOp' object has no attribute 'struct'")
    })?;
    let borrowed = struct_obj.bind(py).borrow();
    let state = borrowed.state.lock().unwrap();
    state_get_u64(py, &state, field)
}

fn build_code_struct(
    py: Python<'_>,
    name: &str,
    fields: &[&str],
    file_offset: u64,
    data: &[u8],
) -> PyResult<Py<StructureWithBitfields>> {
    let state = build_bitfields_state(
        name.to_string(),
        &fields.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        Some(file_offset),
    )?;
    let wrapped = StructureWithBitfields::wrap(py, state)?;
    {
        let borrowed = wrapped.bind(py).borrow();
        borrowed.unpack_rust(py, data)?;
    }
    Ok(wrapped)
}

#[pyclass(name = "PrologEpilogOp", module = "pefile_rs")]
pub struct PrologEpilogOp {
    pub kind: OpKind,
    pub struct_obj: Option<Py<StructureWithBitfields>>,
    pub long_offset: bool,
    pub first: bool,
    pub epilog_size: Option<u64>,
    pub frame_register: Option<u64>,
    pub frame_offset: Option<u64>,
    pub extra: HashMap<String, PyObject>,
}

impl PrologEpilogOp {
    pub fn new(kind: OpKind) -> Self {
        Self {
            kind,
            struct_obj: None,
            long_offset: true,
            first: false,
            epilog_size: None,
            frame_register: None,
            frame_offset: None,
            extra: HashMap::new(),
        }
    }

    fn format_for(&self, op_info: u64, first: bool) -> (&'static str, Vec<&'static str>) {
        match self.kind {
            OpKind::PushNonvol => (
                "UNWIND_CODE_PUSH_NONVOL",
                vec!["B,CodeOffset", "B:4,UnwindOp", "B:4,Reg"],
            ),
            OpKind::AllocLarge => (
                "UNWIND_CODE_ALLOC_LARGE",
                if op_info == 0 {
                    vec![
                        "B,CodeOffset",
                        "B:4,UnwindOp",
                        "B:4,OpInfo",
                        "H,AllocSizeInQwords",
                    ]
                } else {
                    vec!["B,CodeOffset", "B:4,UnwindOp", "B:4,OpInfo", "I,AllocSize"]
                },
            ),
            OpKind::AllocSmall => (
                "UNWIND_CODE_ALLOC_SMALL",
                vec![
                    "B,CodeOffset",
                    "B:4,UnwindOp",
                    "B:4,AllocSizeInQwordsMinus8",
                ],
            ),
            OpKind::SaveNonvol => (
                "UNWIND_CODE_SAVE_NONVOL",
                vec!["B,CodeOffset", "B:4,UnwindOp", "B:4,Reg", "H,OffsetInQwords"],
            ),
            OpKind::SaveNonvolFar => (
                "UNWIND_CODE_SAVE_NONVOL_FAR",
                vec!["B,CodeOffset", "B:4,UnwindOp", "B:4,Reg", "I,Offset"],
            ),
            OpKind::SaveXmm128 => (
                "UNWIND_CODE_SAVE_XMM128",
                vec!["B,CodeOffset", "B:4,UnwindOp", "B:4,Reg", "H,OffsetIn2Qwords"],
            ),
            OpKind::SaveXmm128Far => (
                "UNWIND_CODE_SAVE_XMM128_FAR",
                vec!["B,CodeOffset", "B:4,UnwindOp", "B:4,Reg", "I,Offset"],
            ),
            OpKind::Epilog => {
                if first {
                    if op_info & 1 == 1 {
                        (
                            "UNWIND_CODE_EPILOG",
                            vec!["B,OffsetLow,Size", "B:4,UnwindOp", "B:4,Flags"],
                        )
                    } else {
                        (
                            "UNWIND_CODE_EPILOG",
                            vec![
                                "B,Size",
                                "B:4,UnwindOp",
                                "B:4,Flags",
                                "B,OffsetLow",
                                "B:4,Unused",
                                "B:4,OffsetHigh",
                            ],
                        )
                    }
                } else {
                    (
                        "UNWIND_CODE_EPILOG",
                        vec!["B,OffsetLow", "B:4,UnwindOp", "B:4,OffsetHigh"],
                    )
                }
            }
            _ => (
                "UNWIND_CODE",
                vec!["B,CodeOffset", "B:4,UnwindOp", "B:4,OpInfo"],
            ),
        }
    }

    pub fn length_in_code_structures_impl(
        &self,
        py: Python<'_>,
        unw_code: &Py<StructureWithBitfields>,
        unw_info: &Py<UnwindInfo>,
    ) -> PyResult<usize> {
        let op_info = code_info_u64(unw_code, py, "OpInfo")?;
        match self.kind {
            OpKind::AllocLarge => Ok(if op_info == 0 { 2 } else { 3 }),
            OpKind::SaveNonvol | OpKind::SaveXmm128 => Ok(2),
            OpKind::SaveNonvolFar | OpKind::SaveXmm128Far => Ok(3),
            OpKind::Epilog => {
                let has_epilog = unw_info.bind(py).borrow().size_of_epilog.is_some();
                Ok(if !has_epilog && (op_info & 1) == 0 {
                    2
                } else {
                    1
                })
            }
            _ => Ok(1),
        }
    }

    pub fn get_alloc_size_impl(&self, py: Python<'_>) -> PyResult<u64> {
        match self.kind {
            OpKind::AllocLarge => {
                let op_info = op_struct_u64(self, py, "OpInfo")?;
                if op_info == 0 {
                    Ok(op_struct_u64(self, py, "AllocSizeInQwords")? * 8)
                } else {
                    op_struct_u64(self, py, "AllocSize")
                }
            }
            OpKind::AllocSmall => {
                Ok(op_struct_u64(self, py, "AllocSizeInQwordsMinus8")? * 8 + 8)
            }
            _ => Err(PyAttributeError::new_err(
                "'PrologEpilogOp' object has no attribute 'get_alloc_size'",
            )),
        }
    }

    pub fn get_offset_impl(&self, py: Python<'_>) -> PyResult<u64> {
        match self.kind {
            OpKind::SaveNonvol => Ok(op_struct_u64(self, py, "OffsetInQwords")? * 8),
            OpKind::SaveNonvolFar | OpKind::SaveXmm128Far => {
                op_struct_u64(self, py, "Offset")
            }
            OpKind::SaveXmm128 => Ok(op_struct_u64(self, py, "OffsetIn2Qwords")? * 16),
            OpKind::Epilog => {
                let low = op_struct_u64(self, py, "OffsetLow")?;
                if self.long_offset {
                    Ok(low | (op_struct_u64(self, py, "OffsetHigh")? << 8))
                } else {
                    Ok(low)
                }
            }
            _ => Err(PyAttributeError::new_err(
                "'PrologEpilogOp' object has no attribute 'get_offset'",
            )),
        }
    }

    pub fn is_valid_impl(&self, py: Python<'_>) -> PyResult<bool> {
        if self.kind == OpKind::Epilog {
            Ok(self.get_offset_impl(py)? > 0)
        } else {
            Ok(true)
        }
    }

    pub fn str_repr(&self, py: Python<'_>) -> PyResult<String> {
        match self.kind {
            OpKind::PushNonvol => {
                let reg = op_struct_u64(self, py, "Reg")? as usize;
                Ok(format!(".PUSHREG {}", REGISTERS[reg]))
            }
            OpKind::AllocLarge | OpKind::AllocSmall => {
                Ok(format!(".ALLOCSTACK {:#x}", self.get_alloc_size_impl(py)?))
            }
            OpKind::SetFpreg => {
                let reg = self.frame_register.unwrap_or(0) as usize;
                let offset = self.frame_offset.unwrap_or(0);
                Ok(format!(
                    ".SETFRAME {}, {:#x}",
                    REGISTERS[reg], offset
                ))
            }
            OpKind::SaveNonvol | OpKind::SaveNonvolFar => {
                let reg = op_struct_u64(self, py, "Reg")? as usize;
                Ok(format!(
                    ".SAVEREG {}, {:#x}",
                    REGISTERS[reg],
                    self.get_offset_impl(py)?
                ))
            }
            OpKind::SaveXmm128 | OpKind::SaveXmm128Far => {
                let reg = op_struct_u64(self, py, "Reg")?;
                Ok(format!(
                    ".SAVEXMM128 XMM{}, {:#x}",
                    reg,
                    self.get_offset_impl(py)?
                ))
            }
            OpKind::PushMachframe => {
                let op_info = op_struct_u64(self, py, "OpInfo")?;
                Ok(format!(
                    ".PUSHFRAME{}",
                    if op_info != 0 { " <code>" } else { "" }
                ))
            }
            OpKind::Epilog => {
                let offset = self.get_offset_impl(py)?;
                if offset > 0 {
                    Ok(format!(
                        "EPILOG: size={:#x}, offset from the end=-{:#x}",
                        self.epilog_size.unwrap_or(0),
                        offset
                    ))
                } else {
                    Ok(String::new())
                }
            }
        }
    }

    pub fn initialize_impl(
        &mut self,
        py: Python<'_>,
        unw_code: &Py<StructureWithBitfields>,
        data: &[u8],
        unw_info: &Py<UnwindInfo>,
        file_offset: u64,
    ) -> PyResult<()> {
        let op_info = code_info_u64(unw_code, py, "OpInfo")?;
        match self.kind {
            OpKind::Epilog => {
                self.long_offset = true;
                self.first = !unw_info.bind(py).borrow().size_of_epilog.is_some();
                let (name, fields) = self.format_for(op_info, self.first);
                let wrapped = build_code_struct(py, name, &fields, file_offset, data)?;
                self.struct_obj = Some(wrapped);
                if self.first {
                    let size = op_struct_u64(self, py, "Size")?;
                    unw_info.bind(py).borrow_mut().size_of_epilog = Some(size);
                    self.epilog_size = Some(size);
                    self.long_offset = op_info & 1 == 0;
                } else {
                    self.epilog_size = unw_info.bind(py).borrow().size_of_epilog;
                }
            }
            OpKind::SetFpreg => {
                let (name, fields) = self.format_for(op_info, false);
                let wrapped = build_code_struct(py, name, &fields, file_offset, data)?;
                self.struct_obj = Some(wrapped);
                let borrowed = unw_info.bind(py).borrow();
                let base = borrowed.base.clone_ref(py);
                let frame_register = {
                    let b = base.bind(py).borrow();
                    let state = b.state.lock().unwrap();
                    state_get_u64(py, &state, "FrameRegister")?
                };
                let frame_offset = {
                    let b = base.bind(py).borrow();
                    let state = b.state.lock().unwrap();
                    state_get_u64(py, &state, "FrameOffset")?
                };
                self.frame_register = Some(frame_register);
                self.frame_offset = Some(frame_offset * 16);
            }
            _ => {
                let (name, fields) = self.format_for(op_info, false);
                let wrapped = build_code_struct(py, name, &fields, file_offset, data)?;
                self.struct_obj = Some(wrapped);
            }
        }
        Ok(())
    }
}

#[pymethods]
impl PrologEpilogOp {
    #[new]
    fn new_py() -> Self {
        Self::new(OpKind::PushNonvol)
    }

    fn initialize(
        &mut self,
        py: Python<'_>,
        unw_code: Py<StructureWithBitfields>,
        data: Vec<u8>,
        unw_info: Py<UnwindInfo>,
        file_offset: u64,
    ) -> PyResult<()> {
        self.initialize_impl(py, &unw_code, &data, &unw_info, file_offset)
    }

    fn length_in_code_structures(
        &self,
        py: Python<'_>,
        unw_code: Py<StructureWithBitfields>,
        unw_info: Py<UnwindInfo>,
    ) -> PyResult<usize> {
        self.length_in_code_structures_impl(py, &unw_code, &unw_info)
    }

    fn is_valid(&self, py: Python<'_>) -> PyResult<bool> {
        self.is_valid_impl(py)
    }

    fn get_alloc_size(&self, py: Python<'_>) -> PyResult<u64> {
        self.get_alloc_size_impl(py)
    }

    fn get_offset(&self, py: Python<'_>) -> PyResult<u64> {
        self.get_offset_impl(py)
    }

    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        self.str_repr(py)
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "struct" => match &self.struct_obj {
                Some(struct_obj) => Ok(struct_obj.clone_ref(py).into_any()),
                None => Err(PyAttributeError::new_err(
                    "'PrologEpilogOp' object has no attribute 'struct'",
                )),
            },
            _ => self.extra.get(name).cloned().ok_or_else(|| {
                PyAttributeError::new_err(format!(
                    "'PrologEpilogOp' object has no attribute '{name}'"
                ))
            }),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = Some(value.extract::<Py<StructureWithBitfields>>()?);
            }
            _ => {
                self.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        let _ = py;
        Ok(())
    }
}

#[pyclass(name = "PrologEpilogOpsFactory", module = "pefile_rs")]
pub struct PrologEpilogOpsFactory;

#[pymethods]
impl PrologEpilogOpsFactory {
    #[staticmethod]
    fn create(py: Python<'_>, unw_code: Py<StructureWithBitfields>) -> PyResult<Option<Py<PrologEpilogOp>>> {
        let op = code_info_u64(&unw_code, py, "UnwindOp")?;
        match op_kind_for(op) {
            Some(kind) => Ok(Some(Py::new(py, PrologEpilogOp::new(kind))?)),
            None => Ok(None),
        }
    }
}

#[pyclass(name = "UnwindInfo", module = "pefile_rs")]
pub struct UnwindInfo {
    pub base: Py<StructureWithBitfields>,
    pub code_info: Py<StructureWithBitfields>,
    pub unwind_codes: Vec<Py<PrologEpilogOp>>,
    pub opt_field_name: Option<String>,
    pub opt_field_value: Option<u64>,
    pub full_size: usize,
    pub chained_entry: Option<Py<ExceptionsDirEntryData>>,
    pub finished_unpacking: bool,
    pub size_of_epilog: Option<u64>,
    pub extra: HashMap<String, PyObject>,
}

impl UnwindInfo {
    fn base_u64(&self, py: Python<'_>, field: &str) -> PyResult<u64> {
        let borrowed = self.base.bind(py).borrow();
        let state = borrowed.state.lock().unwrap();
        state_get_u64(py, &state, field)
    }

    fn base_file_offset(&self, py: Python<'_>) -> Option<u64> {
        let borrowed = self.base.bind(py).borrow();
        let state = borrowed.state.lock().unwrap();
        state.file_offset
    }
}

#[pymethods]
impl UnwindInfo {
    #[new]
    #[pyo3(signature = (file_offset=0))]
    fn new(py: Python<'_>, file_offset: u64) -> PyResult<Self> {
        let base_state = build_bitfields_state(
            "UNWIND_INFO".to_string(),
            &UNWIND_INFO_FORMAT
                .1
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            Some(file_offset),
        )?;
        let base = StructureWithBitfields::wrap(py, base_state)?;
        let code_state = build_bitfields_state(
            "UNWIND_CODE".to_string(),
            &UNWIND_CODE_FORMAT
                .1
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            Some(0),
        )?;
        let code_info = StructureWithBitfields::wrap(py, code_state)?;
        Ok(Self {
            base,
            code_info,
            unwind_codes: Vec::new(),
            opt_field_name: None,
            opt_field_value: None,
            full_size: 4,
            chained_entry: None,
            finished_unpacking: false,
            size_of_epilog: None,
            extra: HashMap::new(),
        })
    }

    fn unpack_in_stages(
        slf: &Bound<'_, Self>,
        py: Python<'_>,
        data: Vec<u8>,
    ) -> PyResult<Option<String>> {
        if slf.borrow().finished_unpacking {
            return Ok(None);
        }
        let slf_py = slf.clone().unbind();
        let base = slf.borrow().base.clone_ref(py);
        {
            let borrowed = base.bind(py).borrow();
            borrowed.unpack_rust(py, &data)?;
        }
        let version = slf.borrow().base_u64(py, "Version")?;
        let flags = slf.borrow().base_u64(py, "Flags")?;
        let count_of_codes = slf.borrow().base_u64(py, "CountOfCodes")?;
        {
            let borrowed = base.bind(py).borrow();
            let mut state = borrowed.state.lock().unwrap();
            for (flag_name, flag_value) in UNWIND_INFO_FLAGS {
                state.values.insert(
                    flag_name.to_string(),
                    PyBool::new(py, (flags & flag_value) != 0).to_owned().into_any().unbind(),
                );
            }
        }
        let codes_cnt_max = (count_of_codes + 1) & !1;
        let hdlr_offset = 4 + codes_cnt_max as usize * 2;
        let full_size = hdlr_offset + if flags == 0 { 0 } else { 4 };
        slf.borrow_mut().full_size = full_size;
        if data.len() < full_size {
            return Ok(None);
        }
        if version != 1 && version != 2 {
            let file_offset = slf.borrow().base_file_offset(py).unwrap_or(0);
            return Ok(Some(format!(
                "Unsupported version of UNWIND_INFO at {file_offset:#x}"
            )));
        }
        let mut codes: Vec<Py<PrologEpilogOp>> = Vec::new();
        let mut ro: usize = 4;
        let mut codes_left = count_of_codes;
        while codes_left > 0 {
            let code_info = slf.borrow().code_info.clone_ref(py);
            {
                let borrowed = code_info.bind(py).borrow();
                borrowed.unpack_rust(py, &data[ro..ro + 2])?;
            }
            let unw_op = code_info_u64(&code_info, py, "UnwindOp")?;
            let kind = match op_kind_for(unw_op) {
                Some(kind) => kind,
                None => {
                    let file_offset = slf.borrow().base_file_offset(py).unwrap_or(0);
                    return Ok(Some(format!(
                        "Unknown UNWIND_CODE at {:#x}",
                        file_offset + ro as u64
                    )));
                }
            };
            let op = Py::new(py, PrologEpilogOp::new(kind))?;
            let len_in_codes = {
                let borrowed = op.bind(py).borrow();
                borrowed.length_in_code_structures_impl(py, &code_info, &slf_py)?
            };
            let opc_size = 2 * len_in_codes;
            let op_file_offset =
                slf.borrow().base_file_offset(py).unwrap_or(0) + ro as u64;
            {
                let mut borrowed = op.bind(py).borrow_mut();
                borrowed.initialize_impl(
                    py,
                    &code_info,
                    &data[ro..ro + opc_size],
                    &slf_py,
                    op_file_offset,
                )?;
            }
            ro += opc_size;
            codes_left -= len_in_codes as u64;
            codes.push(op);
        }
        let mut opt_field_name: Option<&str> = None;
        if flags & 0x01 != 0 || flags & 0x02 != 0 {
            opt_field_name = Some("ExceptionHandler");
        }
        if flags & 0x04 != 0 {
            opt_field_name = Some("FunctionEntry");
        }
        if let Some(opt_name) = opt_field_name {
            let value = u32::from_le_bytes(
                data[hdlr_offset..hdlr_offset + 4].try_into().unwrap(),
            ) as u64;
            slf.borrow_mut().opt_field_name = Some(opt_name.to_string());
            slf.borrow_mut().opt_field_value = Some(value);
            let base = slf.borrow().base.clone_ref(py);
            let borrowed = base.bind(py).borrow();
            let mut state = borrowed.state.lock().unwrap();
            state.values.insert(
                opt_name.to_string(),
                value.into_pyobject(py)?.into_any().unbind(),
            );
            state.field_offsets_extra.insert(opt_name.to_string(), full_size - 4);
        }
        slf.borrow_mut().unwind_codes = codes;
        slf.borrow_mut().finished_unpacking = true;
        Ok(None)
    }

    #[pyo3(signature = (indentation=0))]
    fn dump(slf: &Bound<'_, Self>, py: Python<'_>, indentation: usize) -> PyResult<Vec<String>> {
        let _ = indentation;
        let base = slf.borrow().base.clone_ref(py);
        let opt_name = slf.borrow().opt_field_name.clone();
        let full_size = slf.borrow().full_size;
        let mut lines: Vec<String>;
        if let Some(opt_name) = &opt_name {
            let borrowed = base.bind(py).borrow();
            let mut state = borrowed.state.lock().unwrap();
            state.field_offsets_extra.insert(opt_name.clone(), full_size - 4);
            lines = dump_state_extra(py, &state, 0, Some(opt_name))?;
        } else {
            let borrowed = base.bind(py).borrow();
            let state = borrowed.state.lock().unwrap();
            lines = dump_state(py, &state, 0)?;
        }
        let flags = slf.borrow().base_u64(py, "Flags")?;
        let set: Vec<&str> = UNWIND_INFO_FLAGS
            .iter()
            .filter(|(_, value)| flags & *value != 0)
            .map(|(name, _)| *name)
            .collect();
        lines.push(format!("Flags: {}", set.join(", ")));
        let codes = slf.borrow().unwind_codes.clone();
        let mut parts: Vec<String> = Vec::new();
        for code in &codes {
            let borrowed = code.bind(py).borrow();
            if borrowed.is_valid_impl(py)? {
                parts.push(borrowed.str_repr(py)?);
            }
        }
        lines.push(format!("Unwind codes: {}", parts.join("; ")));
        Ok(lines)
    }

    fn dump_dict(slf: &Bound<'_, Self>, py: Python<'_>) -> PyResult<PyObject> {
        let base = slf.borrow().base.clone_ref(py);
        let opt_name = slf.borrow().opt_field_name.clone();
        let full_size = slf.borrow().full_size;
        if let Some(opt_name) = &opt_name {
            let borrowed = base.bind(py).borrow();
            let mut state = borrowed.state.lock().unwrap();
            state.field_offsets_extra.insert(opt_name.clone(), full_size - 4);
            dump_dict_state_extra(py, &state, Some(opt_name))
        } else {
            let borrowed = base.bind(py).borrow();
            let state = borrowed.state.lock().unwrap();
            dump_dict_state(py, &state)
        }
    }

    fn sizeof(&self) -> usize {
        self.full_size
    }

    fn __pack__(slf: &Bound<'_, Self>, py: Python<'_>) -> PyResult<Vec<u8>> {
        let full_size = slf.borrow().full_size;
        let mut data = vec![0u8; full_size];
        let base = slf.borrow().base.clone_ref(py);
        let packed = base.bind(py).borrow().pack_rust(py)?;
        data[0..4].copy_from_slice(&packed);
        let mut cur_offset: usize = 4;
        let codes = slf.borrow().unwind_codes.clone();
        for uc in &codes {
            let (struct_obj, size) = {
                let borrowed = uc.bind(py).borrow();
                let struct_obj = borrowed.struct_obj.clone();
                let size = match &borrowed.struct_obj {
                    Some(struct_obj) => struct_obj.bind(py).borrow().sizeof_rust(),
                    None => 0,
                };
                (struct_obj, size)
            };
            let Some(struct_obj) = struct_obj else {
                continue;
            };
            if cur_offset + size > full_size {
                break;
            }
            let packed = struct_obj.bind(py).borrow().pack_rust(py)?;
            data[cur_offset..cur_offset + size].copy_from_slice(&packed);
            cur_offset += size;
        }
        if slf.borrow().opt_field_name.is_some() {
            let value = slf.borrow().opt_field_value.unwrap_or(0) as u32;
            data[full_size - 4..full_size].copy_from_slice(&value.to_le_bytes());
        }
        Ok(data)
    }

    fn get_chained_function_entry(&self) -> Option<Py<ExceptionsDirEntryData>> {
        self.chained_entry.clone()
    }

    fn set_chained_function_entry(
        &mut self,
        entry: Py<ExceptionsDirEntryData>,
    ) -> PyResult<()> {
        if self.chained_entry.is_some() {
            return Err(pe_format_error("Chained function entry cannot be changed"));
        }
        self.chained_entry = Some(entry);
        Ok(())
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "UnwindCodes" => {
                let list = PyList::new(
                    py,
                    self.unwind_codes.iter().map(|c| c.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            "SizeOfEpilog" => match self.size_of_epilog {
                Some(value) => Ok(value.into_pyobject(py)?.into_any().unbind()),
                None => Err(PyAttributeError::new_err(
                    "'UnwindInfo' object has no attribute 'SizeOfEpilog'",
                )),
            },
            "_code_info" => Ok(self.code_info.clone_ref(py).into_any()),
            "UNW_FLAG_EHANDLER" | "UNW_FLAG_UHANDLER" | "UNW_FLAG_CHAININFO" => {
                let flag_value = UNWIND_INFO_FLAGS
                    .iter()
                    .find(|(flag_name, _)| *flag_name == name)
                    .unwrap()
                    .1;
                let flags = self.base_u64(py, "Flags")?;
                Ok(PyBool::new(py, (flags & flag_value) != 0)
                    .to_owned()
                    .into_any()
                    .unbind())
            }
            _ => {
                if let Some(opt_name) = &self.opt_field_name {
                    if opt_name == name {
                        return Ok(self
                            .opt_field_value
                            .unwrap_or(0)
                            .into_pyobject(py)?
                            .into_any()
                            .unbind());
                    }
                }
                if let Some(extra) = self.extra.get(name) {
                    return Ok(extra.clone_ref(py));
                }
                Ok(self.base.bind(py).getattr(name)?.unbind())
            }
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "Flags" => {
                let flags: u64 = value.extract()?;
                let borrowed = self.base.bind(py).borrow();
                let mut state = borrowed.state.lock().unwrap();
                state.values.insert(
                    "Flags".to_string(),
                    flags.into_pyobject(py)?.into_any().unbind(),
                );
                for (flag_name, flag_value) in UNWIND_INFO_FLAGS {
                    state.values.insert(
                        flag_name.to_string(),
                        PyBool::new(py, (flags & flag_value) != 0).to_owned().into_any().unbind(),
                    );
                }
                Ok(())
            }
            "UNW_FLAG_EHANDLER" | "UNW_FLAG_UHANDLER" | "UNW_FLAG_CHAININFO" => {
                let flag_value = UNWIND_INFO_FLAGS
                    .iter()
                    .find(|(flag_name, _)| *flag_name == name)
                    .unwrap()
                    .1;
                let set: bool = value.extract()?;
                let current = self.base_u64(py, "Flags")?;
                let updated = if set {
                    current | flag_value
                } else {
                    current ^ flag_value
                };
                let borrowed = self.base.bind(py).borrow();
                let mut state = borrowed.state.lock().unwrap();
                state.values.insert(
                    "Flags".to_string(),
                    updated.into_pyobject(py)?.into_any().unbind(),
                );
                state.values.insert(
                    name.to_string(),
                    PyBool::new(py, set).to_owned().into_any().unbind(),
                );
                Ok(())
            }
            "SizeOfEpilog" => {
                self.size_of_epilog = Some(value.extract::<u64>()?);
                Ok(())
            }
            "UnwindCodes" => {
                self.unwind_codes = value.extract::<Vec<Py<PrologEpilogOp>>>()?;
                Ok(())
            }
            _ => {
                if let Some(opt_name) = &self.opt_field_name {
                    if opt_name == name {
                        self.opt_field_value = Some(value.extract::<u64>()?);
                        let borrowed = self.base.bind(py).borrow();
                        let mut state = borrowed.state.lock().unwrap();
                        state.values.insert(
                            name.to_string(),
                            value.into_any().unbind(),
                        );
                        return Ok(());
                    }
                }
                match self.base.bind(py).setattr(name, value.clone()) {
                    Ok(()) => Ok(()),
                    Err(_) => {
                        self.extra
                            .insert(name.to_string(), value.into_any().unbind());
                        Ok(())
                    }
                }
            }
        }
    }
}

#[pyclass(name = "ExceptionsDirEntryData", module = "pefile_rs")]
pub struct ExceptionsDirEntryData {
    pub struct_obj: Py<Structure>,
    pub unwindinfo: Option<Py<UnwindInfo>>,
    pub extra: HashMap<String, PyObject>,
}

#[pymethods]
impl ExceptionsDirEntryData {
    #[new]
    fn new(r#struct: Py<Structure>, unwindinfo: Option<Py<UnwindInfo>>) -> Self {
        Self {
            struct_obj: r#struct,
            unwindinfo,
            extra: HashMap::new(),
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            "unwindinfo" => match &self.unwindinfo {
                Some(unwindinfo) => Ok(unwindinfo.clone_ref(py).into_any()),
                None => Ok(py.None()),
            },
            _ => self.extra.get(name).cloned().ok_or_else(|| {
                PyAttributeError::new_err(format!(
                    "'ExceptionsDirEntryData' object has no attribute '{name}'"
                ))
            }),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            "unwindinfo" => {
                self.unwindinfo = value.extract::<Option<Py<UnwindInfo>>>()?;
            }
            _ => {
                self.extra.insert(name.to_string(), value.into_any().unbind());
            }
        }
        let _ = py;
        Ok(())
    }
}

pub fn dump_exceptions_info(
    pe: &PE,
    py: Python<'_>,
    dump: &mut crate::pe::Dump,
) -> PyResult<()> {
    let exceptions = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_EXCEPTION").cloned()
    };
    let Some(exceptions) = exceptions else {
        return Ok(());
    };
    if exceptions.bind(py).len()? == 0 {
        return Ok(());
    }
    dump.add_header("Unwind data for exception handling");
    for entry in exceptions.bind(py).try_iter()? {
        let entry = entry?;
        if let Ok(entry_data) = entry.extract::<Py<ExceptionsDirEntryData>>() {
            let (entry_struct, unwindinfo) = {
                let borrowed = entry_data.bind(py);
                let borrowed = borrowed.borrow();
                (
                    borrowed.struct_obj.clone_ref(py),
                    borrowed.unwindinfo.as_ref().map(|ui| ui.clone_ref(py)),
                )
            };
            dump.add_lines(entry_struct.bind(py).borrow().dump_rust(py, 0)?, 0);
            if let Some(unwindinfo) = unwindinfo {
                dump.add_lines(UnwindInfo::dump(&unwindinfo.bind(py), py, 0)?, 4);
            }
        } else {
            let entry_struct: Py<Structure> = entry.getattr("struct")?.extract()?;
            dump.add_lines(entry_struct.bind(py).call_method0("dump")?.extract()?, 0);
            let unwindinfo = entry.getattr("unwindinfo")?;
            if !unwindinfo.is_none() {
                dump.add_lines(unwindinfo.call_method0("dump")?.extract()?, 4);
            }
        }
    }
    Ok(())
}

pub fn register_exceptions(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PrologEpilogOp>()?;
    module.add_class::<PrologEpilogOpsFactory>()?;
    module.add_class::<UnwindInfo>()?;
    module.add_class::<ExceptionsDirEntryData>()?;
    Ok(())
}

impl PE {
    pub fn parse_directory_exceptions_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Vec<Py<ExceptionsDirEntryData>>>> {
        let machine = {
            let inner = self.inner.lock().unwrap();
            match &inner.file_header {
                Some(file_header) => {
                    let bound = file_header.bind(py);
                    let state = bound.borrow();
                    let locked = state.state.lock().unwrap();
                    state_get_u64(py, &locked, "Machine").unwrap_or(0)
                }
                None => 0,
            }
        };
        if machine != 0x8664 && machine != 0x200 {
            return Ok(None);
        }
        let rf_size: u64 = 12;
        let mut cur_rva = rva;
        let mut rva2rt: HashMap<u64, Py<ExceptionsDirEntryData>> = HashMap::new();
        let mut rt_funcs: Vec<Py<ExceptionsDirEntryData>> = Vec::new();
        let mut rva2infos: HashMap<u64, Py<UnwindInfo>> = HashMap::new();
        let mut abort = false;
        let dir_data = if size >= rf_size {
            self.get_data_impl(py, rva, Some(size))?
        } else {
            Vec::new()
        };
        for index in 0..(size / rf_size) {
            let start = index as usize * rf_size as usize;
            let chunk = if start + rf_size as usize <= dir_data.len() {
                dir_data[start..start + rf_size as usize].to_vec()
            } else {
                self.get_data_impl(py, cur_rva, Some(rf_size))?
            };
            let file_offset = self.get_offset_from_rva_impl(py, cur_rva)?;
            let rf = match self.unpack_data(py, RUNTIME_FUNCTION_FORMAT, &chunk, file_offset)? {
                Some(rf) => rf,
                None => break,
            };
            let unwind_data = struct_u64(&rf, py, "UnwindData")?;
            let mut ui: Option<Py<UnwindInfo>> = None;
            if (unwind_data & 0x1) == 0 {
                if let Some(existing) = rva2infos.get(&unwind_data) {
                    ui = Some(existing.clone_ref(py));
                } else {
                    let ui_file_offset = self.get_offset_from_rva_impl(py, unwind_data)?;
                    let new_ui = Py::new(py, UnwindInfo::new(py, ui_file_offset)?)?;
                    rva2infos.insert(unwind_data, new_ui.clone_ref(py));
                    ui = Some(new_ui);
                }
                let ui_py = ui.clone().unwrap();
                if !ui_py.bind(py).borrow().finished_unpacking {
                    let data = self.get_data_impl(py, unwind_data, Some(520))?;
                    let warning =
                        UnwindInfo::unpack_in_stages(&ui_py.bind(py), py, data)?;
                    if let Some(warning) = warning {
                        let inner = self.inner.lock().unwrap();
                        inner.state.add_warning(warning);
                        abort = true;
                    }
                }
                if abort {
                    break;
                }
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.structures_py.push(ui_py.clone_ref(py).into_any());
                }
            }
            let entry = Py::new(
                py,
                ExceptionsDirEntryData {
                    struct_obj: rf,
                    unwindinfo: ui,
                    extra: HashMap::new(),
                },
            )?;
            let begin_address = struct_u64(&entry.bind(py).borrow().struct_obj, py, "BeginAddress")?;
            rva2rt.insert(begin_address, entry.clone_ref(py));
            rt_funcs.push(entry);
            cur_rva += rf_size;
        }
        for rf in &rt_funcs {
            let ui = rf.bind(py).borrow().unwindinfo.clone();
            let Some(ui) = ui else {
                continue;
            };
            let (opt_name, opt_value) = {
                let borrowed = ui.bind(py).borrow();
                (borrowed.opt_field_name.clone(), borrowed.opt_field_value)
            };
            if opt_name.as_deref() != Some("FunctionEntry") {
                continue;
            }
            let func_entry = opt_value.unwrap_or(0);
            let Some(target) = rva2rt.get(&func_entry) else {
                let file_offset = {
                    let borrowed = rf.bind(py).borrow();
                    borrowed
                        .struct_obj
                        .bind(py)
                        .borrow()
                        .state
                        .lock()
                        .unwrap()
                        .file_offset
                        .unwrap_or(0)
                };
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "FunctionEntry of UNWIND_INFO at {file_offset:x} points to an entry that does not exist"
                ));
                continue;
            };
            let result = {
                let mut borrowed = ui.bind(py).borrow_mut();
                borrowed.set_chained_function_entry(target.clone_ref(py))
            };
            if let Err(err) = result {
                let file_offset = {
                    let borrowed = rf.bind(py).borrow();
                    borrowed
                        .struct_obj
                        .bind(py)
                        .borrow()
                        .state
                        .lock()
                        .unwrap()
                        .file_offset
                        .unwrap_or(0)
                };
                let inner = self.inner.lock().unwrap();
                inner.state.add_warning(format!(
                    "Failed parsing FunctionEntry of UNWIND_INFO at {file_offset:x}: {}",
                    py_err_str(py, &err)
                ));
                continue;
            }
        }
        Ok(Some(rt_funcs))
    }
}
