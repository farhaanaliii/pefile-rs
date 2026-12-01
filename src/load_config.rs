// Load configuration directory parsing, ported from pefile.py
// parse_directory_load_config, parse_dynamic_relocations and
// parse_function_override_data (IMAGE_LOAD_CONFIG_DIRECTORY,
// IMAGE_DYNAMIC_RELOCATION_TABLE, function override and BDD
// dynamic relocations).


use pyo3::exceptions::PyAttributeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use crate::errors::LOAD_CONFIG_NON_PE;
use crate::pe::{
    format_tuple, PE, IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT,
    IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT,
    IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION_FORMAT,
};
use crate::relocations::BaseRelocationData;
use crate::structure::{sizeof_type, state_get_u64, Structure};

pub static IMAGE_LOAD_CONFIG_DIRECTORY_FORMAT: (&str, &[&str]) = (
    "IMAGE_LOAD_CONFIG_DIRECTORY",
    &[
        "I,Size",
        "I,TimeDateStamp",
        "H,MajorVersion",
        "H,MinorVersion",
        "I,GlobalFlagsClear",
        "I,GlobalFlagsSet",
        "I,CriticalSectionDefaultTimeout",
        "I,DeCommitFreeBlockThreshold",
        "I,DeCommitTotalFreeThreshold",
        "I,LockPrefixTable",
        "I,MaximumAllocationSize",
        "I,VirtualMemoryThreshold",
        "I,ProcessHeapFlags",
        "I,ProcessAffinityMask",
        "H,CSDVersion",
        "H,DependentLoadFlags",
        "I,EditList",
        "I,SecurityCookie",
        "I,SEHandlerTable",
        "I,SEHandlerCount",
        "I,GuardCFCheckFunctionPointer",
        "I,GuardCFDispatchFunctionPointer",
        "I,GuardCFFunctionTable",
        "I,GuardCFFunctionCount",
        "I,GuardFlags",
        "H,CodeIntegrityFlags",
        "H,CodeIntegrityCatalog",
        "I,CodeIntegrityCatalogOffset",
        "I,CodeIntegrityReserved",
        "I,GuardAddressTakenIatEntryTable",
        "I,GuardAddressTakenIatEntryCount",
        "I,GuardLongJumpTargetTable",
        "I,GuardLongJumpTargetCount",
        "I,DynamicValueRelocTable",
        "I,CHPEMetadataPointer",
        "I,GuardRFFailureRoutine",
        "I,GuardRFFailureRoutineFunctionPointer",
        "I,DynamicValueRelocTableOffset",
        "H,DynamicValueRelocTableSection",
        "H,Reserved2",
        "I,GuardRFVerifyStackPointerFunctionPointer",
        "I,HotPatchTableOffset",
        "I,Reserved3",
        "I,EnclaveConfigurationPointer",
        "I,VolatileMetadataPointer",
        "I,GuardEHContinuationTable",
        "I,GuardEHContinuationCount",
        "I,GuardXFGCheckFunctionPointer",
        "I,GuardXFGDispatchFunctionPointer",
        "I,GuardXFGTableDispatchFunctionPointer",
        "I,CastGuardOsDeterminedFailureMode",
        "I,GuardMemcpyFunctionPointer",
    ],
);

pub static IMAGE_LOAD_CONFIG_DIRECTORY64_FORMAT: (&str, &[&str]) = (
    "IMAGE_LOAD_CONFIG_DIRECTORY",
    &[
        "I,Size",
        "I,TimeDateStamp",
        "H,MajorVersion",
        "H,MinorVersion",
        "I,GlobalFlagsClear",
        "I,GlobalFlagsSet",
        "I,CriticalSectionDefaultTimeout",
        "Q,DeCommitFreeBlockThreshold",
        "Q,DeCommitTotalFreeThreshold",
        "Q,LockPrefixTable",
        "Q,MaximumAllocationSize",
        "Q,VirtualMemoryThreshold",
        "Q,ProcessAffinityMask",
        "I,ProcessHeapFlags",
        "H,CSDVersion",
        "H,DependentLoadFlags",
        "Q,EditList",
        "Q,SecurityCookie",
        "Q,SEHandlerTable",
        "Q,SEHandlerCount",
        "Q,GuardCFCheckFunctionPointer",
        "Q,GuardCFDispatchFunctionPointer",
        "Q,GuardCFFunctionTable",
        "Q,GuardCFFunctionCount",
        "I,GuardFlags",
        "H,CodeIntegrityFlags",
        "H,CodeIntegrityCatalog",
        "I,CodeIntegrityCatalogOffset",
        "I,CodeIntegrityReserved",
        "Q,GuardAddressTakenIatEntryTable",
        "Q,GuardAddressTakenIatEntryCount",
        "Q,GuardLongJumpTargetTable",
        "Q,GuardLongJumpTargetCount",
        "Q,DynamicValueRelocTable",
        "Q,CHPEMetadataPointer",
        "Q,GuardRFFailureRoutine",
        "Q,GuardRFFailureRoutineFunctionPointer",
        "I,DynamicValueRelocTableOffset",
        "H,DynamicValueRelocTableSection",
        "H,Reserved2",
        "Q,GuardRFVerifyStackPointerFunctionPointer",
        "I,HotPatchTableOffset",
        "I,Reserved3",
        "Q,EnclaveConfigurationPointer",
        "Q,VolatileMetadataPointer",
        "Q,GuardEHContinuationTable",
        "Q,GuardEHContinuationCount",
        "Q,GuardXFGCheckFunctionPointer",
        "Q,GuardXFGDispatchFunctionPointer",
        "Q,GuardXFGTableDispatchFunctionPointer",
        "Q,CastGuardOsDeterminedFailureMode",
        "Q,GuardMemcpyFunctionPointer",
    ],
);

pub static IMAGE_DYNAMIC_RELOCATION_TABLE_FORMAT: (&str, &[&str]) = (
    "IMAGE_DYNAMIC_RELOCATION_TABLE",
    &["I,Version", "I,Size"],
);

pub static IMAGE_DYNAMIC_RELOCATION_FORMAT: (&str, &[&str]) = (
    "IMAGE_DYNAMIC_RELOCATION",
    &["I,Symbol", "I,BaseRelocSize"],
);

pub static IMAGE_DYNAMIC_RELOCATION64_FORMAT: (&str, &[&str]) = (
    "IMAGE_DYNAMIC_RELOCATION64",
    &["Q,Symbol", "I,BaseRelocSize"],
);

pub static IMAGE_DYNAMIC_RELOCATION_V2_FORMAT: (&str, &[&str]) = (
    "IMAGE_DYNAMIC_RELOCATION_V2",
    &[
        "I,HeaderSize",
        "I,FixupInfoSize",
        "I,Symbol",
        "I,SymbolGroup",
        "I,Flags",
    ],
);

pub static IMAGE_DYNAMIC_RELOCATION64_V2_FORMAT: (&str, &[&str]) = (
    "IMAGE_DYNAMIC_RELOCATION64_V2",
    &[
        "I,HeaderSize",
        "I,FixupInfoSize",
        "Q,Symbol",
        "I,SymbolGroup",
        "I,Flags",
    ],
);

pub static IMAGE_FUNCTION_OVERRIDE_HEADER_FORMAT: (&str, &[&str]) = (
    "IMAGE_FUNCTION_OVERRIDE_HEADER",
    &["I,FuncOverrideSize"],
);

pub static IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION_FORMAT: (&str, &[&str]) = (
    "IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION",
    &[
        "I,OriginalRva",
        "I,BDDOffset",
        "I,RvaSize",
        "I,BaseRelocSize",
    ],
);

pub static IMAGE_BDD_INFO_FORMAT: (&str, &[&str]) = (
    "IMAGE_BDD_INFO",
    &["I,Version", "I,BDDSize"],
);

pub static IMAGE_BDD_DYNAMIC_RELOCATION_FORMAT: (&str, &[&str]) = (
    "IMAGE_BDD_DYNAMIC_RELOCATION",
    &["H,Left", "H,Right", "I,Value"],
);

pub fn load_config_format(is_pe_plus: bool) -> (&'static str, &'static [&'static str]) {
    if is_pe_plus {
        IMAGE_LOAD_CONFIG_DIRECTORY64_FORMAT
    } else {
        IMAGE_LOAD_CONFIG_DIRECTORY_FORMAT
    }
}

pub fn load_config_format_py(py: Python<'_>, is_pe_plus: bool) -> PyResult<Py<PyAny>> {
    let format = format_tuple(load_config_format(is_pe_plus));
    Ok(format.into_pyobject(py)?.into_any().unbind())
}

fn format_py(py: Python<'_>, format: (&str, &[&str])) -> PyResult<Py<PyAny>> {
    let format = format_tuple(format);
    Ok(format.into_pyobject(py)?.into_any().unbind())
}

fn struct_field_u64(struct_obj: &Py<Structure>, py: Python<'_>, name: &str) -> PyResult<u64> {
    let borrowed = struct_obj.bind(py).borrow();
    let state = borrowed.state.lock().unwrap();
    state_get_u64(py, &state, name)
}

#[pyclass(name = "LoadConfigData", module = "pefile_rs")]
pub struct LoadConfigData {
    pub struct_obj: Option<Py<Structure>>,
    pub dynamic_relocations: Option<Vec<Py<PyAny>>>,
}

#[pymethods]
impl LoadConfigData {
    #[new]
    #[pyo3(signature = (**kwargs))]
    pub fn new(kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut struct_obj = None;
        let mut dynamic_relocations = None;
        if let Some(kwargs) = kwargs {
            if let Some(value) = kwargs.get_item("struct")? {
                if !value.is_none() {
                    struct_obj = Some(value.extract::<Py<Structure>>()?);
                }
            }
            if let Some(value) = kwargs.get_item("dynamic_relocations")? {
                if !value.is_none() {
                    dynamic_relocations = Some(value.extract::<Vec<Py<PyAny>>>()?);
                }
            }
        }
        Ok(Self {
            struct_obj,
            dynamic_relocations,
        })
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
        match name {
            "struct" => Ok(match &self.struct_obj {
                Some(struct_obj) => struct_obj.clone_ref(py).into_any(),
                None => py.None(),
            }),
            "dynamic_relocations" => Ok(match &self.dynamic_relocations {
                Some(relocations) => {
                    let list = PyList::new(py, relocations.iter().map(|r| r.clone_ref(py)))?;
                    list.into_any().unbind()
                }
                None => py.None(),
            }),
            _ => Err(PyAttributeError::new_err(format!(
                "'LoadConfigData' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = if value.is_none() {
                    None
                } else {
                    Some(value.extract::<Py<Structure>>()?)
                };
            }
            "dynamic_relocations" => {
                self.dynamic_relocations = if value.is_none() {
                    None
                } else {
                    Some(value.extract::<Vec<Py<PyAny>>>()?)
                };
            }
            _ => {
                return Err(PyAttributeError::new_err(format!(
                    "'LoadConfigData' object has no attribute '{name}'"
                )));
            }
        }
        let _ = py;
        Ok(())
    }
}

impl LoadConfigData {
    pub fn from_parts(
        py: Python<'_>,
        struct_obj: Py<Structure>,
        dynamic_relocations: Option<Vec<Py<PyAny>>>,
    ) -> PyResult<Py<Self>> {
        Py::new(
            py,
            Self {
                struct_obj: Some(struct_obj),
                dynamic_relocations,
            },
        )
    }
}

#[pyclass(name = "DynamicRelocationData", module = "pefile_rs")]
pub struct DynamicRelocationData {
    pub struct_obj: Py<Structure>,
    pub symbol: u64,
    pub relocations: Vec<Py<BaseRelocationData>>,
}

#[pymethods]
impl DynamicRelocationData {
    #[new]
    fn new(
        r#struct: Py<Structure>,
        symbol: u64,
        relocations: Vec<Py<BaseRelocationData>>,
    ) -> Self {
        Self {
            struct_obj: r#struct,
            symbol,
            relocations,
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            "symbol" => Ok(self.symbol.into_pyobject(py)?.into_any().unbind()),
            "relocations" => {
                let list = PyList::new(
                    py,
                    self.relocations.iter().map(|r| r.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            _ => Err(PyAttributeError::new_err(format!(
                "'DynamicRelocationData' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            "symbol" => {
                self.symbol = value.extract::<u64>()?;
            }
            "relocations" => {
                self.relocations = value.extract::<Vec<Py<BaseRelocationData>>>()?;
            }
            _ => {
                return Err(PyAttributeError::new_err(format!(
                    "'DynamicRelocationData' object has no attribute '{name}'"
                )));
            }
        }
        let _ = py;
        Ok(())
    }
}

#[pyclass(name = "FunctionOverrideData", module = "pefile_rs")]
pub struct FunctionOverrideData {
    pub struct_obj: Py<Structure>,
    pub symbol: u64,
    pub bdd_relocs: Vec<Py<BddDynamicRelocationData>>,
    pub func_relocs: Vec<Py<FunctionOverrideDynamicRelocationData>>,
}

#[pymethods]
impl FunctionOverrideData {
    #[new]
    fn new(
        r#struct: Py<Structure>,
        symbol: u64,
        bdd_relocs: Vec<Py<BddDynamicRelocationData>>,
        func_relocs: Vec<Py<FunctionOverrideDynamicRelocationData>>,
    ) -> Self {
        Self {
            struct_obj: r#struct,
            symbol,
            bdd_relocs,
            func_relocs,
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            "symbol" => Ok(self.symbol.into_pyobject(py)?.into_any().unbind()),
            "bdd_relocs" => {
                let list = PyList::new(
                    py,
                    self.bdd_relocs.iter().map(|r| r.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            "func_relocs" => {
                let list = PyList::new(
                    py,
                    self.func_relocs.iter().map(|r| r.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            _ => Err(PyAttributeError::new_err(format!(
                "'FunctionOverrideData' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            "symbol" => {
                self.symbol = value.extract::<u64>()?;
            }
            "bdd_relocs" => {
                self.bdd_relocs = value.extract::<Vec<Py<BddDynamicRelocationData>>>()?;
            }
            "func_relocs" => {
                self.func_relocs = value.extract::<Vec<Py<FunctionOverrideDynamicRelocationData>>>()?;
            }
            _ => {
                return Err(PyAttributeError::new_err(format!(
                    "'FunctionOverrideData' object has no attribute '{name}'"
                )));
            }
        }
        let _ = py;
        Ok(())
    }
}

#[pyclass(name = "FunctionOverrideDynamicRelocationData", module = "pefile_rs")]
pub struct FunctionOverrideDynamicRelocationData {
    pub struct_obj: Py<Structure>,
    pub func_rva: u64,
    pub override_rvas: Vec<u64>,
    pub relocations: Vec<Py<BaseRelocationData>>,
}

#[pymethods]
impl FunctionOverrideDynamicRelocationData {
    #[new]
    fn new(
        r#struct: Py<Structure>,
        func_rva: u64,
        override_rvas: Vec<u64>,
        relocations: Vec<Py<BaseRelocationData>>,
    ) -> Self {
        Self {
            struct_obj: r#struct,
            func_rva,
            override_rvas,
            relocations,
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            "func_rva" => Ok(self.func_rva.into_pyobject(py)?.into_any().unbind()),
            "override_rvas" => {
                let list = PyList::new(py, self.override_rvas.iter().copied())?;
                Ok(list.into_any().unbind())
            }
            "relocations" => {
                let list = PyList::new(
                    py,
                    self.relocations.iter().map(|r| r.clone_ref(py).into_any()),
                )?;
                Ok(list.into_any().unbind())
            }
            _ => Err(PyAttributeError::new_err(format!(
                "'FunctionOverrideDynamicRelocationData' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            "func_rva" => {
                self.func_rva = value.extract::<u64>()?;
            }
            "override_rvas" => {
                self.override_rvas = value.extract::<Vec<u64>>()?;
            }
            "relocations" => {
                self.relocations = value.extract::<Vec<Py<BaseRelocationData>>>()?;
            }
            _ => {
                return Err(PyAttributeError::new_err(format!(
                    "'FunctionOverrideDynamicRelocationData' object has no attribute '{name}'"
                )));
            }
        }
        let _ = py;
        Ok(())
    }
}

#[pyclass(name = "BddDynamicRelocationData", module = "pefile_rs")]
pub struct BddDynamicRelocationData {
    pub struct_obj: Py<Structure>,
}

#[pymethods]
impl BddDynamicRelocationData {
    #[new]
    fn new(r#struct: Py<Structure>) -> Self {
        Self {
            struct_obj: r#struct,
        }
    }

    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<Py<PyAny>> {
        match name {
            "struct" => Ok(self.struct_obj.clone_ref(py).into_any()),
            _ => Err(PyAttributeError::new_err(format!(
                "'BddDynamicRelocationData' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&mut self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        match name {
            "struct" => {
                self.struct_obj = value.extract::<Py<Structure>>()?;
            }
            _ => {
                return Err(PyAttributeError::new_err(format!(
                    "'BddDynamicRelocationData' object has no attribute '{name}'"
                )));
            }
        }
        let _ = py;
        Ok(())
    }
}

pub fn register_load_config(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<LoadConfigData>()?;
    module.add_class::<DynamicRelocationData>()?;
    module.add_class::<FunctionOverrideData>()?;
    module.add_class::<FunctionOverrideDynamicRelocationData>()?;
    module.add_class::<BddDynamicRelocationData>()?;

    let py = module.py();
    module.add(
        "__IMAGE_LOAD_CONFIG_DIRECTORY_format__",
        load_config_format_py(py, false)?,
    )?;
    module.add(
        "__IMAGE_LOAD_CONFIG_DIRECTORY64_format__",
        load_config_format_py(py, true)?,
    )?;
    module.add(
        "__IMAGE_DYNAMIC_RELOCATION_TABLE_format__",
        format_py(py, IMAGE_DYNAMIC_RELOCATION_TABLE_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_DYNAMIC_RELOCATION_format__",
        format_py(py, IMAGE_DYNAMIC_RELOCATION_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_DYNAMIC_RELOCATION64_format__",
        format_py(py, IMAGE_DYNAMIC_RELOCATION64_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_DYNAMIC_RELOCATION_V2_format__",
        format_py(py, IMAGE_DYNAMIC_RELOCATION_V2_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_DYNAMIC_RELOCATION64_V2_format__",
        format_py(py, IMAGE_DYNAMIC_RELOCATION64_V2_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION_format__",
        format_py(py, IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION_format__",
        format_py(py, IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION_format__",
        format_py(py, IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_FUNCTION_OVERRIDE_HEADER_format__",
        format_py(py, IMAGE_FUNCTION_OVERRIDE_HEADER_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION_format__",
        format_py(py, IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_BDD_INFO_format__",
        format_py(py, IMAGE_BDD_INFO_FORMAT)?,
    )?;
    module.add(
        "__IMAGE_BDD_DYNAMIC_RELOCATION_format__",
        format_py(py, IMAGE_BDD_DYNAMIC_RELOCATION_FORMAT)?,
    )?;

    Ok(())
}

impl PE {
    fn add_load_config_warning(&self, warning: String) {
        let inner = self.inner.lock().unwrap();
        inner.state.add_warning(warning);
    }

    fn load_config_pe_plus(&self) -> Option<bool> {
        let inner = self.inner.lock().unwrap();
        match inner.pe_type {
            Some(0x10B) => Some(false),
            Some(0x20B) => Some(true),
            _ => None,
        }
    }

    pub fn parse_directory_load_config_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Option<Py<LoadConfigData>>> {
        let _ = size;
        let is_pe_plus = match self.load_config_pe_plus() {
            Some(is_pe_plus) => is_pe_plus,
            None => {
                self.add_load_config_warning(LOAD_CONFIG_NON_PE.to_string());
                return Ok(None);
            }
        };
        let format = load_config_format(is_pe_plus);
        let load_config_dir_sz = self.get_dword_at_rva_impl(py, rva)?;

        let mut fields_counter = 0usize;
        let mut cumulative_sz = 0usize;
        for field in format.1 {
            fields_counter += 1;
            let (field_type, _) = field.split_once(',').unwrap();
            cumulative_sz += sizeof_type(field_type)?;
            if Some(cumulative_sz as u32) == load_config_dir_sz {
                break;
            }
        }
        let truncated_fields: Vec<String> = format.1[..fields_counter]
            .iter()
            .map(|field| field.to_string())
            .collect();
        let truncated_refs: Vec<&str> = truncated_fields.iter().map(|field| field.as_str()).collect();

        let data = match self.get_data_impl(py, rva, Some(cumulative_sz as u64)) {
            Ok(data) => data,
            Err(_) => {
                self.add_load_config_warning(format!(
                    "Invalid LOAD_CONFIG information. Can't read data at RVA: {rva:#x}"
                ));
                return Ok(None);
            }
        };
        let file_offset = match self.get_offset_from_rva_impl(py, rva) {
            Ok(offset) => offset,
            Err(_) => {
                self.add_load_config_warning(format!(
                    "Invalid LOAD_CONFIG information. Can't read data at RVA: {rva:#x}"
                ));
                return Ok(None);
            }
        };
        let load_config = match self.unpack_data(py, (format.0, &truncated_refs), &data, file_offset)? {
            Some(load_config) => load_config,
            None => return Ok(None),
        };

        let dynamic_relocations = if fields_counter >= 39 {
            let dvrt_offset = struct_field_u64(&load_config, py, "DynamicValueRelocTableOffset")?;
            let dvrt_section =
                struct_field_u64(&load_config, py, "DynamicValueRelocTableSection")?;
            self.parse_dynamic_relocations_impl(py, dvrt_offset, dvrt_section)?
        } else {
            None
        };

        Ok(Some(LoadConfigData::from_parts(
            py,
            load_config,
            dynamic_relocations,
        )?))
    }

    pub fn parse_dynamic_relocations_impl(
        &self,
        py: Python<'_>,
        dynamic_value_reloc_table_offset: u64,
        dynamic_value_reloc_table_section: u64,
    ) -> PyResult<Option<Vec<Py<PyAny>>>> {
        if dynamic_value_reloc_table_offset == 0 {
            return Ok(None);
        }
        if dynamic_value_reloc_table_section == 0 {
            return Ok(None);
        }
        let is_pe_plus = match self.load_config_pe_plus() {
            Some(is_pe_plus) => is_pe_plus,
            None => return Ok(None),
        };
        let sections = self.sections_vec(py);
        if dynamic_value_reloc_table_section as usize > sections.len() {
            return Ok(None);
        }
        let section = &sections[(dynamic_value_reloc_table_section - 1) as usize];
        let section_va = {
            let bound = section.bind(py);
            let borrowed = bound.borrow();
            let state = borrowed.state.lock().unwrap();
            state_get_u64(py, &state, "VirtualAddress")?
        };
        let mut rva = section_va + dynamic_value_reloc_table_offset;

        let table_data = match self.get_data_impl(py, rva, Some(8)) {
            Ok(data) => data,
            Err(_) => {
                self.add_load_config_warning(format!(
                    "Invalid IMAGE_DYNAMIC_RELOCATION_TABLE information. Can't read data at RVA: {rva:#x}"
                ));
                return Ok(None);
            }
        };
        let file_offset = match self.get_offset_from_rva_impl(py, rva) {
            Ok(offset) => offset,
            Err(_) => {
                self.add_load_config_warning(format!(
                    "Invalid IMAGE_DYNAMIC_RELOCATION_TABLE information. Can't read data at RVA: {rva:#x}"
                ));
                return Ok(None);
            }
        };
        let table = match self.unpack_data(py, IMAGE_DYNAMIC_RELOCATION_TABLE_FORMAT, &table_data, file_offset)? {
            Some(table) => table,
            None => {
                self.add_load_config_warning(format!(
                    "Invalid IMAGE_DYNAMIC_RELOCATION_TABLE information. Can't read data at RVA: {rva:#x}"
                ));
                return Ok(None);
            }
        };
        let (version, table_size) = {
            let borrowed = table.bind(py).borrow();
            let state = borrowed.state.lock().unwrap();
            (
                state_get_u64(py, &state, "Version")?,
                state_get_u64(py, &state, "Size")?,
            )
        };
        if version != 1 {
            self.add_load_config_warning(format!(
                "No parsing available for IMAGE_DYNAMIC_RELOCATION_TABLE.Version = {version}"
            ));
            return Ok(None);
        }

        rva += 8;
        let end = rva + table_size;
        let mut dynamic_relocations: Vec<Py<PyAny>> = Vec::new();

        while rva < end {
            let format = if is_pe_plus {
                IMAGE_DYNAMIC_RELOCATION64_FORMAT
            } else {
                IMAGE_DYNAMIC_RELOCATION_FORMAT
            };
            let rlc_size: u64 = if is_pe_plus { 12 } else { 8 };

            let data = match self.get_data_impl(py, rva, Some(rlc_size)) {
                Ok(data) => data,
                Err(_) => {
                    self.add_load_config_warning(format!(
                        "Invalid relocation information. Can't read data at RVA: {rva:#x}"
                    ));
                    break;
                }
            };
            let file_offset = match self.get_offset_from_rva_impl(py, rva) {
                Ok(offset) => offset,
                Err(_) => {
                    self.add_load_config_warning(format!(
                        "Invalid relocation information. Can't read data at RVA: {rva:#x}"
                    ));
                    break;
                }
            };
            let dynamic_rlc = match self.unpack_data(py, format, &data, file_offset)? {
                Some(dynamic_rlc) => dynamic_rlc,
                None => break,
            };
            let (symbol, size) = {
                let borrowed = dynamic_rlc.bind(py).borrow();
                let state = borrowed.state.lock().unwrap();
                (
                    state_get_u64(py, &state, "Symbol")?,
                    state_get_u64(py, &state, "BaseRelocSize")?,
                )
            };
            rva += rlc_size;

            if (3..=5).contains(&symbol) {
                let reloc_format = match symbol {
                    3 => IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT,
                    4 => IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION_FORMAT,
                    _ => IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION_FORMAT,
                };
                let relocations = self.parse_image_base_relocation_list_impl(
                    py,
                    rva,
                    size,
                    Some(format_tuple(reloc_format)),
                )?;
                let entry = Py::new(
                    py,
                    DynamicRelocationData {
                        struct_obj: dynamic_rlc,
                        symbol,
                        relocations,
                    },
                )?;
                dynamic_relocations.push(entry.into_any());
            } else if symbol == 7 {
                let (func_relocs, bdd_relocs) =
                    self.parse_function_override_data_impl(py, rva)?;
                let entry = Py::new(
                    py,
                    FunctionOverrideData {
                        struct_obj: dynamic_rlc,
                        symbol,
                        bdd_relocs,
                        func_relocs,
                    },
                )?;
                dynamic_relocations.push(entry.into_any());
            } else if symbol > 5 {
                let relocations =
                    self.parse_image_base_relocation_list_impl(py, rva, size, None)?;
                let entry = Py::new(
                    py,
                    DynamicRelocationData {
                        struct_obj: dynamic_rlc,
                        symbol,
                        relocations,
                    },
                )?;
                dynamic_relocations.push(entry.into_any());
            }

            rva += size;
        }

        Ok(Some(dynamic_relocations))
    }

    pub fn parse_function_override_data_impl(
        &self,
        py: Python<'_>,
        rva: u64,
    ) -> PyResult<(
        Vec<Py<FunctionOverrideDynamicRelocationData>>,
        Vec<Py<BddDynamicRelocationData>>,
    )> {
        let mut func_relocs: Vec<Py<FunctionOverrideDynamicRelocationData>> = Vec::new();
        let mut bdd_relocs: Vec<Py<BddDynamicRelocationData>> = Vec::new();

        let mut cur_rva = rva;
        let header_data = self.get_data_impl(py, cur_rva, Some(4))?;
        let header_offset = self.get_offset_from_rva_impl(py, cur_rva)?;
        let func_header = match self.unpack_data(
            py,
            IMAGE_FUNCTION_OVERRIDE_HEADER_FORMAT,
            &header_data,
            header_offset,
        )? {
            Some(func_header) => func_header,
            None => {
                self.add_load_config_warning(format!(
                    "Invalid function override header. Can't read data at RVA: {cur_rva:#x}"
                ));
                return Ok((func_relocs, bdd_relocs));
            }
        };
        let func_override_size = struct_field_u64(&func_header, py, "FuncOverrideSize")?;
        cur_rva += 4;
        let func_end = cur_rva + func_override_size;

        while cur_rva < func_end {
            let info_data = self.get_data_impl(py, cur_rva, Some(16))?;
            let info_offset = self.get_offset_from_rva_impl(py, cur_rva)?;
            let func_info = match self.unpack_data(
                py,
                IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION_FORMAT,
                &info_data,
                info_offset,
            )? {
                Some(func_info) => func_info,
                None => {
                    self.add_load_config_warning(format!(
                        "Invalid function override info. Can't read data at RVA: {cur_rva:#x}"
                    ));
                    return Ok((func_relocs, bdd_relocs));
                }
            };
            let (original_rva, rva_size, base_reloc_size) = {
                let borrowed = func_info.bind(py).borrow();
                let state = borrowed.state.lock().unwrap();
                (
                    state_get_u64(py, &state, "OriginalRva")?,
                    state_get_u64(py, &state, "RvaSize")?,
                    state_get_u64(py, &state, "BaseRelocSize")?,
                )
            };
            cur_rva += 16;

            let mut override_rvas: Vec<u64> = Vec::new();
            for _ in 0..rva_size / 4 {
                let data = self.get_data_impl(py, cur_rva, Some(4))?;
                let value = crate::pe::get_dword_from_data(&data, 0).ok_or_else(|| {
                    crate::errors::pe_format_error(&format!(
                        "Invalid function override data at RVA: {cur_rva:#x}"
                    ))
                })?;
                override_rvas.push(value as u64);
                cur_rva += 4;
            }

            let relocations =
                self.parse_image_base_relocation_list_impl(py, cur_rva, base_reloc_size, None)?;
            cur_rva += base_reloc_size;

            func_relocs.push(Py::new(
                py,
                FunctionOverrideDynamicRelocationData {
                    struct_obj: func_info,
                    func_rva: original_rva,
                    override_rvas,
                    relocations,
                },
            )?);
        }

        let bdd_info_data = self.get_data_impl(py, cur_rva, Some(8))?;
        let bdd_info_offset = self.get_offset_from_rva_impl(py, cur_rva)?;
        let bdd_info = match self.unpack_data(
            py,
            IMAGE_BDD_INFO_FORMAT,
            &bdd_info_data,
            bdd_info_offset,
        )? {
            Some(bdd_info) => bdd_info,
            None => {
                self.add_load_config_warning(format!(
                    "Invalid bdd info. Can't read data at RVA: {cur_rva:#x}"
                ));
                return Ok((func_relocs, bdd_relocs));
            }
        };
        let bdd_size = struct_field_u64(&bdd_info, py, "BDDSize")?;
        cur_rva += 8;

        for _ in 0..bdd_size / 8 {
            let bdd_data = self.get_data_impl(py, cur_rva, Some(8))?;
            let bdd_offset = self.get_offset_from_rva_impl(py, cur_rva)?;
            let bdd_reloc = match self.unpack_data(
                py,
                IMAGE_BDD_DYNAMIC_RELOCATION_FORMAT,
                &bdd_data,
                bdd_offset,
            )? {
                Some(bdd_reloc) => bdd_reloc,
                None => {
                    self.add_load_config_warning(format!(
                        "Invalid bdd dynamic relocation. Can't read data at RVA: {cur_rva:#x}"
                    ));
                    return Ok((func_relocs, bdd_relocs));
                }
            };
            cur_rva += 8;
            bdd_relocs.push(Py::new(
                py,
                BddDynamicRelocationData {
                    struct_obj: bdd_reloc,
                },
            )?);
        }

        Ok((func_relocs, bdd_relocs))
    }
}
