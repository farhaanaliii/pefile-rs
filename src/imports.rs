use std::collections::HashMap;
use std::sync::Mutex;

use pyo3::exceptions::{PyAttributeError, PyTypeError, PyUnicodeDecodeError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyList};

use crate::errors::pe_format_error;
use crate::pe::{get_string_from_data, get_word_from_data, PE};
use crate::structure::Structure;

pub const MAX_IMPORT_SYMBOLS: u64 = 8192;
pub const MAX_DLL_LENGTH: u64 = 512;
pub const MAX_IMPORT_NAME_LENGTH: u64 = 512;
pub const IMAGE_ORDINAL_FLAG: u64 = 0x80000000;
pub const IMAGE_ORDINAL_FLAG64: u64 = 0x8000000000000000;

pub static IMAGE_IMPORT_DESCRIPTOR_FORMAT: (&str, &[&str]) = (
    "IMAGE_IMPORT_DESCRIPTOR",
    &[
        "I,OriginalFirstThunk,Characteristics",
        "I,TimeDateStamp",
        "I,ForwarderChain",
        "I,Name",
        "I,FirstThunk",
    ],
);

pub static IMAGE_DELAY_IMPORT_DESCRIPTOR_FORMAT: (&str, &[&str]) = (
    "IMAGE_DELAY_IMPORT_DESCRIPTOR",
    &[
        "I,grAttrs",
        "I,szName",
        "I,phmod",
        "I,pIAT",
        "I,pINT",
        "I,pBoundIAT",
        "I,pUnloadIAT",
        "I,dwTimeStamp",
    ],
);

pub static IMAGE_THUNK_DATA_FORMAT: (&str, &[&str]) = (
    "IMAGE_THUNK_DATA",
    &["I,ForwarderString,Function,Ordinal,AddressOfData"],
);

pub static IMAGE_THUNK_DATA64_FORMAT: (&str, &[&str]) = (
    "IMAGE_THUNK_DATA",
    &["Q,ForwarderString,Function,Ordinal,AddressOfData"],
);

fn format_u64_hex(value: u64) -> String {
    format!("{value:#x}")
}

fn add_warning(pe: &PE, warning: String) {
    let inner = pe.inner.lock().unwrap();
    inner.state.add_warning(warning);
}

fn pe_type(pe: &PE) -> Option<u32> {
    pe.inner.lock().unwrap().pe_type
}

fn optional_header_u64(py: Python<'_>, pe: &PE, field: &str) -> PyResult<u64> {
    let opt = {
        let inner = pe.inner.lock().unwrap();
        inner.optional_header.clone()
    };
    match opt {
        Some(opt) => {
            let value: u64 = opt.bind(py).getattr(field)?.extract()?;
            Ok(value)
        }
        None => Err(PyAttributeError::new_err(
            "'NoneType' object has no attribute 'OPTIONAL_HEADER'",
        )),
    }
}

fn data_len(pe: &PE) -> usize {
    pe.inner.lock().unwrap().state.data_len()
}

fn max_repeated_import_addresses(pe: &PE) -> u64 {
    pe.inner.lock().unwrap().max_repeated_import_addresses
}

/// The message carried by a PEFormatError, if `err` is one.
fn pe_format_error_value(py: Python<'_>, err: &PyErr) -> Option<String> {
    err.value(py)
        .getattr("value")
        .ok()?
        .extract::<String>()
        .ok()
}

fn is_pe_format_error(py: Python<'_>, err: &PyErr) -> bool {
    pe_format_error_value(py, err).is_some()
}

pub fn pe_format_error_message(py: Python<'_>, err: &PyErr) -> Option<String> {
    pe_format_error_value(py, err)
}

pub(crate) fn get_string_at_rva_rs(
    pe: &PE,
    py: Python<'_>,
    rva: u64,
    max_length: u64,
) -> PyResult<Option<Vec<u8>>> {
    let section = pe.get_section_by_rva_impl(py, rva)?;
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
                let inner = pe.inner.lock().unwrap();
                inner.state.data_clone()
            };
            let start = rva as usize;
            if start >= data.len() {
                return Ok(Some(Vec::new()));
            }
            let end = (start + max_length as usize).min(data.len());
            Ok(Some(get_string_from_data(0, &data[start..end])))
        }
    }
}

const ALLOWED_FILENAME: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~+,.;=[]:";
const ALLOWED_FUNCTION_NAME: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const ALLOWED_FUNCTION_NAME_EXTRA: &[u8] = b"$%&().:<>?@[]_";

fn is_valid_dos_filename(s: Option<&[u8]>) -> bool {
    match s {
        Some(s) => s
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .iter()
            .all(|c| ALLOWED_FILENAME.contains(c) || **c == b'\\' || **c == b'/'),
        None => false,
    }
}

fn is_valid_function_name(s: Option<&[u8]>) -> bool {
    match s {
        Some(s) => s
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .iter()
            .all(|c| ALLOWED_FUNCTION_NAME.contains(c) || ALLOWED_FUNCTION_NAME_EXTRA.contains(c)),
        None => false,
    }
}

fn struct_u64(py: Python<'_>, s: &Py<Structure>, name: &str) -> PyResult<u64> {
    s.bind(py).getattr(name)?.extract::<u64>()
}

fn struct_all_zeroes(py: Python<'_>, s: &Py<Structure>) -> PyResult<bool> {
    s.bind(py).call_method0("all_zeroes")?.extract::<bool>()
}

fn struct_file_offset(py: Python<'_>, s: &Py<Structure>) -> PyResult<Option<u64>> {
    s.bind(py).call_method0("get_file_offset")?.extract::<Option<u64>>()
}

fn decode_dll_name(dll: &[u8]) -> PyResult<String> {
    match std::str::from_utf8(dll) {
        Ok(s) => Ok(s.to_string()),
        Err(err) => Err(PyUnicodeDecodeError::new_err((
            "utf-8",
            dll.to_vec(),
            err.valid_up_to(),
            err.valid_up_to() + 1,
            "invalid utf-8",
        ))),
    }
}

static OLEAUT32_ORDS: &[(u32, &[u8])] = &[
    (2, b"SysAllocString"),
    (3, b"SysReAllocString"),
    (4, b"SysAllocStringLen"),
    (5, b"SysReAllocStringLen"),
    (6, b"SysFreeString"),
    (7, b"SysStringLen"),
    (8, b"VariantInit"),
    (9, b"VariantClear"),
    (10, b"VariantCopy"),
    (11, b"VariantCopyInd"),
    (12, b"VariantChangeType"),
    (13, b"VariantTimeToDosDateTime"),
    (14, b"DosDateTimeToVariantTime"),
    (15, b"SafeArrayCreate"),
    (16, b"SafeArrayDestroy"),
    (17, b"SafeArrayGetDim"),
    (18, b"SafeArrayGetElemsize"),
    (19, b"SafeArrayGetUBound"),
    (20, b"SafeArrayGetLBound"),
    (21, b"SafeArrayLock"),
    (22, b"SafeArrayUnlock"),
    (23, b"SafeArrayAccessData"),
    (24, b"SafeArrayUnaccessData"),
    (25, b"SafeArrayGetElement"),
    (26, b"SafeArrayPutElement"),
    (27, b"SafeArrayCopy"),
    (28, b"DispGetParam"),
    (29, b"DispGetIDsOfNames"),
    (30, b"DispInvoke"),
    (31, b"CreateDispTypeInfo"),
    (32, b"CreateStdDispatch"),
    (33, b"RegisterActiveObject"),
    (34, b"RevokeActiveObject"),
    (35, b"GetActiveObject"),
    (36, b"SafeArrayAllocDescriptor"),
    (37, b"SafeArrayAllocData"),
    (38, b"SafeArrayDestroyDescriptor"),
    (39, b"SafeArrayDestroyData"),
    (40, b"SafeArrayRedim"),
    (41, b"SafeArrayAllocDescriptorEx"),
    (42, b"SafeArrayCreateEx"),
    (43, b"SafeArrayCreateVectorEx"),
    (44, b"SafeArraySetRecordInfo"),
    (45, b"SafeArrayGetRecordInfo"),
    (46, b"VarParseNumFromStr"),
    (47, b"VarNumFromParseNum"),
    (48, b"VarI2FromUI1"),
    (49, b"VarI2FromI4"),
    (50, b"VarI2FromR4"),
    (51, b"VarI2FromR8"),
    (52, b"VarI2FromCy"),
    (53, b"VarI2FromDate"),
    (54, b"VarI2FromStr"),
    (55, b"VarI2FromDisp"),
    (56, b"VarI2FromBool"),
    (57, b"SafeArraySetIID"),
    (58, b"VarI4FromUI1"),
    (59, b"VarI4FromI2"),
    (60, b"VarI4FromR4"),
    (61, b"VarI4FromR8"),
    (62, b"VarI4FromCy"),
    (63, b"VarI4FromDate"),
    (64, b"VarI4FromStr"),
    (65, b"VarI4FromDisp"),
    (66, b"VarI4FromBool"),
    (67, b"SafeArrayGetIID"),
    (68, b"VarR4FromUI1"),
    (69, b"VarR4FromI2"),
    (70, b"VarR4FromI4"),
    (71, b"VarR4FromR8"),
    (72, b"VarR4FromCy"),
    (73, b"VarR4FromDate"),
    (74, b"VarR4FromStr"),
    (75, b"VarR4FromDisp"),
    (76, b"VarR4FromBool"),
    (77, b"SafeArrayGetVartype"),
    (78, b"VarR8FromUI1"),
    (79, b"VarR8FromI2"),
    (80, b"VarR8FromI4"),
    (81, b"VarR8FromR4"),
    (82, b"VarR8FromCy"),
    (83, b"VarR8FromDate"),
    (84, b"VarR8FromStr"),
    (85, b"VarR8FromDisp"),
    (86, b"VarR8FromBool"),
    (87, b"VarFormat"),
    (88, b"VarDateFromUI1"),
    (89, b"VarDateFromI2"),
    (90, b"VarDateFromI4"),
    (91, b"VarDateFromR4"),
    (92, b"VarDateFromR8"),
    (93, b"VarDateFromCy"),
    (94, b"VarDateFromStr"),
    (95, b"VarDateFromDisp"),
    (96, b"VarDateFromBool"),
    (97, b"VarFormatDateTime"),
    (98, b"VarCyFromUI1"),
    (99, b"VarCyFromI2"),
    (100, b"VarCyFromI4"),
    (101, b"VarCyFromR4"),
    (102, b"VarCyFromR8"),
    (103, b"VarCyFromDate"),
    (104, b"VarCyFromStr"),
    (105, b"VarCyFromDisp"),
    (106, b"VarCyFromBool"),
    (107, b"VarFormatNumber"),
    (108, b"VarBstrFromUI1"),
    (109, b"VarBstrFromI2"),
    (110, b"VarBstrFromI4"),
    (111, b"VarBstrFromR4"),
    (112, b"VarBstrFromR8"),
    (113, b"VarBstrFromCy"),
    (114, b"VarBstrFromDate"),
    (115, b"VarBstrFromDisp"),
    (116, b"VarBstrFromBool"),
    (117, b"VarFormatPercent"),
    (118, b"VarBoolFromUI1"),
    (119, b"VarBoolFromI2"),
    (120, b"VarBoolFromI4"),
    (121, b"VarBoolFromR4"),
    (122, b"VarBoolFromR8"),
    (123, b"VarBoolFromDate"),
    (124, b"VarBoolFromCy"),
    (125, b"VarBoolFromStr"),
    (126, b"VarBoolFromDisp"),
    (127, b"VarFormatCurrency"),
    (128, b"VarWeekdayName"),
    (129, b"VarMonthName"),
    (130, b"VarUI1FromI2"),
    (131, b"VarUI1FromI4"),
    (132, b"VarUI1FromR4"),
    (133, b"VarUI1FromR8"),
    (134, b"VarUI1FromCy"),
    (135, b"VarUI1FromDate"),
    (136, b"VarUI1FromStr"),
    (137, b"VarUI1FromDisp"),
    (138, b"VarUI1FromBool"),
    (139, b"VarFormatFromTokens"),
    (140, b"VarTokenizeFormatString"),
    (141, b"VarAdd"),
    (142, b"VarAnd"),
    (143, b"VarDiv"),
    (144, b"BSTR_UserFree64"),
    (145, b"BSTR_UserMarshal64"),
    (146, b"DispCallFunc"),
    (147, b"VariantChangeTypeEx"),
    (148, b"SafeArrayPtrOfIndex"),
    (149, b"SysStringByteLen"),
    (150, b"SysAllocStringByteLen"),
    (151, b"BSTR_UserSize64"),
    (152, b"VarEqv"),
    (153, b"VarIdiv"),
    (154, b"VarImp"),
    (155, b"VarMod"),
    (156, b"VarMul"),
    (157, b"VarOr"),
    (158, b"VarPow"),
    (159, b"VarSub"),
    (160, b"CreateTypeLib"),
    (161, b"LoadTypeLib"),
    (162, b"LoadRegTypeLib"),
    (163, b"RegisterTypeLib"),
    (164, b"QueryPathOfRegTypeLib"),
    (165, b"LHashValOfNameSys"),
    (166, b"LHashValOfNameSysA"),
    (167, b"VarXor"),
    (168, b"VarAbs"),
    (169, b"VarFix"),
    (170, b"OaBuildVersion"),
    (171, b"ClearCustData"),
    (172, b"VarInt"),
    (173, b"VarNeg"),
    (174, b"VarNot"),
    (175, b"VarRound"),
    (176, b"VarCmp"),
    (177, b"VarDecAdd"),
    (178, b"VarDecDiv"),
    (179, b"VarDecMul"),
    (180, b"CreateTypeLib2"),
    (181, b"VarDecSub"),
    (182, b"VarDecAbs"),
    (183, b"LoadTypeLibEx"),
    (184, b"SystemTimeToVariantTime"),
    (185, b"VariantTimeToSystemTime"),
    (186, b"UnRegisterTypeLib"),
    (187, b"VarDecFix"),
    (188, b"VarDecInt"),
    (189, b"VarDecNeg"),
    (190, b"VarDecFromUI1"),
    (191, b"VarDecFromI2"),
    (192, b"VarDecFromI4"),
    (193, b"VarDecFromR4"),
    (194, b"VarDecFromR8"),
    (195, b"VarDecFromDate"),
    (196, b"VarDecFromCy"),
    (197, b"VarDecFromStr"),
    (198, b"VarDecFromDisp"),
    (199, b"VarDecFromBool"),
    (200, b"GetErrorInfo"),
    (201, b"SetErrorInfo"),
    (202, b"CreateErrorInfo"),
    (203, b"VarDecRound"),
    (204, b"VarDecCmp"),
    (205, b"VarI2FromI1"),
    (206, b"VarI2FromUI2"),
    (207, b"VarI2FromUI4"),
    (208, b"VarI2FromDec"),
    (209, b"VarI4FromI1"),
    (210, b"VarI4FromUI2"),
    (211, b"VarI4FromUI4"),
    (212, b"VarI4FromDec"),
    (213, b"VarR4FromI1"),
    (214, b"VarR4FromUI2"),
    (215, b"VarR4FromUI4"),
    (216, b"VarR4FromDec"),
    (217, b"VarR8FromI1"),
    (218, b"VarR8FromUI2"),
    (219, b"VarR8FromUI4"),
    (220, b"VarR8FromDec"),
    (221, b"VarDateFromI1"),
    (222, b"VarDateFromUI2"),
    (223, b"VarDateFromUI4"),
    (224, b"VarDateFromDec"),
    (225, b"VarCyFromI1"),
    (226, b"VarCyFromUI2"),
    (227, b"VarCyFromUI4"),
    (228, b"VarCyFromDec"),
    (229, b"VarBstrFromI1"),
    (230, b"VarBstrFromUI2"),
    (231, b"VarBstrFromUI4"),
    (232, b"VarBstrFromDec"),
    (233, b"VarBoolFromI1"),
    (234, b"VarBoolFromUI2"),
    (235, b"VarBoolFromUI4"),
    (236, b"VarBoolFromDec"),
    (237, b"VarUI1FromI1"),
    (238, b"VarUI1FromUI2"),
    (239, b"VarUI1FromUI4"),
    (240, b"VarUI1FromDec"),
    (241, b"VarDecFromI1"),
    (242, b"VarDecFromUI2"),
    (243, b"VarDecFromUI4"),
    (244, b"VarI1FromUI1"),
    (245, b"VarI1FromI2"),
    (246, b"VarI1FromI4"),
    (247, b"VarI1FromR4"),
    (248, b"VarI1FromR8"),
    (249, b"VarI1FromDate"),
    (250, b"VarI1FromCy"),
    (251, b"VarI1FromStr"),
    (252, b"VarI1FromDisp"),
    (253, b"VarI1FromBool"),
    (254, b"VarI1FromUI2"),
    (255, b"VarI1FromUI4"),
    (256, b"VarI1FromDec"),
    (257, b"VarUI2FromUI1"),
    (258, b"VarUI2FromI2"),
    (259, b"VarUI2FromI4"),
    (260, b"VarUI2FromR4"),
    (261, b"VarUI2FromR8"),
    (262, b"VarUI2FromDate"),
    (263, b"VarUI2FromCy"),
    (264, b"VarUI2FromStr"),
    (265, b"VarUI2FromDisp"),
    (266, b"VarUI2FromBool"),
    (267, b"VarUI2FromI1"),
    (268, b"VarUI2FromUI4"),
    (269, b"VarUI2FromDec"),
    (270, b"VarUI4FromUI1"),
    (271, b"VarUI4FromI2"),
    (272, b"VarUI4FromI4"),
    (273, b"VarUI4FromR4"),
    (274, b"VarUI4FromR8"),
    (275, b"VarUI4FromDate"),
    (276, b"VarUI4FromCy"),
    (277, b"VarUI4FromStr"),
    (278, b"VarUI4FromDisp"),
    (279, b"VarUI4FromBool"),
    (280, b"VarUI4FromI1"),
    (281, b"VarUI4FromUI2"),
    (282, b"VarUI4FromDec"),
    (283, b"BSTR_UserSize"),
    (284, b"BSTR_UserMarshal"),
    (285, b"BSTR_UserUnmarshal"),
    (286, b"BSTR_UserFree"),
    (287, b"VARIANT_UserSize"),
    (288, b"VARIANT_UserMarshal"),
    (289, b"VARIANT_UserUnmarshal"),
    (290, b"VARIANT_UserFree"),
    (291, b"LPSAFEARRAY_UserSize"),
    (292, b"LPSAFEARRAY_UserMarshal"),
    (293, b"LPSAFEARRAY_UserUnmarshal"),
    (294, b"LPSAFEARRAY_UserFree"),
    (295, b"LPSAFEARRAY_Size"),
    (296, b"LPSAFEARRAY_Marshal"),
    (297, b"LPSAFEARRAY_Unmarshal"),
    (298, b"VarDecCmpR8"),
    (299, b"VarCyAdd"),
    (300, b"BSTR_UserUnmarshal64"),
    (301, b"DllCanUnloadNow"),
    (302, b"DllGetClassObject"),
    (303, b"VarCyMul"),
    (304, b"VarCyMulI4"),
    (305, b"VarCySub"),
    (306, b"VarCyAbs"),
    (307, b"VarCyFix"),
    (308, b"VarCyInt"),
    (309, b"VarCyNeg"),
    (310, b"VarCyRound"),
    (311, b"VarCyCmp"),
    (312, b"VarCyCmpR8"),
    (313, b"VarBstrCat"),
    (314, b"VarBstrCmp"),
    (315, b"VarR8Pow"),
    (316, b"VarR4CmpR8"),
    (317, b"VarR8Round"),
    (318, b"VarCat"),
    (319, b"VarDateFromUdateEx"),
    (320, b"DllRegisterServer"),
    (321, b"DllUnregisterServer"),
    (322, b"GetRecordInfoFromGuids"),
    (323, b"GetRecordInfoFromTypeInfo"),
    (324, b"LPSAFEARRAY_UserFree64"),
    (325, b"SetVarConversionLocaleSetting"),
    (326, b"GetVarConversionLocaleSetting"),
    (327, b"SetOaNoCache"),
    (328, b"LPSAFEARRAY_UserMarshal64"),
    (329, b"VarCyMulI8"),
    (330, b"VarDateFromUdate"),
    (331, b"VarUdateFromDate"),
    (332, b"GetAltMonthNames"),
    (333, b"VarI8FromUI1"),
    (334, b"VarI8FromI2"),
    (335, b"VarI8FromR4"),
    (336, b"VarI8FromR8"),
    (337, b"VarI8FromCy"),
    (338, b"VarI8FromDate"),
    (339, b"VarI8FromStr"),
    (340, b"VarI8FromDisp"),
    (341, b"VarI8FromBool"),
    (342, b"VarI8FromI1"),
    (343, b"VarI8FromUI2"),
    (344, b"VarI8FromUI4"),
    (345, b"VarI8FromDec"),
    (346, b"VarI2FromI8"),
    (347, b"VarI2FromUI8"),
    (348, b"VarI4FromI8"),
    (349, b"VarI4FromUI8"),
    (350, b"LPSAFEARRAY_UserSize64"),
    (351, b"LPSAFEARRAY_UserUnmarshal64"),
    (352, b"OACreateTypeLib2"),
    (353, b"SafeArrayAddRef"),
    (354, b"SafeArrayReleaseData"),
    (355, b"SafeArrayReleaseDescriptor"),
    (356, b"SysAddRefString"),
    (357, b"SysReleaseString"),
    (358, b"VARIANT_UserFree64"),
    (359, b"VARIANT_UserMarshal64"),
    (360, b"VarR4FromI8"),
    (361, b"VarR4FromUI8"),
    (362, b"VarR8FromI8"),
    (363, b"VarR8FromUI8"),
    (364, b"VarDateFromI8"),
    (365, b"VarDateFromUI8"),
    (366, b"VarCyFromI8"),
    (367, b"VarCyFromUI8"),
    (368, b"VarBstrFromI8"),
    (369, b"VarBstrFromUI8"),
    (370, b"VarBoolFromI8"),
    (371, b"VarBoolFromUI8"),
    (372, b"VarUI1FromI8"),
    (373, b"VarUI1FromUI8"),
    (374, b"VarDecFromI8"),
    (375, b"VarDecFromUI8"),
    (376, b"VarI1FromI8"),
    (377, b"VarI1FromUI8"),
    (378, b"VarUI2FromI8"),
    (379, b"VarUI2FromUI8"),
    (380, b"VARIANT_UserSize64"),
    (381, b"VARIANT_UserUnmarshal64"),
    (401, b"OleLoadPictureEx"),
    (402, b"OleLoadPictureFileEx"),
    (411, b"SafeArrayCreateVector"),
    (412, b"SafeArrayCopyData"),
    (413, b"VectorFromBstr"),
    (414, b"BstrFromVector"),
    (415, b"OleIconToCursor"),
    (416, b"OleCreatePropertyFrameIndirect"),
    (417, b"OleCreatePropertyFrame"),
    (418, b"OleLoadPicture"),
    (419, b"OleCreatePictureIndirect"),
    (420, b"OleCreateFontIndirect"),
    (421, b"OleTranslateColor"),
    (422, b"OleLoadPictureFile"),
    (423, b"OleSavePictureFile"),
    (424, b"OleLoadPicturePath"),
    (425, b"VarUI4FromI8"),
    (426, b"VarUI4FromUI8"),
    (427, b"VarI8FromUI8"),
    (428, b"VarUI8FromI8"),
    (429, b"VarUI8FromUI1"),
    (430, b"VarUI8FromI2"),
    (431, b"VarUI8FromR4"),
    (432, b"VarUI8FromR8"),
    (433, b"VarUI8FromCy"),
    (434, b"VarUI8FromDate"),
    (435, b"VarUI8FromStr"),
    (436, b"VarUI8FromDisp"),
    (437, b"VarUI8FromBool"),
    (438, b"VarUI8FromI1"),
    (439, b"VarUI8FromUI2"),
    (440, b"VarUI8FromUI4"),
    (441, b"VarUI8FromDec"),
    (442, b"RegisterTypeLibForUser"),
    (443, b"UnRegisterTypeLibForUser"),
    (444, b"OaEnablePerUserTLibRegistration"),
    (445, b"HWND_UserFree"),
    (446, b"HWND_UserMarshal"),
    (447, b"HWND_UserSize"),
    (448, b"HWND_UserUnmarshal"),
    (449, b"HWND_UserFree64"),
    (450, b"HWND_UserMarshal64"),
    (451, b"HWND_UserSize64"),
    (452, b"HWND_UserUnmarshal64"),
    (500, b"OACleanup"),
];

static WS2_32_ORDS: &[(u32, &[u8])] = &[
    (1, b"accept"),
    (2, b"bind"),
    (3, b"closesocket"),
    (4, b"connect"),
    (5, b"getpeername"),
    (6, b"getsockname"),
    (7, b"getsockopt"),
    (8, b"htonl"),
    (9, b"htons"),
    (10, b"ioctlsocket"),
    (11, b"inet_addr"),
    (12, b"inet_ntoa"),
    (13, b"listen"),
    (14, b"ntohl"),
    (15, b"ntohs"),
    (16, b"recv"),
    (17, b"recvfrom"),
    (18, b"select"),
    (19, b"send"),
    (20, b"sendto"),
    (21, b"setsockopt"),
    (22, b"shutdown"),
    (23, b"socket"),
    (24, b"WSApSetPostRoutine"),
    (25, b"FreeAddrInfoEx"),
    (26, b"FreeAddrInfoExW"),
    (27, b"FreeAddrInfoW"),
    (28, b"GetAddrInfoExA"),
    (29, b"GetAddrInfoExCancel"),
    (30, b"GetAddrInfoExOverlappedResult"),
    (31, b"GetAddrInfoExW"),
    (32, b"GetAddrInfoW"),
    (33, b"GetHostNameW"),
    (34, b"GetNameInfoW"),
    (35, b"InetNtopW"),
    (36, b"InetPtonW"),
    (37, b"ProcessSocketNotifications"),
    (38, b"SetAddrInfoExA"),
    (39, b"SetAddrInfoExW"),
    (40, b"WPUCompleteOverlappedRequest"),
    (41, b"WPUGetProviderPathEx"),
    (42, b"WSAAccept"),
    (43, b"WSAAddressToStringA"),
    (44, b"WSAAddressToStringW"),
    (45, b"WSAAdvertiseProvider"),
    (46, b"WSACloseEvent"),
    (47, b"WSAConnect"),
    (48, b"WSAConnectByList"),
    (49, b"WSAConnectByNameA"),
    (50, b"WSAConnectByNameW"),
    (51, b"gethostbyaddr"),
    (52, b"gethostbyname"),
    (53, b"getprotobyname"),
    (54, b"getprotobynumber"),
    (55, b"getservbyname"),
    (56, b"getservbyport"),
    (57, b"gethostname"),
    (58, b"WSACreateEvent"),
    (59, b"WSADuplicateSocketA"),
    (60, b"WSADuplicateSocketW"),
    (61, b"WSAEnumNameSpaceProvidersA"),
    (62, b"WSAEnumNameSpaceProvidersExA"),
    (63, b"WSAEnumNameSpaceProvidersExW"),
    (64, b"WSAEnumNameSpaceProvidersW"),
    (65, b"WSAEnumNetworkEvents"),
    (66, b"WSAEnumProtocolsA"),
    (67, b"WSAEnumProtocolsW"),
    (68, b"WSAEventSelect"),
    (69, b"WSAGetOverlappedResult"),
    (70, b"WSAGetQOSByName"),
    (71, b"WSAGetServiceClassInfoA"),
    (72, b"WSAGetServiceClassInfoW"),
    (73, b"WSAGetServiceClassNameByClassIdA"),
    (74, b"WSAGetServiceClassNameByClassIdW"),
    (75, b"WSAHtonl"),
    (76, b"WSAHtons"),
    (77, b"WSAInstallServiceClassA"),
    (78, b"WSAInstallServiceClassW"),
    (79, b"WSAIoctl"),
    (80, b"WSAJoinLeaf"),
    (81, b"WSALookupServiceBeginA"),
    (82, b"WSALookupServiceBeginW"),
    (83, b"WSALookupServiceEnd"),
    (84, b"WSALookupServiceNextA"),
    (85, b"WSALookupServiceNextW"),
    (86, b"WSANSPIoctl"),
    (87, b"WSANtohl"),
    (88, b"WSANtohs"),
    (89, b"WSAPoll"),
    (90, b"WSAProviderCompleteAsyncCall"),
    (91, b"WSAProviderConfigChange"),
    (92, b"WSARecv"),
    (93, b"WSARecvDisconnect"),
    (94, b"WSARecvFrom"),
    (95, b"WSARemoveServiceClass"),
    (96, b"WSAResetEvent"),
    (97, b"WSASend"),
    (98, b"WSASendDisconnect"),
    (99, b"WSASendMsg"),
    (100, b"WSASendTo"),
    (101, b"WSAAsyncSelect"),
    (102, b"WSAAsyncGetHostByAddr"),
    (103, b"WSAAsyncGetHostByName"),
    (104, b"WSAAsyncGetProtoByNumber"),
    (105, b"WSAAsyncGetProtoByName"),
    (106, b"WSAAsyncGetServByPort"),
    (107, b"WSAAsyncGetServByName"),
    (108, b"WSACancelAsyncRequest"),
    (109, b"WSASetBlockingHook"),
    (110, b"WSAUnhookBlockingHook"),
    (111, b"WSAGetLastError"),
    (112, b"WSASetLastError"),
    (113, b"WSACancelBlockingCall"),
    (114, b"WSAIsBlocking"),
    (115, b"WSAStartup"),
    (116, b"WSACleanup"),
    (117, b"WSASetEvent"),
    (118, b"WSASetServiceA"),
    (119, b"WSASetServiceW"),
    (120, b"WSASocketA"),
    (121, b"WSASocketW"),
    (122, b"WSAStringToAddressA"),
    (123, b"WSAStringToAddressW"),
    (124, b"WSAUnadvertiseProvider"),
    (125, b"WSAWaitForMultipleEvents"),
    (126, b"WSCDeinstallProvider"),
    (127, b"WSCDeinstallProvider32"),
    (128, b"WSCDeinstallProviderEx"),
    (129, b"WSCEnableNSProvider"),
    (130, b"WSCEnableNSProvider32"),
    (131, b"WSCEnumNameSpaceProviders32"),
    (132, b"WSCEnumNameSpaceProvidersEx32"),
    (133, b"WSCEnumProtocols"),
    (134, b"WSCEnumProtocols32"),
    (135, b"WSCEnumProtocolsEx"),
    (136, b"WSCGetApplicationCategory"),
    (137, b"WSCGetApplicationCategoryEx"),
    (138, b"WSCGetProviderInfo"),
    (139, b"WSCGetProviderInfo32"),
    (140, b"WSCGetProviderPath"),
    (141, b"WSCGetProviderPath32"),
    (142, b"WSCInstallNameSpace"),
    (143, b"WSCInstallNameSpace32"),
    (144, b"WSCInstallNameSpaceEx"),
    (145, b"WSCInstallNameSpaceEx2"),
    (146, b"WSCInstallNameSpaceEx32"),
    (147, b"WSCInstallProvider"),
    (148, b"WSCInstallProvider64_32"),
    (149, b"WSCInstallProviderAndChains64_32"),
    (150, b"WSCInstallProviderEx"),
    (151, b"__WSAFDIsSet"),
    (152, b"WSCSetApplicationCategory"),
    (153, b"WSCSetApplicationCategoryEx"),
    (154, b"WSCSetProviderInfo"),
    (155, b"WSCSetProviderInfo32"),
    (156, b"WSCUnInstallNameSpace"),
    (157, b"WSCUnInstallNameSpace32"),
    (158, b"WSCUnInstallNameSpaceEx2"),
    (159, b"WSCUpdateProvider"),
    (160, b"WSCUpdateProvider32"),
    (161, b"WSCUpdateProviderEx"),
    (162, b"WSCWriteNameSpaceOrder"),
    (163, b"WSCWriteNameSpaceOrder32"),
    (164, b"WSCWriteProviderOrder"),
    (165, b"WSCWriteProviderOrder32"),
    (166, b"WSCWriteProviderOrderEx"),
    (167, b"WahCloseApcHelper"),
    (168, b"WahCloseHandleHelper"),
    (169, b"WahCloseNotificationHandleHelper"),
    (170, b"WahCloseSocketHandle"),
    (171, b"WahCloseThread"),
    (172, b"WahCompleteRequest"),
    (173, b"WahCreateHandleContextTable"),
    (174, b"WahCreateNotificationHandle"),
    (175, b"WahCreateSocketHandle"),
    (176, b"WahDestroyHandleContextTable"),
    (177, b"WahDisableNonIFSHandleSupport"),
    (178, b"WahEnableNonIFSHandleSupport"),
    (179, b"WahEnumerateHandleContexts"),
    (180, b"WahInsertHandleContext"),
    (181, b"WahNotifyAllProcesses"),
    (182, b"WahOpenApcHelper"),
    (183, b"WahOpenCurrentThread"),
    (184, b"WahOpenHandleHelper"),
    (185, b"WahOpenNotificationHandleHelper"),
    (186, b"WahQueueUserApc"),
    (187, b"WahReferenceContextByHandle"),
    (188, b"WahRemoveHandleContext"),
    (189, b"WahWaitForNotification"),
    (190, b"WahWriteLSPEvent"),
    (191, b"freeaddrinfo"),
    (192, b"getaddrinfo"),
    (193, b"getnameinfo"),
    (194, b"inet_ntop"),
    (195, b"inet_pton"),
    (500, b"WEP"),
];

static WSOCK32_ORDS: &[(u32, &[u8])] = &[
    (1, b"accept"),
    (2, b"bind"),
    (3, b"closesocket"),
    (4, b"connect"),
    (5, b"getpeername"),
    (6, b"getsockname"),
    (7, b"getsockopt"),
    (8, b"htonl"),
    (9, b"htons"),
    (10, b"inet_addr"),
    (11, b"inet_ntoa"),
    (12, b"ioctlsocket"),
    (13, b"listen"),
    (14, b"ntohl"),
    (15, b"ntohs"),
    (16, b"recv"),
    (17, b"recvfrom"),
    (18, b"select"),
    (19, b"send"),
    (20, b"sendto"),
    (21, b"setsockopt"),
    (22, b"shutdown"),
    (23, b"socket"),
    (24, b"MigrateWinsockConfiguration"),
    (51, b"gethostbyaddr"),
    (52, b"gethostbyname"),
    (53, b"getprotobyname"),
    (54, b"getprotobynumber"),
    (55, b"getservbyname"),
    (56, b"getservbyport"),
    (57, b"gethostname"),
    (101, b"WSAAsyncSelect"),
    (102, b"WSAAsyncGetHostByAddr"),
    (103, b"WSAAsyncGetHostByName"),
    (104, b"WSAAsyncGetProtoByNumber"),
    (105, b"WSAAsyncGetProtoByName"),
    (106, b"WSAAsyncGetServByPort"),
    (107, b"WSAAsyncGetServByName"),
    (108, b"WSACancelAsyncRequest"),
    (109, b"WSASetBlockingHook"),
    (110, b"WSAUnhookBlockingHook"),
    (111, b"WSAGetLastError"),
    (112, b"WSASetLastError"),
    (113, b"WSACancelBlockingCall"),
    (114, b"WSAIsBlocking"),
    (115, b"WSAStartup"),
    (116, b"WSACleanup"),
    (151, b"__WSAFDIsSet"),
    (500, b"WEP"),
    (1000, b"WSApSetPostRoutine"),
    (1100, b"inet_network"),
    (1101, b"getnetbyname"),
    (1102, b"rcmd"),
    (1103, b"rexec"),
    (1104, b"rresvport"),
    (1105, b"sethostname"),
    (1106, b"dn_expand"),
    (1107, b"WSARecvEx"),
    (1108, b"s_perror"),
    (1109, b"GetAddressByNameA"),
    (1110, b"GetAddressByNameW"),
    (1111, b"EnumProtocolsA"),
    (1112, b"EnumProtocolsW"),
    (1113, b"GetTypeByNameA"),
    (1114, b"GetTypeByNameW"),
    (1115, b"GetNameByTypeA"),
    (1116, b"GetNameByTypeW"),
    (1117, b"SetServiceA"),
    (1118, b"SetServiceW"),
    (1119, b"GetServiceA"),
    (1120, b"GetServiceW"),
    (1130, b"NPLoadNameSpaces"),
    (1140, b"TransmitFile"),
    (1141, b"AcceptEx"),
    (1142, b"GetAcceptExSockaddrs"),
];

static IMPHASH_OLEAUT32_ORDS: &[(u32, &[u8])] = &[
    (2, b"SysAllocString"),
    (3, b"SysReAllocString"),
    (4, b"SysAllocStringLen"),
    (5, b"SysReAllocStringLen"),
    (6, b"SysFreeString"),
    (7, b"SysStringLen"),
    (8, b"VariantInit"),
    (9, b"VariantClear"),
    (10, b"VariantCopy"),
    (11, b"VariantCopyInd"),
    (12, b"VariantChangeType"),
    (13, b"VariantTimeToDosDateTime"),
    (14, b"DosDateTimeToVariantTime"),
    (15, b"SafeArrayCreate"),
    (16, b"SafeArrayDestroy"),
    (17, b"SafeArrayGetDim"),
    (18, b"SafeArrayGetElemsize"),
    (19, b"SafeArrayGetUBound"),
    (20, b"SafeArrayGetLBound"),
    (21, b"SafeArrayLock"),
    (22, b"SafeArrayUnlock"),
    (23, b"SafeArrayAccessData"),
    (24, b"SafeArrayUnaccessData"),
    (25, b"SafeArrayGetElement"),
    (26, b"SafeArrayPutElement"),
    (27, b"SafeArrayCopy"),
    (28, b"DispGetParam"),
    (29, b"DispGetIDsOfNames"),
    (30, b"DispInvoke"),
    (31, b"CreateDispTypeInfo"),
    (32, b"CreateStdDispatch"),
    (33, b"RegisterActiveObject"),
    (34, b"RevokeActiveObject"),
    (35, b"GetActiveObject"),
    (36, b"SafeArrayAllocDescriptor"),
    (37, b"SafeArrayAllocData"),
    (38, b"SafeArrayDestroyDescriptor"),
    (39, b"SafeArrayDestroyData"),
    (40, b"SafeArrayRedim"),
    (41, b"SafeArrayAllocDescriptorEx"),
    (42, b"SafeArrayCreateEx"),
    (43, b"SafeArrayCreateVectorEx"),
    (44, b"SafeArraySetRecordInfo"),
    (45, b"SafeArrayGetRecordInfo"),
    (46, b"VarParseNumFromStr"),
    (47, b"VarNumFromParseNum"),
    (48, b"VarI2FromUI1"),
    (49, b"VarI2FromI4"),
    (50, b"VarI2FromR4"),
    (51, b"VarI2FromR8"),
    (52, b"VarI2FromCy"),
    (53, b"VarI2FromDate"),
    (54, b"VarI2FromStr"),
    (55, b"VarI2FromDisp"),
    (56, b"VarI2FromBool"),
    (57, b"SafeArraySetIID"),
    (58, b"VarI4FromUI1"),
    (59, b"VarI4FromI2"),
    (60, b"VarI4FromR4"),
    (61, b"VarI4FromR8"),
    (62, b"VarI4FromCy"),
    (63, b"VarI4FromDate"),
    (64, b"VarI4FromStr"),
    (65, b"VarI4FromDisp"),
    (66, b"VarI4FromBool"),
    (67, b"SafeArrayGetIID"),
    (68, b"VarR4FromUI1"),
    (69, b"VarR4FromI2"),
    (70, b"VarR4FromI4"),
    (71, b"VarR4FromR8"),
    (72, b"VarR4FromCy"),
    (73, b"VarR4FromDate"),
    (74, b"VarR4FromStr"),
    (75, b"VarR4FromDisp"),
    (76, b"VarR4FromBool"),
    (77, b"SafeArrayGetVartype"),
    (78, b"VarR8FromUI1"),
    (79, b"VarR8FromI2"),
    (80, b"VarR8FromI4"),
    (81, b"VarR8FromR4"),
    (82, b"VarR8FromCy"),
    (83, b"VarR8FromDate"),
    (84, b"VarR8FromStr"),
    (85, b"VarR8FromDisp"),
    (86, b"VarR8FromBool"),
    (87, b"VarFormat"),
    (88, b"VarDateFromUI1"),
    (89, b"VarDateFromI2"),
    (90, b"VarDateFromI4"),
    (91, b"VarDateFromR4"),
    (92, b"VarDateFromR8"),
    (93, b"VarDateFromCy"),
    (94, b"VarDateFromStr"),
    (95, b"VarDateFromDisp"),
    (96, b"VarDateFromBool"),
    (97, b"VarFormatDateTime"),
    (98, b"VarCyFromUI1"),
    (99, b"VarCyFromI2"),
    (100, b"VarCyFromI4"),
    (101, b"VarCyFromR4"),
    (102, b"VarCyFromR8"),
    (103, b"VarCyFromDate"),
    (104, b"VarCyFromStr"),
    (105, b"VarCyFromDisp"),
    (106, b"VarCyFromBool"),
    (107, b"VarFormatNumber"),
    (108, b"VarBstrFromUI1"),
    (109, b"VarBstrFromI2"),
    (110, b"VarBstrFromI4"),
    (111, b"VarBstrFromR4"),
    (112, b"VarBstrFromR8"),
    (113, b"VarBstrFromCy"),
    (114, b"VarBstrFromDate"),
    (115, b"VarBstrFromDisp"),
    (116, b"VarBstrFromBool"),
    (117, b"VarFormatPercent"),
    (118, b"VarBoolFromUI1"),
    (119, b"VarBoolFromI2"),
    (120, b"VarBoolFromI4"),
    (121, b"VarBoolFromR4"),
    (122, b"VarBoolFromR8"),
    (123, b"VarBoolFromDate"),
    (124, b"VarBoolFromCy"),
    (125, b"VarBoolFromStr"),
    (126, b"VarBoolFromDisp"),
    (127, b"VarFormatCurrency"),
    (128, b"VarWeekdayName"),
    (129, b"VarMonthName"),
    (130, b"VarUI1FromI2"),
    (131, b"VarUI1FromI4"),
    (132, b"VarUI1FromR4"),
    (133, b"VarUI1FromR8"),
    (134, b"VarUI1FromCy"),
    (135, b"VarUI1FromDate"),
    (136, b"VarUI1FromStr"),
    (137, b"VarUI1FromDisp"),
    (138, b"VarUI1FromBool"),
    (139, b"VarFormatFromTokens"),
    (140, b"VarTokenizeFormatString"),
    (141, b"VarAdd"),
    (142, b"VarAnd"),
    (143, b"VarDiv"),
    (144, b"DllCanUnloadNow"),
    (145, b"DllGetClassObject"),
    (146, b"DispCallFunc"),
    (147, b"VariantChangeTypeEx"),
    (148, b"SafeArrayPtrOfIndex"),
    (149, b"SysStringByteLen"),
    (150, b"SysAllocStringByteLen"),
    (151, b"DllRegisterServer"),
    (152, b"VarEqv"),
    (153, b"VarIdiv"),
    (154, b"VarImp"),
    (155, b"VarMod"),
    (156, b"VarMul"),
    (157, b"VarOr"),
    (158, b"VarPow"),
    (159, b"VarSub"),
    (160, b"CreateTypeLib"),
    (161, b"LoadTypeLib"),
    (162, b"LoadRegTypeLib"),
    (163, b"RegisterTypeLib"),
    (164, b"QueryPathOfRegTypeLib"),
    (165, b"LHashValOfNameSys"),
    (166, b"LHashValOfNameSysA"),
    (167, b"VarXor"),
    (168, b"VarAbs"),
    (169, b"VarFix"),
    (170, b"OaBuildVersion"),
    (171, b"ClearCustData"),
    (172, b"VarInt"),
    (173, b"VarNeg"),
    (174, b"VarNot"),
    (175, b"VarRound"),
    (176, b"VarCmp"),
    (177, b"VarDecAdd"),
    (178, b"VarDecDiv"),
    (179, b"VarDecMul"),
    (180, b"CreateTypeLib2"),
    (181, b"VarDecSub"),
    (182, b"VarDecAbs"),
    (183, b"LoadTypeLibEx"),
    (184, b"SystemTimeToVariantTime"),
    (185, b"VariantTimeToSystemTime"),
    (186, b"UnRegisterTypeLib"),
    (187, b"VarDecFix"),
    (188, b"VarDecInt"),
    (189, b"VarDecNeg"),
    (190, b"VarDecFromUI1"),
    (191, b"VarDecFromI2"),
    (192, b"VarDecFromI4"),
    (193, b"VarDecFromR4"),
    (194, b"VarDecFromR8"),
    (195, b"VarDecFromDate"),
    (196, b"VarDecFromCy"),
    (197, b"VarDecFromStr"),
    (198, b"VarDecFromDisp"),
    (199, b"VarDecFromBool"),
    (200, b"GetErrorInfo"),
    (201, b"SetErrorInfo"),
    (202, b"CreateErrorInfo"),
    (203, b"VarDecRound"),
    (204, b"VarDecCmp"),
    (205, b"VarI2FromI1"),
    (206, b"VarI2FromUI2"),
    (207, b"VarI2FromUI4"),
    (208, b"VarI2FromDec"),
    (209, b"VarI4FromI1"),
    (210, b"VarI4FromUI2"),
    (211, b"VarI4FromUI4"),
    (212, b"VarI4FromDec"),
    (213, b"VarR4FromI1"),
    (214, b"VarR4FromUI2"),
    (215, b"VarR4FromUI4"),
    (216, b"VarR4FromDec"),
    (217, b"VarR8FromI1"),
    (218, b"VarR8FromUI2"),
    (219, b"VarR8FromUI4"),
    (220, b"VarR8FromDec"),
    (221, b"VarDateFromI1"),
    (222, b"VarDateFromUI2"),
    (223, b"VarDateFromUI4"),
    (224, b"VarDateFromDec"),
    (225, b"VarCyFromI1"),
    (226, b"VarCyFromUI2"),
    (227, b"VarCyFromUI4"),
    (228, b"VarCyFromDec"),
    (229, b"VarBstrFromI1"),
    (230, b"VarBstrFromUI2"),
    (231, b"VarBstrFromUI4"),
    (232, b"VarBstrFromDec"),
    (233, b"VarBoolFromI1"),
    (234, b"VarBoolFromUI2"),
    (235, b"VarBoolFromUI4"),
    (236, b"VarBoolFromDec"),
    (237, b"VarUI1FromI1"),
    (238, b"VarUI1FromUI2"),
    (239, b"VarUI1FromUI4"),
    (240, b"VarUI1FromDec"),
    (241, b"VarDecFromI1"),
    (242, b"VarDecFromUI2"),
    (243, b"VarDecFromUI4"),
    (244, b"VarI1FromUI1"),
    (245, b"VarI1FromI2"),
    (246, b"VarI1FromI4"),
    (247, b"VarI1FromR4"),
    (248, b"VarI1FromR8"),
    (249, b"VarI1FromDate"),
    (250, b"VarI1FromCy"),
    (251, b"VarI1FromStr"),
    (252, b"VarI1FromDisp"),
    (253, b"VarI1FromBool"),
    (254, b"VarI1FromUI2"),
    (255, b"VarI1FromUI4"),
    (256, b"VarI1FromDec"),
    (257, b"VarUI2FromUI1"),
    (258, b"VarUI2FromI2"),
    (259, b"VarUI2FromI4"),
    (260, b"VarUI2FromR4"),
    (261, b"VarUI2FromR8"),
    (262, b"VarUI2FromDate"),
    (263, b"VarUI2FromCy"),
    (264, b"VarUI2FromStr"),
    (265, b"VarUI2FromDisp"),
    (266, b"VarUI2FromBool"),
    (267, b"VarUI2FromI1"),
    (268, b"VarUI2FromUI4"),
    (269, b"VarUI2FromDec"),
    (270, b"VarUI4FromUI1"),
    (271, b"VarUI4FromI2"),
    (272, b"VarUI4FromI4"),
    (273, b"VarUI4FromR4"),
    (274, b"VarUI4FromR8"),
    (275, b"VarUI4FromDate"),
    (276, b"VarUI4FromCy"),
    (277, b"VarUI4FromStr"),
    (278, b"VarUI4FromDisp"),
    (279, b"VarUI4FromBool"),
    (280, b"VarUI4FromI1"),
    (281, b"VarUI4FromUI2"),
    (282, b"VarUI4FromDec"),
    (283, b"BSTR_UserSize"),
    (284, b"BSTR_UserMarshal"),
    (285, b"BSTR_UserUnmarshal"),
    (286, b"BSTR_UserFree"),
    (287, b"VARIANT_UserSize"),
    (288, b"VARIANT_UserMarshal"),
    (289, b"VARIANT_UserUnmarshal"),
    (290, b"VARIANT_UserFree"),
    (291, b"LPSAFEARRAY_UserSize"),
    (292, b"LPSAFEARRAY_UserMarshal"),
    (293, b"LPSAFEARRAY_UserUnmarshal"),
    (294, b"LPSAFEARRAY_UserFree"),
    (295, b"LPSAFEARRAY_Size"),
    (296, b"LPSAFEARRAY_Marshal"),
    (297, b"LPSAFEARRAY_Unmarshal"),
    (298, b"VarDecCmpR8"),
    (299, b"VarCyAdd"),
    (300, b"DllUnregisterServer"),
    (301, b"OACreateTypeLib2"),
    (303, b"VarCyMul"),
    (304, b"VarCyMulI4"),
    (305, b"VarCySub"),
    (306, b"VarCyAbs"),
    (307, b"VarCyFix"),
    (308, b"VarCyInt"),
    (309, b"VarCyNeg"),
    (310, b"VarCyRound"),
    (311, b"VarCyCmp"),
    (312, b"VarCyCmpR8"),
    (313, b"VarBstrCat"),
    (314, b"VarBstrCmp"),
    (315, b"VarR8Pow"),
    (316, b"VarR4CmpR8"),
    (317, b"VarR8Round"),
    (318, b"VarCat"),
    (319, b"VarDateFromUdateEx"),
    (322, b"GetRecordInfoFromGuids"),
    (323, b"GetRecordInfoFromTypeInfo"),
    (325, b"SetVarConversionLocaleSetting"),
    (326, b"GetVarConversionLocaleSetting"),
    (327, b"SetOaNoCache"),
    (329, b"VarCyMulI8"),
    (330, b"VarDateFromUdate"),
    (331, b"VarUdateFromDate"),
    (332, b"GetAltMonthNames"),
    (333, b"VarI8FromUI1"),
    (334, b"VarI8FromI2"),
    (335, b"VarI8FromR4"),
    (336, b"VarI8FromR8"),
    (337, b"VarI8FromCy"),
    (338, b"VarI8FromDate"),
    (339, b"VarI8FromStr"),
    (340, b"VarI8FromDisp"),
    (341, b"VarI8FromBool"),
    (342, b"VarI8FromI1"),
    (343, b"VarI8FromUI2"),
    (344, b"VarI8FromUI4"),
    (345, b"VarI8FromDec"),
    (346, b"VarI2FromI8"),
    (347, b"VarI2FromUI8"),
    (348, b"VarI4FromI8"),
    (349, b"VarI4FromUI8"),
    (360, b"VarR4FromI8"),
    (361, b"VarR4FromUI8"),
    (362, b"VarR8FromI8"),
    (363, b"VarR8FromUI8"),
    (364, b"VarDateFromI8"),
    (365, b"VarDateFromUI8"),
    (366, b"VarCyFromI8"),
    (367, b"VarCyFromUI8"),
    (368, b"VarBstrFromI8"),
    (369, b"VarBstrFromUI8"),
    (370, b"VarBoolFromI8"),
    (371, b"VarBoolFromUI8"),
    (372, b"VarUI1FromI8"),
    (373, b"VarUI1FromUI8"),
    (374, b"VarDecFromI8"),
    (375, b"VarDecFromUI8"),
    (376, b"VarI1FromI8"),
    (377, b"VarI1FromUI8"),
    (378, b"VarUI2FromI8"),
    (379, b"VarUI2FromUI8"),
    (401, b"OleLoadPictureEx"),
    (402, b"OleLoadPictureFileEx"),
    (411, b"SafeArrayCreateVector"),
    (412, b"SafeArrayCopyData"),
    (413, b"VectorFromBstr"),
    (414, b"BstrFromVector"),
    (415, b"OleIconToCursor"),
    (416, b"OleCreatePropertyFrameIndirect"),
    (417, b"OleCreatePropertyFrame"),
    (418, b"OleLoadPicture"),
    (419, b"OleCreatePictureIndirect"),
    (420, b"OleCreateFontIndirect"),
    (421, b"OleTranslateColor"),
    (422, b"OleLoadPictureFile"),
    (423, b"OleSavePictureFile"),
    (424, b"OleLoadPicturePath"),
    (425, b"VarUI4FromI8"),
    (426, b"VarUI4FromUI8"),
    (427, b"VarI8FromUI8"),
    (428, b"VarUI8FromI8"),
    (429, b"VarUI8FromUI1"),
    (430, b"VarUI8FromI2"),
    (431, b"VarUI8FromR4"),
    (432, b"VarUI8FromR8"),
    (433, b"VarUI8FromCy"),
    (434, b"VarUI8FromDate"),
    (435, b"VarUI8FromStr"),
    (436, b"VarUI8FromDisp"),
    (437, b"VarUI8FromBool"),
    (438, b"VarUI8FromI1"),
    (439, b"VarUI8FromUI2"),
    (440, b"VarUI8FromUI4"),
    (441, b"VarUI8FromDec"),
    (442, b"RegisterTypeLibForUser"),
    (443, b"UnRegisterTypeLibForUser"),
];

static IMPHASH_WS2_32_ORDS: &[(u32, &[u8])] = &[
    (1, b"accept"),
    (2, b"bind"),
    (3, b"closesocket"),
    (4, b"connect"),
    (5, b"getpeername"),
    (6, b"getsockname"),
    (7, b"getsockopt"),
    (8, b"htonl"),
    (9, b"htons"),
    (10, b"ioctlsocket"),
    (11, b"inet_addr"),
    (12, b"inet_ntoa"),
    (13, b"listen"),
    (14, b"ntohl"),
    (15, b"ntohs"),
    (16, b"recv"),
    (17, b"recvfrom"),
    (18, b"select"),
    (19, b"send"),
    (20, b"sendto"),
    (21, b"setsockopt"),
    (22, b"shutdown"),
    (23, b"socket"),
    (24, b"GetAddrInfoW"),
    (25, b"GetNameInfoW"),
    (26, b"WSApSetPostRoutine"),
    (27, b"FreeAddrInfoW"),
    (28, b"WPUCompleteOverlappedRequest"),
    (29, b"WSAAccept"),
    (30, b"WSAAddressToStringA"),
    (31, b"WSAAddressToStringW"),
    (32, b"WSACloseEvent"),
    (33, b"WSAConnect"),
    (34, b"WSACreateEvent"),
    (35, b"WSADuplicateSocketA"),
    (36, b"WSADuplicateSocketW"),
    (37, b"WSAEnumNameSpaceProvidersA"),
    (38, b"WSAEnumNameSpaceProvidersW"),
    (39, b"WSAEnumNetworkEvents"),
    (40, b"WSAEnumProtocolsA"),
    (41, b"WSAEnumProtocolsW"),
    (42, b"WSAEventSelect"),
    (43, b"WSAGetOverlappedResult"),
    (44, b"WSAGetQOSByName"),
    (45, b"WSAGetServiceClassInfoA"),
    (46, b"WSAGetServiceClassInfoW"),
    (47, b"WSAGetServiceClassNameByClassIdA"),
    (48, b"WSAGetServiceClassNameByClassIdW"),
    (49, b"WSAHtonl"),
    (50, b"WSAHtons"),
    (51, b"gethostbyaddr"),
    (52, b"gethostbyname"),
    (53, b"getprotobyname"),
    (54, b"getprotobynumber"),
    (55, b"getservbyname"),
    (56, b"getservbyport"),
    (57, b"gethostname"),
    (58, b"WSAInstallServiceClassA"),
    (59, b"WSAInstallServiceClassW"),
    (60, b"WSAIoctl"),
    (61, b"WSAJoinLeaf"),
    (62, b"WSALookupServiceBeginA"),
    (63, b"WSALookupServiceBeginW"),
    (64, b"WSALookupServiceEnd"),
    (65, b"WSALookupServiceNextA"),
    (66, b"WSALookupServiceNextW"),
    (67, b"WSANSPIoctl"),
    (68, b"WSANtohl"),
    (69, b"WSANtohs"),
    (70, b"WSAProviderConfigChange"),
    (71, b"WSARecv"),
    (72, b"WSARecvDisconnect"),
    (73, b"WSARecvFrom"),
    (74, b"WSARemoveServiceClass"),
    (75, b"WSAResetEvent"),
    (76, b"WSASend"),
    (77, b"WSASendDisconnect"),
    (78, b"WSASendTo"),
    (79, b"WSASetEvent"),
    (80, b"WSASetServiceA"),
    (81, b"WSASetServiceW"),
    (82, b"WSASocketA"),
    (83, b"WSASocketW"),
    (84, b"WSAStringToAddressA"),
    (85, b"WSAStringToAddressW"),
    (86, b"WSAWaitForMultipleEvents"),
    (87, b"WSCDeinstallProvider"),
    (88, b"WSCEnableNSProvider"),
    (89, b"WSCEnumProtocols"),
    (90, b"WSCGetProviderPath"),
    (91, b"WSCInstallNameSpace"),
    (92, b"WSCInstallProvider"),
    (93, b"WSCUnInstallNameSpace"),
    (94, b"WSCUpdateProvider"),
    (95, b"WSCWriteNameSpaceOrder"),
    (96, b"WSCWriteProviderOrder"),
    (97, b"freeaddrinfo"),
    (98, b"getaddrinfo"),
    (99, b"getnameinfo"),
    (101, b"WSAAsyncSelect"),
    (102, b"WSAAsyncGetHostByAddr"),
    (103, b"WSAAsyncGetHostByName"),
    (104, b"WSAAsyncGetProtoByNumber"),
    (105, b"WSAAsyncGetProtoByName"),
    (106, b"WSAAsyncGetServByPort"),
    (107, b"WSAAsyncGetServByName"),
    (108, b"WSACancelAsyncRequest"),
    (109, b"WSASetBlockingHook"),
    (110, b"WSAUnhookBlockingHook"),
    (111, b"WSAGetLastError"),
    (112, b"WSASetLastError"),
    (113, b"WSACancelBlockingCall"),
    (114, b"WSAIsBlocking"),
    (115, b"WSAStartup"),
    (116, b"WSACleanup"),
    (151, b"__WSAFDIsSet"),
    (500, b"WEP"),
];

fn lookup_in_table(table: &[(u32, &[u8])], ordinal: u64) -> Option<Vec<u8>> {
    if ordinal > u32::MAX as u64 {
        return None;
    }
    let ordinal = ordinal as u32;
    table
        .binary_search_by_key(&ordinal, |entry| entry.0)
        .ok()
        .map(|idx| table[idx].1.to_vec())
}

fn format_ordinal(ordinal: u64) -> Vec<u8> {
    format!("ord{ordinal}").into_bytes()
}

pub fn ordinal_lookup(libname: &[u8], ordinal: u64, make_name: bool) -> Option<Vec<u8>> {
    let lower: Vec<u8> = libname.iter().map(|b| b.to_ascii_lowercase()).collect();
    let table: &[(u32, &[u8])] = match lower.as_slice() {
        b"oleaut32.dll" => OLEAUT32_ORDS,
        b"ws2_32.dll" => WS2_32_ORDS,
        b"wsock32.dll" => WSOCK32_ORDS,
        _ => {
            if make_name {
                return Some(format_ordinal(ordinal));
            }
            return None;
        }
    };
    match lookup_in_table(table, ordinal) {
        Some(name) => Some(name),
        None => Some(format_ordinal(ordinal)),
    }
}

pub fn imphash_ordinal_lookup(libname: &[u8], ordinal: u64, make_name: bool) -> Option<Vec<u8>> {
    let lower: Vec<u8> = libname.iter().map(|b| b.to_ascii_lowercase()).collect();
    let table: &[(u32, &[u8])] = match lower.as_slice() {
        b"oleaut32.dll" => IMPHASH_OLEAUT32_ORDS,
        b"ws2_32.dll" | b"wsock32.dll" => IMPHASH_WS2_32_ORDS,
        _ => {
            if make_name {
                return Some(format_ordinal(ordinal));
            }
            return None;
        }
    };
    match lookup_in_table(table, ordinal) {
        Some(name) => Some(name),
        None => Some(format_ordinal(ordinal)),
    }
}

struct AddressSet {
    min: Option<u64>,
    max: Option<u64>,
    seen: std::collections::HashSet<u64>,
}

impl AddressSet {
    fn new() -> Self {
        Self {
            min: None,
            max: None,
            seen: std::collections::HashSet::new(),
        }
    }

    fn add(&mut self, value: u64) {
        self.seen.insert(value);
        self.min = Some(match self.min {
            Some(min) => min.min(value),
            None => value,
        });
        self.max = Some(match self.max {
            Some(max) => max.max(value),
            None => value,
        });
    }

    fn contains(&self, value: u64) -> bool {
        self.seen.contains(&value)
    }

    fn diff(&self) -> u64 {
        match (self.min, self.max) {
            (Some(min), Some(max)) => max - min,
            _ => 0,
        }
    }
}

#[pyclass(name = "ImportDescData", module = "pefile_rs")]
pub struct ImportDescData {
    fields: Mutex<HashMap<String, PyObject>>,
}

impl ImportDescData {
    pub fn from_fields(py: Python<'_>, desc: Py<Structure>, imports: Vec<Py<ImportData>>, dll: Vec<u8>) -> PyResult<Py<Self>> {
        let mut fields: HashMap<String, PyObject> = HashMap::new();
        fields.insert("struct".to_string(), desc.into_any());
        let list = PyList::new(py, imports.iter().map(|i| i.clone_ref(py).into_any()))?;
        fields.insert("imports".to_string(), list.into_any().unbind());
        fields.insert("dll".to_string(), PyBytes::new(py, &dll).into_any().unbind());
        Py::new(py, Self {
            fields: Mutex::new(fields),
        })
    }
}

#[pymethods]
impl ImportDescData {
    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        let fields = self.fields.lock().unwrap();
        match fields.get(name) {
            Some(value) => Ok(value.clone_ref(py)),
            None => Err(PyAttributeError::new_err(format!(
                "'ImportDescData' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&self, _py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        self.fields
            .lock()
            .unwrap()
            .insert(name.to_string(), value.into_any().unbind());
        Ok(())
    }
}

/// Everything `ImportData.__setattr__` write-back needs from the PE, captured
/// at parse time. The PE Python object does not exist yet while `PE.__new__`
/// is parsing (full load runs inside the constructor), so the write-back path
/// cannot hold a `Py<PE>`; this context keeps the live image bytes and the
/// section table alive instead, and stays valid even if the user drops the PE
/// while keeping an `ImportData` alive.
#[derive(Clone)]
pub struct ImportPeContext {
    pub state: std::sync::Arc<crate::structure::PeState>,
    pub sections: Vec<Py<crate::structure::SectionStructure>>,
    pub pe_type: Option<u32>,
}

impl ImportPeContext {
    pub fn capture(pe: &PE) -> Self {
        let inner = pe.inner.lock().unwrap();
        Self {
            state: std::sync::Arc::clone(&inner.state),
            sections: inner.sections.clone(),
            pe_type: inner.pe_type,
        }
    }

    pub fn get_rva_from_offset(&self, py: Python<'_>, offset: u64) -> PyResult<Option<u64>> {
        for section in &self.sections {
            let contains = section
                .bind(py)
                .call_method1("contains_offset", (offset,))?
                .extract::<bool>()?;
            if contains {
                let rva: i64 = section
                    .bind(py)
                    .call_method1("get_rva_from_offset", (offset as i64,))?
                    .extract()?;
                return Ok(Some(rva as u64));
            }
        }
        if !self.sections.is_empty() {
            let mut lowest_rva = u64::MAX;
            for section in &self.sections {
                let va = crate::structure::state_get_u64(
                    py,
                    &section.bind(py).borrow().state.lock().unwrap(),
                    "VirtualAddress",
                )?;
                lowest_rva = lowest_rva.min(self.state.adjust_section_alignment(va));
            }
            if offset < lowest_rva {
                return Ok(Some(offset));
            }
            return Ok(None);
        }
        Ok(Some(offset))
    }

    pub fn set_bytes_at_offset(&self, offset: i64, data: &[u8]) -> bool {
        if offset < 0 {
            return false;
        }
        if (offset as usize) < self.state.data_len() {
            let mut file_data = self.state.data.write().unwrap();
            crate::pe::splice_bytes(&mut file_data, offset as usize, data);
            true
        } else {
            false
        }
    }
}

#[pyclass(name = "ImportData", module = "pefile_rs")]
pub struct ImportData {
    fields: Mutex<HashMap<String, PyObject>>,
    context: ImportPeContext,
}

impl ImportData {
    fn from_fields(fields: HashMap<String, PyObject>, context: ImportPeContext) -> Self {
        Self {
            fields: Mutex::new(fields),
            context,
        }
    }

    fn get_field(&self, py: Python<'_>, name: &str) -> Option<PyObject> {
        self.fields.lock().unwrap().get(name).map(|v| v.clone_ref(py))
    }

    fn get_struct(&self, py: Python<'_>, name: &str) -> PyResult<Option<Py<Structure>>> {
        match self.get_field(py, name) {
            Some(value) => {
                if value.is_none(py) {
                    Ok(None)
                } else {
                    Ok(Some(value.extract::<Py<Structure>>(py)?))
                }
            }
            None => Err(PyAttributeError::new_err(format!(
                "'ImportData' object has no attribute '{name}'"
            ))),
        }
    }

    fn get_opt_u64(&self, py: Python<'_>, name: &str) -> PyResult<Option<u64>> {
        match self.get_field(py, name) {
            Some(value) => {
                if value.is_none(py) {
                    Ok(None)
                } else {
                    Ok(Some(value.extract::<u64>(py)?))
                }
            }
            None => Err(PyAttributeError::new_err(format!(
                "'ImportData' object has no attribute '{name}'"
            ))),
        }
    }

    fn get_opt_bytes(&self, py: Python<'_>, name: &str) -> PyResult<Option<Vec<u8>>> {
        match self.get_field(py, name) {
            Some(value) => {
                if value.is_none(py) {
                    Ok(None)
                } else {
                    Ok(Some(value.extract::<Vec<u8>>(py)?))
                }
            }
            None => Err(PyAttributeError::new_err(format!(
                "'ImportData' object has no attribute '{name}'"
            ))),
        }
    }
}

#[pymethods]
impl ImportData {
    fn __getattr__(&self, py: Python<'_>, name: &str) -> PyResult<PyObject> {
        let fields = self.fields.lock().unwrap();
        match fields.get(name) {
            Some(value) => Ok(value.clone_ref(py)),
            None => Err(PyAttributeError::new_err(format!(
                "'ImportData' object has no attribute '{name}'"
            ))),
        }
    }

    fn __setattr__(&self, py: Python<'_>, name: &str, value: Bound<'_, PyAny>) -> PyResult<()> {
        let initialized = {
            let fields = self.fields.lock().unwrap();
            fields.contains_key("ordinal")
                && fields.contains_key("bound")
                && fields.contains_key("name")
        };
        if initialized {
            match name {
                "ordinal" => {
                    let struct_table = self.get_struct(py, "struct_table")?.ok_or_else(|| {
                        PyAttributeError::new_err("struct_table is None")
                    })?;
                    let ordinal_flag = match self.context.pe_type {
                        Some(0x10B) => IMAGE_ORDINAL_FLAG,
                        Some(0x20B) => IMAGE_ORDINAL_FLAG64,
                        _ => IMAGE_ORDINAL_FLAG,
                    };
                    let val: u64 = value.extract()?;
                    let new_val = ordinal_flag | (val & 0xFFFF);
                    for alias in ["Ordinal", "AddressOfData", "Function", "ForwarderString"] {
                        struct_table.bind(py).setattr(alias, new_val)?;
                    }
                }
                "bound" => {
                    if let Some(struct_iat) = self.get_struct(py, "struct_iat")? {
                        let val: u64 = value.extract()?;
                        for alias in ["AddressOfData", "Function", "ForwarderString"] {
                            struct_iat.bind(py).setattr(alias, val)?;
                        }
                    }
                }
                "address" => {
                    let struct_table = self.get_struct(py, "struct_table")?.ok_or_else(|| {
                        PyAttributeError::new_err("struct_table is None")
                    })?;
                    let val: u64 = value.extract()?;
                    for alias in ["AddressOfData", "Ordinal", "Function", "ForwarderString"] {
                        struct_table.bind(py).setattr(alias, val)?;
                    }
                }
                "name" => {
                    let name_offset = self.get_opt_u64(py, "name_offset")?;
                    if let Some(name_offset) = name_offset.filter(|o| *o != 0) {
                        let name_rva = self
                            .context
                            .get_rva_from_offset(py, name_offset)?
                            .ok_or_else(|| {
                                PyTypeError::new_err(
                                    "unsupported operand type(s) for |: 'int' and 'NoneType'",
                                )
                            })?;
                        let ordinal_offset =
                            self.get_opt_u64(py, "ordinal_offset")?.ok_or_else(|| {
                                PyTypeError::new_err(
                                    "unsupported operand type(s) for -: 'NoneType' and 'int'",
                                )
                            })?;
                        self.context.set_bytes_at_offset(
                            ordinal_offset as i64,
                            &(name_rva as u32).to_le_bytes(),
                        );
                        let old_name = self.get_opt_bytes(py, "name")?.ok_or_else(|| {
                            PyTypeError::new_err(
                                "object of type 'NoneType' has no len()",
                            )
                        })?;
                        let new_name: Vec<u8> = value.extract()?;
                        if new_name.len() > old_name.len() {
                            return Err(pe_format_error(
                                "The export name provided is longer than the existing one.",
                            ));
                        }
                        let mut padded = new_name;
                        padded.resize(old_name.len(), 0);
                        self.context
                            .set_bytes_at_offset(name_offset as i64, &padded);
                    }
                }
                _ => {}
            }
        }
        self.fields
            .lock()
            .unwrap()
            .insert(name.to_string(), value.into_any().unbind());
        Ok(())
    }
}

fn decode_utf8_strict(data: &[u8]) -> PyResult<String> {
    decode_dll_name(data)
}

impl PE {
    pub fn normalize_import_va_impl(&self, py: Python<'_>, va: u64) -> PyResult<u64> {
        let image_base = optional_header_u64(py, self, "ImageBase")?;
        let size_of_image = optional_header_u64(py, self, "SizeOfImage")?;
        let end_of_image = image_base.wrapping_add(size_of_image);
        if image_base <= va && va < end_of_image {
            Ok(va - image_base)
        } else {
            Ok(va)
        }
    }

    pub fn get_import_table_impl(
        &self,
        py: Python<'_>,
        rva: u64,
        max_length: Option<i64>,
        contains_addresses: bool,
    ) -> PyResult<Option<Vec<Py<Structure>>>> {
        let (ordinal_flag, format) = match pe_type(self) {
            Some(0x10B) => (IMAGE_ORDINAL_FLAG, IMAGE_THUNK_DATA_FORMAT),
            Some(0x20B) => (IMAGE_ORDINAL_FLAG64, IMAGE_THUNK_DATA64_FORMAT),
            _ => (IMAGE_ORDINAL_FLAG, IMAGE_THUNK_DATA_FORMAT),
        };
        let expected_size = if pe_type(self) == Some(0x20B) { 8u64 } else { 4u64 };
        const MAX_ADDRESS_SPREAD: u64 = 128 * 1024 * 1024;
        const ADDR_4GB: u64 = 1 << 32;
        let mut repeated_address: u64 = 0;
        let mut addresses_of_data_set_64 = AddressSet::new();
        let mut addresses_of_data_set_32 = AddressSet::new();
        let start_rva = rva;
        let mut table: Vec<Py<Structure>> = Vec::new();
        let mut rva = rva;
        while rva != 0 {
            if let Some(max_length) = max_length {
                if (rva as i64) >= (start_rva as i64).wrapping_add(max_length) {
                    add_warning(
                        self,
                        "Error parsing the import table. Entries go beyond bounds.".to_string(),
                    );
                    break;
                }
            }
            let total = {
                let inner = self.inner.lock().unwrap();
                inner.total_import_symbols
            };
            if total > MAX_IMPORT_SYMBOLS {
                add_warning(
                    self,
                    format!("Excessive number of imports {total} (>{MAX_IMPORT_SYMBOLS})"),
                );
                break;
            }
            {
                let mut inner = self.inner.lock().unwrap();
                inner.total_import_symbols += 1;
            }
            if repeated_address >= max_repeated_import_addresses(self) {
                return Ok(Some(Vec::new()));
            }
            if addresses_of_data_set_32.diff() > MAX_ADDRESS_SPREAD {
                return Ok(Some(Vec::new()));
            }
            if addresses_of_data_set_64.diff() > MAX_ADDRESS_SPREAD {
                return Ok(Some(Vec::new()));
            }
            let mut failed = false;
            let data = match self.get_data_impl(py, rva, Some(expected_size)) {
                Ok(data) => data,
                Err(err) => {
                    if is_pe_format_error(py, &err) {
                        failed = true;
                        Vec::new()
                    } else {
                        return Err(err);
                    }
                }
            };
            if failed || data.len() as u64 != expected_size {
                add_warning(
                    self,
                    format!(
                        "Error parsing the import table. Invalid data at RVA: {}",
                        format_u64_hex(rva)
                    ),
                );
                return Ok(None);
            }
            let file_offset = self.get_offset_from_rva_impl(py, rva)?;
            let thunk_data = self.unpack_data(py, format, &data, file_offset)?;
            let thunk_data = match thunk_data {
                Some(thunk_data) => thunk_data,
                None => {
                    if contains_addresses {
                        return Err(PyAttributeError::new_err(
                            "'NoneType' object has no attribute 'AddressOfData'",
                        ));
                    }
                    break;
                }
            };
            if contains_addresses {
                for alias in ["AddressOfData", "ForwarderString", "Function", "Ordinal"] {
                    let value = struct_u64(py, &thunk_data, alias)?;
                    let normalized = self.normalize_import_va_impl(py, value)?;
                    thunk_data.bind(py).setattr(alias, normalized)?;
                }
            }
            let address_of_data = struct_u64(py, &thunk_data, "AddressOfData")?;
            if start_rva <= address_of_data && address_of_data <= rva {
                add_warning(
                    self,
                    format!(
                        "Error parsing the import table. AddressOfData overlaps with THUNK_DATA for THUNK at RVA {}",
                        format_u64_hex(rva)
                    ),
                );
                break;
            }
            if address_of_data != 0 {
                if address_of_data & ordinal_flag != 0 {
                    if address_of_data & 0x7FFFFFFF > 0xFFFF {
                        return Ok(Some(Vec::new()));
                    }
                } else {
                    let the_set = if address_of_data >= ADDR_4GB {
                        &mut addresses_of_data_set_64
                    } else {
                        &mut addresses_of_data_set_32
                    };
                    if the_set.contains(address_of_data) {
                        repeated_address += 1;
                    }
                    the_set.add(address_of_data);
                }
            }
            if struct_all_zeroes(py, &thunk_data)? {
                break;
            }
            rva += expected_size;
            table.push(thunk_data);
        }
        Ok(Some(table))
    }

    fn read_hint_name(
        &self,
        py: Python<'_>,
        address_of_data: u64,
        address_mask: u64,
    ) -> PyResult<(Option<u32>, Option<Vec<u8>>, Option<u64>, Option<u64>)> {
        let mut imp_hint: Option<u32> = None;
        let mut imp_name: Option<Vec<u8>> = None;
        let mut name_offset: Option<u64> = None;
        let mut hint_name_table_rva: Option<u64> = None;
        let step = (|| -> PyResult<()> {
            hint_name_table_rva = Some(address_of_data & address_mask);
            let data = self.get_data_impl(py, hint_name_table_rva.unwrap(), Some(2))?;
            imp_hint = get_word_from_data(&data, 0);
            let name = get_string_at_rva_rs(
                self,
                py,
                address_of_data.wrapping_add(2),
                MAX_IMPORT_NAME_LENGTH,
            )?
            .unwrap_or_default();
            let mut name = name;
            if !is_valid_function_name(Some(&name)) {
                name = b"*invalid*".to_vec();
            }
            imp_name = Some(name);
            name_offset = Some(
                self.get_offset_from_rva_impl(py, address_of_data.wrapping_add(2))?,
            );
            Ok(())
        })();
        match step {
            Ok(()) => Ok((imp_hint, imp_name, name_offset, hint_name_table_rva)),
            Err(err) => {
                if is_pe_format_error(py, &err) {
                    Ok((imp_hint, imp_name, name_offset, hint_name_table_rva))
                } else {
                    Err(err)
                }
            }
        }
    }

    pub fn parse_imports_impl(
        &self,
        py: Python<'_>,
        pe_obj: Option<Py<PE>>,
        original_first_thunk: u64,
        first_thunk: u64,
        _forwarder_chain: Option<u64>,
        max_length: Option<i64>,
        contains_addresses: bool,
    ) -> PyResult<Option<Vec<Py<ImportData>>>> {
        let context = ImportPeContext::capture(self);
        let ilt = self.get_import_table_impl(py, original_first_thunk, max_length, contains_addresses)?;
        let iat = self.get_import_table_impl(py, first_thunk, max_length, contains_addresses)?;
        let ilt_empty = ilt.as_ref().map_or(true, |t| t.is_empty());
        let iat_empty = iat.as_ref().map_or(true, |t| t.is_empty());
        if iat_empty && ilt_empty {
            add_warning(
                self,
                format!(
                    "Damaged Import Table information. ILT and/or IAT appear to be broken. OriginalFirstThunk: {} FirstThunk: {}",
                    format_u64_hex(original_first_thunk),
                    format_u64_hex(first_thunk)
                ),
            );
            return Ok(Some(Vec::new()));
        }
        let table: &Vec<Py<Structure>> = if let Some(ilt) = &ilt {
            if !ilt.is_empty() {
                ilt
            } else if let Some(iat) = &iat {
                iat
            } else {
                return Ok(None);
            }
        } else if let Some(iat) = &iat {
            iat
        } else {
            return Ok(None);
        };
        let (ordinal_flag, imp_offset, address_mask) = match pe_type(self) {
            Some(0x10B) => (IMAGE_ORDINAL_FLAG, 4u64, 0x7FFFFFFFu64),
            Some(0x20B) => (IMAGE_ORDINAL_FLAG64, 8u64, 0x7FFFFFFFFFFFFFFFu64),
            _ => (IMAGE_ORDINAL_FLAG, 4u64, 0x7FFFFFFFu64),
        };
        let image_base = optional_header_u64(py, self, "ImageBase")?;
        let mut imported_symbols: Vec<Py<ImportData>> = Vec::new();
        let mut num_invalid: u64 = 0;
        for (idx, tbl_entry) in table.iter().enumerate() {
            let mut imp_ord: Option<u64> = None;
            let mut imp_hint: Option<u32> = None;
            let mut imp_name: Option<Vec<u8>> = None;
            let mut name_offset: Option<u64> = None;
            let mut hint_name_table_rva: Option<u64> = None;
            let mut import_by_ordinal = false;
            let mut thunk_offset: Option<u64> = None;
            let mut thunk_rva: Option<u64> = None;
            let address_of_data = struct_u64(py, tbl_entry, "AddressOfData")?;
            if address_of_data != 0 {
                if address_of_data & ordinal_flag != 0 {
                    import_by_ordinal = true;
                    imp_ord = Some(address_of_data & 0xFFFF);
                    imp_name = None;
                    name_offset = None;
                } else {
                    import_by_ordinal = false;
                    let (hint, name, offset, hint_rva) =
                        self.read_hint_name(py, address_of_data, address_mask)?;
                    imp_hint = hint;
                    imp_name = name;
                    name_offset = offset;
                    hint_name_table_rva = hint_rva;
                }
                thunk_offset = struct_file_offset(py, tbl_entry)?;
                if let Some(thunk_offset) = thunk_offset {
                    thunk_rva = self.get_rva_from_offset_impl(py, thunk_offset)?;
                }
            }
            let imp_address = first_thunk
                .wrapping_add(image_base)
                .wrapping_add((idx as u64).wrapping_mul(imp_offset));
            let mut struct_iat: Option<Py<Structure>> = None;
            let mut imp_bound: Option<u64> = None;
            let iat_present = iat.as_ref().map_or(false, |t| !t.is_empty());
            let ilt_present = ilt.as_ref().map_or(false, |t| !t.is_empty());
            if iat_present && ilt_present {
                let ilt = ilt.as_ref().unwrap();
                let iat = iat.as_ref().unwrap();
                if idx < ilt.len() && idx < iat.len() {
                    let ilt_value = struct_u64(py, &ilt[idx], "AddressOfData")?;
                    let iat_value = struct_u64(py, &iat[idx], "AddressOfData")?;
                    if ilt_value != iat_value {
                        imp_bound = Some(iat_value);
                        struct_iat = Some(iat[idx].clone_ref(py));
                    }
                }
            }
            if imp_ord.is_none() && imp_name.is_none() {
                return Err(pe_format_error("Invalid entries, aborting parsing."));
            }
            if imp_name.as_deref() == Some(b"*invalid*".as_slice()) {
                if num_invalid > 1000 && num_invalid == idx as u64 {
                    return Err(pe_format_error("Too many invalid names, aborting parsing."));
                }
                num_invalid += 1;
                continue;
            }
            let has_ord = imp_ord.map_or(false, |o| o != 0);
            let has_name = imp_name.as_ref().map_or(false, |n| !n.is_empty());
            if has_ord || has_name {
                let mut fields: HashMap<String, PyObject> = HashMap::new();
                if let Some(pe_obj) = &pe_obj {
                    fields.insert(
                        "pe".to_string(),
                        pe_obj.clone_ref(py).into_any(),
                    );
                }
                fields.insert(
                    "struct_table".to_string(),
                    tbl_entry.clone_ref(py).into_any(),
                );
                fields.insert(
                    "struct_iat".to_string(),
                    match &struct_iat {
                        Some(s) => s.clone_ref(py).into_any(),
                        None => py.None(),
                    },
                );
                fields.insert(
                    "import_by_ordinal".to_string(),
                    PyBool::new(py, import_by_ordinal).to_owned().into_any().unbind(),
                );
                fields.insert("ordinal".to_string(), opt_u64_py(py, imp_ord)?);
                fields.insert("ordinal_offset".to_string(), opt_u64_py(py, thunk_offset)?);
                fields.insert(
                    "hint".to_string(),
                    match imp_hint {
                        Some(h) => (h as u64).into_pyobject(py)?.into_any().unbind(),
                        None => py.None(),
                    },
                );
                fields.insert("name".to_string(), opt_bytes_py(py, imp_name)?);
                fields.insert("name_offset".to_string(), opt_u64_py(py, name_offset)?);
                fields.insert(
                    "name_from_ordinal".to_string(),
                    PyBool::new(py, false).to_owned().into_any().unbind(),
                );
                fields.insert("bound".to_string(), opt_u64_py(py, imp_bound)?);
                fields.insert(
                    "address".to_string(),
                    imp_address.into_pyobject(py)?.into_any().unbind(),
                );
                fields.insert(
                    "hint_name_table_rva".to_string(),
                    opt_u64_py(py, hint_name_table_rva)?,
                );
                fields.insert("thunk_offset".to_string(), opt_u64_py(py, thunk_offset)?);
                fields.insert("thunk_rva".to_string(), opt_u64_py(py, thunk_rva)?);
                let import_data = Py::new(
                    py,
                    ImportData::from_fields(fields, context.clone()),
                )?;
                imported_symbols.push(import_data);
            }
        }
        Ok(Some(imported_symbols))
    }
}

fn opt_u64_py(py: Python<'_>, value: Option<u64>) -> PyResult<PyObject> {
    match value {
        Some(value) => Ok(value.into_pyobject(py)?.into_any().unbind()),
        None => Ok(py.None()),
    }
}

fn opt_bytes_py(py: Python<'_>, value: Option<Vec<u8>>) -> PyResult<PyObject> {
    match value {
        Some(value) => Ok(PyBytes::new(py, &value).into_any().unbind()),
        None => Ok(py.None()),
    }
}

impl PE {
    pub fn parse_import_directory_impl(
        &self,
        py: Python<'_>,
        pe_obj: Option<Py<PE>>,
        rva: u64,
        _size: u64,
        dllnames_only: bool,
    ) -> PyResult<Vec<Py<ImportDescData>>> {
        let mut import_descs: Vec<Py<ImportDescData>> = Vec::new();
        let mut error_count: u64 = 0;
        let image_import_descriptor_size: u64 = 20;
        let mut rva = rva;
        loop {
            let data = match self.get_data_impl(py, rva, Some(image_import_descriptor_size)) {
                Ok(data) => data,
                Err(err) => {
                    if is_pe_format_error(py, &err) {
                        add_warning(
                            self,
                            format!(
                                "Error parsing the import directory at RVA: {}",
                                format_u64_hex(rva)
                            ),
                        );
                        break;
                    }
                    return Err(err);
                }
            };
            let file_offset = self.get_offset_from_rva_impl(py, rva)?;
            let import_desc = match self.unpack_data(
                py,
                IMAGE_IMPORT_DESCRIPTOR_FORMAT,
                &data,
                file_offset,
            )? {
                Some(import_desc) => import_desc,
                None => break,
            };
            if struct_all_zeroes(py, &import_desc)? {
                break;
            }
            rva += image_import_descriptor_size;
            let original_first_thunk = struct_u64(py, &import_desc, "OriginalFirstThunk")?;
            let first_thunk = struct_u64(py, &import_desc, "FirstThunk")?;
            let forwarder_chain = struct_u64(py, &import_desc, "ForwarderChain")?;
            let name_rva = struct_u64(py, &import_desc, "Name")?;
            let mut max_len: i64 = data_len(self) as i64 - file_offset as i64;
            if rva > original_first_thunk || rva > first_thunk {
                max_len = (rva as i64 - original_first_thunk as i64)
                    .max(rva as i64 - first_thunk as i64);
            }
            let mut import_data: Vec<Py<ImportData>> = Vec::new();
            if !dllnames_only {
                match self.parse_imports_impl(
                    py,
                    pe_obj.clone(),
                    original_first_thunk,
                    first_thunk,
                    Some(forwarder_chain),
                    Some(max_len),
                    false,
                ) {
                    Ok(Some(imports)) => import_data = imports,
                    Ok(None) => {}
                    Err(err) => {
                        if is_pe_format_error(py, &err) {
                            let message = pe_format_error_value(py, &err)
                                .unwrap_or_else(|| err.to_string());
                            add_warning(
                                self,
                                format!(
                                    "Error parsing the import directory. Invalid Import data at RVA: {} ({})",
                                    format_u64_hex(rva),
                                    message
                                ),
                            );
                        } else {
                            return Err(err);
                        }
                    }
                }
                if error_count > 5 {
                    add_warning(
                        self,
                        format!(
                            "Too many errors parsing the import directory. Invalid import data at RVA: {}",
                            format_u64_hex(rva)
                        ),
                    );
                    break;
                }
                if import_data.is_empty() {
                    error_count += 1;
                    continue;
                }
            }
            let mut dll = get_string_at_rva_rs(self, py, name_rva, MAX_DLL_LENGTH)?
                .unwrap_or_default();
            if !is_valid_dos_filename(Some(&dll)) {
                dll = b"*invalid*".to_vec();
            }
            if !dll.is_empty() {
                let dll_lower: Vec<u8> =
                    dll.iter().map(|b| b.to_ascii_lowercase()).collect();
                for symbol in &import_data {
                    let borrowed = symbol.bind(py).borrow();
                    let name = borrowed.get_opt_bytes(py, "name")?;
                    if name.is_none() {
                        let ordinal = borrowed.get_opt_u64(py, "ordinal")?.unwrap_or(0);
                        if let Some(funcname) =
                            ordinal_lookup(&dll_lower, ordinal, false)
                        {
                            borrowed.fields.lock().unwrap().insert(
                                "name".to_string(),
                                PyBytes::new(py, &funcname).into_any().unbind(),
                            );
                            borrowed.fields.lock().unwrap().insert(
                                "name_from_ordinal".to_string(),
                                PyBool::new(py, true).to_owned().into_any().unbind(),
                            );
                        }
                    }
                }
                let desc = ImportDescData::from_fields(
                    py,
                    import_desc,
                    import_data,
                    dll,
                )?;
                import_descs.push(desc);
            }
        }
        if !dllnames_only {
            let suspicious_imports = ["LoadLibrary", "GetProcAddress"];
            let mut suspicious_imports_count: u64 = 0;
            let mut total_symbols: u64 = 0;
            for imp_dll in &import_descs {
                let imports: Vec<Py<ImportData>> = imp_dll
                    .bind(py)
                    .getattr("imports")?
                    .extract()?;
                for symbol in &imports {
                    let borrowed = symbol.bind(py).borrow();
                    if let Some(name) = borrowed.get_opt_bytes(py, "name")? {
                        let decoded = decode_utf8_strict(&name)?;
                        for suspicious in suspicious_imports {
                            if decoded.starts_with(suspicious) {
                                suspicious_imports_count += 1;
                                break;
                            }
                        }
                    }
                    total_symbols += 1;
                }
            }
            if suspicious_imports_count == suspicious_imports.len() as u64 && total_symbols < 20 {
                add_warning(
                    self,
                    "Imported symbols contain entries typical of packed executables."
                        .to_string(),
                );
            }
        }
        Ok(import_descs)
    }

    pub fn parse_delay_import_directory_impl(
        &self,
        py: Python<'_>,
        pe_obj: Option<Py<PE>>,
        rva: u64,
        _size: u64,
    ) -> PyResult<Vec<Py<ImportDescData>>> {
        let mut import_descs: Vec<Py<ImportDescData>> = Vec::new();
        let mut error_count: u64 = 0;
        let image_delay_import_descriptor_size: u64 = 32;
        let mut rva = rva;
        loop {
            let data = match self.get_data_impl(py, rva, Some(image_delay_import_descriptor_size))
            {
                Ok(data) => data,
                Err(err) => {
                    if is_pe_format_error(py, &err) {
                        add_warning(
                            self,
                            format!(
                                "Error parsing the Delay import directory at RVA: {}",
                                format_u64_hex(rva)
                            ),
                        );
                        break;
                    }
                    return Err(err);
                }
            };
            let file_offset = self.get_offset_from_rva_impl(py, rva)?;
            let import_desc = match self.unpack_data(
                py,
                IMAGE_DELAY_IMPORT_DESCRIPTOR_FORMAT,
                &data,
                file_offset,
            )? {
                Some(import_desc) => import_desc,
                None => break,
            };
            if struct_all_zeroes(py, &import_desc)? {
                break;
            }
            let mut contains_addresses = false;
            let gr_attrs = struct_u64(py, &import_desc, "grAttrs")?;
            let machine = {
                let inner = self.inner.lock().unwrap();
                match &inner.file_header {
                    Some(file_header) => struct_u64(py, file_header, "Machine")?,
                    None => {
                        return Err(PyAttributeError::new_err(
                            "'NoneType' object has no attribute 'FILE_HEADER'",
                        ))
                    }
                }
            };
            if gr_attrs == 0 && machine == 0x14C {
                for field in ["pBoundIAT", "pIAT", "pINT", "pUnloadIAT", "phmod", "szName"] {
                    let value = struct_u64(py, &import_desc, field)?;
                    let normalized = self.normalize_import_va_impl(py, value)?;
                    import_desc.bind(py).setattr(field, normalized)?;
                }
                contains_addresses = true;
            }
            rva += image_delay_import_descriptor_size;
            let p_int = struct_u64(py, &import_desc, "pINT")?;
            let p_iat = struct_u64(py, &import_desc, "pIAT")?;
            let sz_name = struct_u64(py, &import_desc, "szName")?;
            let mut max_len: i64 = data_len(self) as i64 - file_offset as i64;
            if rva > p_int || rva > p_iat {
                max_len = (rva as i64 - p_int as i64).max(rva as i64 - p_iat as i64);
            }
            let mut import_data: Vec<Py<ImportData>> = Vec::new();
            match self.parse_imports_impl(
                py,
                pe_obj.clone(),
                p_int,
                p_iat,
                None,
                Some(max_len),
                contains_addresses,
            ) {
                Ok(Some(imports)) => import_data = imports,
                Ok(None) => {}
                Err(err) => {
                    if is_pe_format_error(py, &err) {
                        let message =
                            pe_format_error_value(py, &err).unwrap_or_else(|| err.to_string());
                        add_warning(
                            self,
                            format!(
                                "Error parsing the Delay import directory. Invalid import data at RVA: {} ({})",
                                format_u64_hex(rva),
                                message
                            ),
                        );
                    } else {
                        return Err(err);
                    }
                }
            }
            if error_count > 5 {
                add_warning(
                    self,
                    format!(
                        "Too many errors parsing the Delay import directory. Invalid import data at RVA: {}",
                        format_u64_hex(rva)
                    ),
                );
                break;
            }
            if import_data.is_empty() {
                error_count += 1;
                continue;
            }
            let total = {
                let inner = self.inner.lock().unwrap();
                inner.total_import_symbols
            };
            if total > MAX_IMPORT_SYMBOLS {
                add_warning(
                    self,
                    format!("Error, too many imported symbols {total} (>{MAX_IMPORT_SYMBOLS})"),
                );
                break;
            }
            let mut dll =
                get_string_at_rva_rs(self, py, sz_name, MAX_DLL_LENGTH)?.unwrap_or_default();
            if !is_valid_dos_filename(Some(&dll)) {
                dll = b"*invalid*".to_vec();
            }
            if !dll.is_empty() {
                let dll_lower: Vec<u8> =
                    dll.iter().map(|b| b.to_ascii_lowercase()).collect();
                for symbol in &import_data {
                    let borrowed = symbol.bind(py).borrow();
                    let name = borrowed.get_opt_bytes(py, "name")?;
                    if name.is_none() {
                        let ordinal = borrowed.get_opt_u64(py, "ordinal")?.unwrap_or(0);
                        if let Some(funcname) = ordinal_lookup(&dll_lower, ordinal, false) {
                            borrowed.fields.lock().unwrap().insert(
                                "name".to_string(),
                                PyBytes::new(py, &funcname).into_any().unbind(),
                            );
                            borrowed.fields.lock().unwrap().insert(
                                "name_from_ordinal".to_string(),
                                PyBool::new(py, true).to_owned().into_any().unbind(),
                            );
                        }
                    }
                }
                let desc =
                    ImportDescData::from_fields(py, import_desc, import_data, dll)?;
                import_descs.push(desc);
            }
        }
        Ok(import_descs)
    }

    pub fn get_imphash_impl(&self, py: Python<'_>) -> PyResult<String> {
        use digest::Digest as _;
        let imports_obj = {
            let inner = self.inner.lock().unwrap();
            match inner.extra.get("DIRECTORY_ENTRY_IMPORT") {
                Some(value) => value.clone_ref(py),
                None => return Ok(String::new()),
            }
        };
        let mut impstrs: Vec<String> = Vec::new();
        let exts = ["ocx", "sys", "dll"];
        for entry in imports_obj.bind(py).try_iter()? {
            let entry = entry?;
            let dll: Vec<u8> = entry.getattr("dll")?.extract()?;
            let mut libname = decode_dll_name(&dll)?.to_lowercase();
            let parts: Vec<&str> = libname.rsplitn(2, '.').collect();
            if parts.len() > 1 && exts.contains(&parts[0]) {
                libname = parts[1].to_string();
            }
            let entry_dll_lower: Vec<u8> = dll.iter().map(|b| b.to_ascii_lowercase()).collect();
            let imports: Vec<Py<ImportData>> = entry.getattr("imports")?.extract()?;
            for imp in &imports {
                let borrowed = imp.bind(py).borrow();
                let name = borrowed.get_opt_bytes(py, "name")?;
                let name_from_ordinal: bool = borrowed
                    .get_field(py, "name_from_ordinal")
                    .and_then(|v| v.extract::<bool>(py).ok())
                    .unwrap_or(false);
                let funcname: Vec<u8> = if name.as_ref().map_or(true, |n| n.is_empty())
                    || name_from_ordinal
                {
                    let ordinal = borrowed.get_opt_u64(py, "ordinal")?.unwrap_or(0);
                    match imphash_ordinal_lookup(&entry_dll_lower, ordinal, true) {
                        Some(funcname) => funcname,
                        None => {
                            return Err(pe_format_error(&format!(
                                "Unable to look up ordinal b'{}':{ordinal:04x}",
                                String::from_utf8_lossy(&dll)
                            )));
                        }
                    }
                } else {
                    name.unwrap()
                };
                if funcname.is_empty() {
                    continue;
                }
                let funcname = decode_dll_name(&funcname)?.to_lowercase();
                impstrs.push(format!("{libname}.{funcname}"));
            }
        }
        let joined = impstrs.join(",");
        Ok(format!("{:x}", md5::Md5::digest(joined.as_bytes())))
    }
}

#[pymethods]
impl PE {
    fn normalize_import_va(slf: PyRef<'_, Self>, py: Python<'_>, va: u64) -> PyResult<u64> {
        slf.normalize_import_va_impl(py, va)
    }

    #[pyo3(signature = (rva, max_length=None, contains_addresses=false))]
    fn get_import_table(
        slf: PyRef<'_, Self>,
        py: Python<'_>,
        rva: u64,
        max_length: Option<i64>,
        contains_addresses: bool,
    ) -> PyResult<Option<Vec<Py<Structure>>>> {
        slf.get_import_table_impl(py, rva, max_length, contains_addresses)
    }

    #[pyo3(signature = (original_first_thunk, first_thunk, forwarder_chain, max_length=None, contains_addresses=false))]
    fn parse_imports(
        slf: PyRef<'_, Self>,
        py: Python<'_>,
        original_first_thunk: u64,
        first_thunk: u64,
        forwarder_chain: Option<u64>,
        max_length: Option<i64>,
        contains_addresses: bool,
    ) -> PyResult<Option<Vec<Py<ImportData>>>> {
        let pe_obj: Py<PE> = slf.into_pyobject(py)?.unbind();
        let borrowed = pe_obj.bind(py).borrow();
        borrowed.parse_imports_impl(
            py,
            Some(pe_obj.clone_ref(py)),
            original_first_thunk,
            first_thunk,
            forwarder_chain,
            max_length,
            contains_addresses,
        )
    }

    #[pyo3(signature = (rva, size, dllnames_only=false))]
    fn parse_import_directory(
        slf: PyRef<'_, Self>,
        py: Python<'_>,
        rva: u64,
        size: u64,
        dllnames_only: bool,
    ) -> PyResult<Vec<Py<ImportDescData>>> {
        let pe_obj: Py<PE> = slf.into_pyobject(py)?.unbind();
        let borrowed = pe_obj.bind(py).borrow();
        borrowed.parse_import_directory_impl(py, Some(pe_obj.clone_ref(py)), rva, size, dllnames_only)
    }

    #[pyo3(signature = (rva, size))]
    fn parse_delay_import_directory(
        slf: PyRef<'_, Self>,
        py: Python<'_>,
        rva: u64,
        size: u64,
    ) -> PyResult<Vec<Py<ImportDescData>>> {
        let pe_obj: Py<PE> = slf.into_pyobject(py)?.unbind();
        let borrowed = pe_obj.bind(py).borrow();
        borrowed.parse_delay_import_directory_impl(py, Some(pe_obj.clone_ref(py)), rva, size)
    }

    #[pyo3(signature = (usedforsecurity=true))]
    fn get_imphash(slf: PyRef<'_, Self>, py: Python<'_>, usedforsecurity: bool) -> PyResult<String> {
        let _ = usedforsecurity;
        slf.get_imphash_impl(py)
    }
}

pub fn register_imports(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<ImportDescData>()?;
    module.add_class::<ImportData>()?;
    Ok(())
}

pub fn dump_import_info(pe: &PE, py: Python<'_>, dump: &mut crate::pe::Dump, encoding: &str) -> PyResult<()> {
    let imports = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_IMPORT").cloned()
    };
    let Some(imports) = imports else {
        return Ok(());
    };
    dump.add_header("Imported symbols");
    for module in imports.bind(py).try_iter()? {
        let module = module?;
        let module_struct: Py<Structure> = module.getattr("struct")?.extract()?;
        let lines: Vec<String> = module_struct.bind(py).call_method0("dump")?.extract()?;
        dump.add_lines(lines, 0);
        let module_imports: Vec<Py<ImportData>> = module.getattr("imports")?.extract()?;
        if module_imports.is_empty() {
            let name_rva: u64 = module_struct.bind(py).getattr("Name")?.extract()?;
            let name = get_string_at_rva_rs(pe, py, name_rva, 0x1000000)?.unwrap_or_default();
            dump.add(
                format!(
                    "  Name -> {}",
                    crate::resources::decode_bytes_with_encoding(&name, encoding)
                ),
                0,
            );
            dump.add_newline();
        }
        dump.add_newline();
        let dll: Vec<u8> = module.getattr("dll")?.extract()?;
        for symbol in &module_imports {
            let borrowed = symbol.bind(py).borrow();
            let import_by_ordinal: bool = borrowed
                .get_field(py, "import_by_ordinal")
                .and_then(|v| v.extract::<bool>(py).ok())
                .unwrap_or(false);
            let name = borrowed.get_opt_bytes(py, "name")?;
            let ordinal = borrowed.get_opt_u64(py, "ordinal")?.unwrap_or(0);
            let hint = borrowed.get_opt_u64(py, "hint")?;
            let bound = borrowed.get_opt_u64(py, "bound")?;
            if import_by_ordinal {
                match name {
                    Some(name) => dump.add(
                        format!(
                            "{}.{} Ordinal[{ordinal}] (Imported by Ordinal)",
                            decode_utf8_strict(&dll)?,
                            decode_utf8_strict(&name)?
                        ),
                        0,
                    ),
                    None => dump.add(
                        format!(
                            "{} Ordinal[{ordinal}] (Imported by Ordinal)",
                            decode_utf8_strict(&dll)?
                        ),
                        0,
                    ),
                }
            } else {
                let name = name.unwrap_or_default();
                dump.add(
                    format!(
                        "{}.{} Hint[{}]",
                        crate::resources::decode_bytes_with_encoding(&dll, encoding),
                        crate::resources::decode_bytes_with_encoding(&name, encoding),
                        match hint {
                            Some(hint) => hint.to_string(),
                            None => "None".to_string(),
                        }
                    ),
                    0,
                );
            }
            match bound.filter(|b| *b != 0) {
                Some(bound) => dump.add_line(format!(" Bound: 0x{bound:08X}"), 0),
                None => dump.add_newline(),
            }
        }
        dump.add_newline();
    }
    Ok(())
}

pub fn dump_delay_import_info(pe: &PE, py: Python<'_>, dump: &mut crate::pe::Dump, encoding: &str) -> PyResult<()> {
    let imports = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_DELAY_IMPORT").cloned()
    };
    let Some(imports) = imports else {
        return Ok(());
    };
    dump.add_header("Delay Imported symbols");
    for module in imports.bind(py).try_iter()? {
        let module = module?;
        let module_struct: Py<Structure> = module.getattr("struct")?.extract()?;
        let lines: Vec<String> = module_struct.bind(py).call_method0("dump")?.extract()?;
        dump.add_lines(lines, 0);
        dump.add_newline();
        let dll: Vec<u8> = module.getattr("dll")?.extract()?;
        let dll_text = crate::resources::decode_bytes_with_encoding(&dll, encoding);
        let module_imports: Vec<Py<ImportData>> = module.getattr("imports")?.extract()?;
        for symbol in &module_imports {
            let borrowed = symbol.bind(py).borrow();
            let import_by_ordinal: bool = borrowed
                .get_field(py, "import_by_ordinal")
                .and_then(|v| v.extract::<bool>(py).ok())
                .unwrap_or(false);
            let name = borrowed.get_opt_bytes(py, "name")?;
            let ordinal = borrowed.get_opt_u64(py, "ordinal")?.unwrap_or(0);
            let hint = borrowed.get_opt_u64(py, "hint")?;
            let bound = borrowed.get_opt_u64(py, "bound")?;
            if import_by_ordinal {
                dump.add(
                    format!("{dll_text} Ordinal[{ordinal}] (Imported by Ordinal)"),
                    0,
                );
            } else {
                let name = name.unwrap_or_default();
                dump.add(
                    format!(
                        "{dll_text}.{} Hint[{}]",
                        crate::resources::decode_bytes_with_encoding(&name, encoding),
                        match hint {
                            Some(hint) => hint.to_string(),
                            None => "None".to_string(),
                        }
                    ),
                    0,
                );
            }
            match bound.filter(|b| *b != 0) {
                Some(bound) => dump.add_line(format!(" Bound: 0x{bound:08X}"), 0),
                None => dump.add_newline(),
            }
        }
        dump.add_newline();
    }
    Ok(())
}

fn dump_import_module_dict(
    py: Python<'_>,
    module: &Bound<'_, PyAny>,
    list: &Bound<'_, PyList>,
) -> PyResult<()> {
    let module_struct: Py<Structure> = module.getattr("struct")?.extract()?;
    list.append(module_struct.bind(py).call_method0("dump_dict")?)?;
    let dll: PyObject = module.getattr("dll")?.into_any().unbind();
    let module_imports: Vec<Py<ImportData>> = module.getattr("imports")?.extract()?;
    for symbol in &module_imports {
        let borrowed = symbol.bind(py).borrow();
        let symbol_dict = PyDict::new(py);
        let import_by_ordinal: bool = borrowed
            .get_field(py, "import_by_ordinal")
            .and_then(|v| v.extract::<bool>(py).ok())
            .unwrap_or(false);
        if import_by_ordinal {
            symbol_dict.set_item("DLL", dll.clone_ref(py))?;
            symbol_dict.set_item("Ordinal", borrowed.get_opt_u64(py, "ordinal")?)?;
        } else {
            symbol_dict.set_item("DLL", dll.clone_ref(py))?;
            symbol_dict.set_item("Name", borrowed.get_opt_bytes(py, "name")?)?;
            symbol_dict.set_item("Hint", borrowed.get_opt_u64(py, "hint")?)?;
        }
        if let Some(bound) = borrowed.get_opt_u64(py, "bound")?.filter(|b| *b != 0) {
            symbol_dict.set_item("Bound", bound)?;
        }
        list.append(symbol_dict)?;
    }
    Ok(())
}

pub fn dump_import_dict(pe: &PE, py: Python<'_>, dict: &Bound<'_, PyDict>) -> PyResult<()> {
    let imports = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_IMPORT").cloned()
    };
    let Some(imports) = imports else {
        return Ok(());
    };
    let all = PyList::empty(py);
    for module in imports.bind(py).try_iter()? {
        let module = module?;
        let list = PyList::empty(py);
        all.append(list.clone())?;
        dump_import_module_dict(py, &module, &list)?;
    }
    dict.set_item("Imported symbols", all)?;
    Ok(())
}

pub fn dump_delay_import_dict(pe: &PE, py: Python<'_>, dict: &Bound<'_, PyDict>) -> PyResult<()> {
    let imports = {
        let inner = pe.inner.lock().unwrap();
        inner.extra.get("DIRECTORY_ENTRY_DELAY_IMPORT").cloned()
    };
    let Some(imports) = imports else {
        return Ok(());
    };
    let all = PyList::empty(py);
    for module in imports.bind(py).try_iter()? {
        let module = module?;
        let list = PyList::empty(py);
        all.append(list.clone())?;
        dump_import_module_dict(py, &module, &list)?;
    }
    dict.set_item("Delay Imported symbols", all)?;
    Ok(())
}
