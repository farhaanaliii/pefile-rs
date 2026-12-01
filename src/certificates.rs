use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use pyo3::wrap_pyfunction;

use crate::errors::pe_format_error;

pub const WIN_CERT_REVISION_1_0: u16 = 0x0100;
pub const WIN_CERT_REVISION_2_0: u16 = 0x0200;

pub const WIN_CERT_TYPE_X509: u16 = 0x0001;
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
pub const WIN_CERT_TYPE_RESERVED: u16 = 0x0003;
pub const WIN_CERT_TYPE_RESERVED_1: u16 = 0x0003;
pub const WIN_CERT_TYPE_PKCS1_SIGN: u16 = 0x0009;
pub const WIN_CERT_TYPE_TS_STACK_SIGNED: u16 = 0x0EF0;
pub const WIN_CERT_TYPE_EFI_PKCS115: u16 = 0x0EF0;
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

pub const IMAGE_DIRECTORY_ENTRY_SECURITY: u64 = 4;

pub const WIN_CERTIFICATE_HEADER_SIZE: usize = 8;
pub const WIN_CERTIFICATE_ALIGNMENT: u64 = 8;

pub static WIN_CERTIFICATE_FORMAT: (&str, &[&str]) = (
    "WIN_CERTIFICATE",
    &["I,dwLength", "H,wRevision", "H,wCertificateType"],
);

pub fn certificate_type_name(w_certificate_type: u16) -> Option<&'static str> {
    match w_certificate_type {
        WIN_CERT_TYPE_X509 => Some("WIN_CERT_TYPE_X509"),
        WIN_CERT_TYPE_PKCS_SIGNED_DATA => Some("WIN_CERT_TYPE_PKCS_SIGNED_DATA"),
        WIN_CERT_TYPE_RESERVED => Some("WIN_CERT_TYPE_RESERVED"),
        WIN_CERT_TYPE_PKCS1_SIGN => Some("WIN_CERT_TYPE_PKCS1_SIGN"),
        WIN_CERT_TYPE_TS_STACK_SIGNED => Some("WIN_CERT_TYPE_TS_STACK_SIGNED"),
        WIN_CERT_TYPE_EFI_GUID => Some("WIN_CERT_TYPE_EFI_GUID"),
        _ => None,
    }
}

fn align_up(value: u64, alignment: u64) -> u64 {
    (value + alignment - 1) & !(alignment - 1)
}

fn read_u32(data: &[u8], offset: u64) -> u32 {
    let start = offset as usize;

    u32::from_le_bytes(data[start..start + 4].try_into().unwrap())
}

fn read_u16(data: &[u8], offset: u64) -> u16 {
    let start = offset as usize;

    u16::from_le_bytes(data[start..start + 2].try_into().unwrap())
}

#[pyclass(name = "WinCertificate", module = "pefile_rs")]
pub struct WinCertificate {
    pub dw_length: u32,
    pub w_revision: u16,
    pub w_certificate_type: u16,
    pub b_certificate: Vec<u8>,
    pub file_offset: u64,
}

impl WinCertificate {
    pub fn new_parsed(
        dw_length: u32,
        w_revision: u16,
        w_certificate_type: u16,
        b_certificate: Vec<u8>,
        file_offset: u64,
    ) -> Self {
        Self {
            dw_length,
            w_revision,
            w_certificate_type,
            b_certificate,
            file_offset,
        }
    }

    pub fn is_pkcs_signed_data(&self) -> bool {
        self.w_certificate_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA
    }
}

#[pymethods]
impl WinCertificate {
    #[new]
    #[pyo3(signature = (dw_length, w_revision, w_certificate_type, b_certificate, file_offset=0))]
    fn new(
        dw_length: u32,
        w_revision: u16,
        w_certificate_type: u16,
        b_certificate: Vec<u8>,
        file_offset: u64,
    ) -> Self {
        Self::new_parsed(
            dw_length,
            w_revision,
            w_certificate_type,
            b_certificate,
            file_offset,
        )
    }

    #[getter("dwLength")]
    fn dw_length(&self) -> u32 {
        self.dw_length
    }

    #[getter("wRevision")]
    fn w_revision(&self) -> u16 {
        self.w_revision
    }

    #[getter("wCertificateType")]
    fn w_certificate_type(&self) -> u16 {
        self.w_certificate_type
    }

    #[getter("bCertificate")]
    fn b_certificate<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.b_certificate)
    }

    fn get_file_offset(&self) -> u64 {
        self.file_offset
    }

    fn dump(&self) -> String {
        let mut lines = vec!["[WIN_CERTIFICATE]".to_string()];

        lines.push(format!(
            "0x{:<8X} 0x{:<3X} {:<30} 0x{:X}",
            self.file_offset, 0, "dwLength:", self.dw_length
        ));
        lines.push(format!(
            "0x{:<8X} 0x{:<3X} {:<30} 0x{:X}",
            self.file_offset + 4,
            4,
            "wRevision:",
            self.w_revision
        ));
        lines.push(format!(
            "0x{:<8X} 0x{:<3X} {:<30} 0x{:X}",
            self.file_offset + 6,
            6,
            "wCertificateType:",
            self.w_certificate_type
        ));
        lines.push(format!(
            "0x{:<8X} 0x{:<3X} {:<30} {}",
            self.file_offset + 8,
            8,
            "bCertificate:",
            self.b_certificate
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<String>()
        ));

        lines.join("\n")
    }

    fn dump_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);

        dict.set_item("Structure", "WIN_CERTIFICATE")?;

        let dw_length_entry = PyDict::new(py);
        dw_length_entry.set_item("FileOffset", self.file_offset)?;
        dw_length_entry.set_item("Offset", 0)?;
        dw_length_entry.set_item("Value", self.dw_length)?;
        dict.set_item("dwLength", dw_length_entry)?;

        let w_revision_entry = PyDict::new(py);
        w_revision_entry.set_item("FileOffset", self.file_offset + 4)?;
        w_revision_entry.set_item("Offset", 4)?;
        w_revision_entry.set_item("Value", self.w_revision)?;
        dict.set_item("wRevision", w_revision_entry)?;

        let w_certificate_type_entry = PyDict::new(py);
        w_certificate_type_entry.set_item("FileOffset", self.file_offset + 6)?;
        w_certificate_type_entry.set_item("Offset", 6)?;
        w_certificate_type_entry.set_item("Value", self.w_certificate_type)?;
        dict.set_item("wCertificateType", w_certificate_type_entry)?;

        let b_certificate_entry = PyDict::new(py);
        b_certificate_entry.set_item("FileOffset", self.file_offset + 8)?;
        b_certificate_entry.set_item("Offset", 8)?;
        b_certificate_entry.set_item("Value", PyBytes::new(py, &self.b_certificate))?;
        dict.set_item("bCertificate", b_certificate_entry)?;

        Ok(dict)
    }

    fn __repr__(&self) -> String {
        format!(
            "WinCertificate(dwLength={}, wRevision=0x{:04X}, wCertificateType=0x{:04X}, bCertificate=<{} bytes>)",
            self.dw_length,
            self.w_revision,
            self.w_certificate_type,
            self.b_certificate.len()
        )
    }
}

pub fn parse_certificates(
    data: &[u8],
    file_offset: u64,
    size: u64,
) -> Result<Vec<WinCertificate>, String> {
    if file_offset == 0 || size == 0 {
        return Ok(Vec::new());
    }

    let end = file_offset.checked_add(size).ok_or_else(|| {
        format!("Certificate table offset {file_offset:#x} and size {size:#x} overflow.")
    })?;

    if file_offset as usize > data.len() || end as usize > data.len() {
        return Err(format!(
            "Certificate table at file offset {file_offset:#x} with size {size:#x} extends past the end of the file."
        ));
    }

    let mut certificates = Vec::new();
    let mut pos = file_offset;

    while pos < end {
        let remaining = end - pos;

        if remaining < WIN_CERTIFICATE_HEADER_SIZE as u64 {
            return Err(format!(
                "Truncated WIN_CERTIFICATE header at file offset {pos:#x}."
            ));
        }

        let dw_length = read_u32(data, pos);

        if dw_length < WIN_CERTIFICATE_HEADER_SIZE as u32 {
            return Err(format!(
                "Invalid WIN_CERTIFICATE dwLength {dw_length} at file offset {pos:#x}."
            ));
        }

        let dw_length_u64 = dw_length as u64;

        if dw_length_u64 > remaining {
            return Err(format!(
                "Truncated WIN_CERTIFICATE at file offset {pos:#x}: dwLength {dw_length} exceeds {remaining} bytes remaining in the certificate table."
            ));
        }

        let w_revision = read_u16(data, pos + 4);
        let w_certificate_type = read_u16(data, pos + 6);
        let body_start = (pos + WIN_CERTIFICATE_HEADER_SIZE as u64) as usize;
        let body_end = (pos + dw_length_u64) as usize;

        certificates.push(WinCertificate::new_parsed(
            dw_length,
            w_revision,
            w_certificate_type,
            data[body_start..body_end].to_vec(),
            pos,
        ));

        pos += align_up(dw_length_u64, WIN_CERTIFICATE_ALIGNMENT);
    }

    Ok(certificates)
}

pub fn parse_security_directory(
    data: &[u8],
    file_offset: u64,
    size: u64,
) -> Result<Vec<WinCertificate>, String> {
    parse_certificates(data, file_offset, size)
}

#[pyfunction]
pub fn get_certificates(data: &[u8], file_offset: u64, size: u64) -> PyResult<Vec<WinCertificate>> {
    parse_certificates(data, file_offset, size).map_err(|e| pe_format_error(&e))
}

pub fn register_certificates(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<WinCertificate>()?;
    module.add("WIN_CERT_REVISION_1_0", WIN_CERT_REVISION_1_0)?;
    module.add("WIN_CERT_REVISION_2_0", WIN_CERT_REVISION_2_0)?;
    module.add("WIN_CERT_TYPE_X509", WIN_CERT_TYPE_X509)?;
    module.add(
        "WIN_CERT_TYPE_PKCS_SIGNED_DATA",
        WIN_CERT_TYPE_PKCS_SIGNED_DATA,
    )?;
    module.add("WIN_CERT_TYPE_RESERVED", WIN_CERT_TYPE_RESERVED)?;
    module.add("WIN_CERT_TYPE_RESERVED_1", WIN_CERT_TYPE_RESERVED_1)?;
    module.add("WIN_CERT_TYPE_PKCS1_SIGN", WIN_CERT_TYPE_PKCS1_SIGN)?;
    module.add(
        "WIN_CERT_TYPE_TS_STACK_SIGNED",
        WIN_CERT_TYPE_TS_STACK_SIGNED,
    )?;
    module.add("WIN_CERT_TYPE_EFI_PKCS115", WIN_CERT_TYPE_EFI_PKCS115)?;
    module.add("WIN_CERT_TYPE_EFI_GUID", WIN_CERT_TYPE_EFI_GUID)?;
    module.add_function(wrap_pyfunction!(get_certificates, module)?)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(dw_length: u32, w_revision: u16, w_certificate_type: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(&dw_length.to_le_bytes());
        bytes.extend_from_slice(&w_revision.to_le_bytes());
        bytes.extend_from_slice(&w_certificate_type.to_le_bytes());
        bytes.extend_from_slice(body);

        bytes
    }

    fn padded(entry_bytes: &[u8]) -> Vec<u8> {
        let mut bytes = entry_bytes.to_vec();

        while bytes.len() % WIN_CERTIFICATE_ALIGNMENT as usize != 0 {
            bytes.push(0);
        }

        bytes
    }

    #[test]
    fn empty_directory_returns_no_certificates() {
        assert!(parse_certificates(&[0u8; 64], 0, 0).unwrap().is_empty());
        assert!(parse_certificates(&[0u8; 64], 0, 32).unwrap().is_empty());
        assert!(parse_certificates(&[0u8; 64], 16, 0).unwrap().is_empty());
    }

    #[test]
    fn single_pkcs_signed_data_certificate() {
        let body = [0x30, 0x82, 0x00, 0x10, 0x06, 0x09, 0x2A, 0x86];
        let mut data = vec![0u8; 0x100];
        let raw = entry(8 + body.len() as u32, 0x0200, 0x0002, &body);

        data[0x100 - raw.len()..].copy_from_slice(&raw);

        let certs = parse_certificates(&data, 0x100 - raw.len() as u64, raw.len() as u64).unwrap();

        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].dw_length, 16);
        assert_eq!(certs[0].w_revision, 0x0200);
        assert_eq!(certs[0].w_certificate_type, 0x0002);
        assert_eq!(certs[0].b_certificate, body);
        assert!(certs[0].is_pkcs_signed_data());
    }

    #[test]
    fn two_certificates_with_eight_byte_padding() {
        let first = padded(&entry(11, 0x0200, 0x0002, &[1, 2, 3]));
        let second = entry(8, 0x0100, 0x0001, &[]);
        let mut data = vec![0u8; 0x40];

        data[0x10..0x10 + first.len()].copy_from_slice(&first);
        data[0x10 + first.len()..0x10 + first.len() + second.len()].copy_from_slice(&second);

        let total = (first.len() + second.len()) as u64;
        let certs = parse_certificates(&data, 0x10, total).unwrap();

        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].dw_length, 11);
        assert_eq!(certs[0].b_certificate, vec![1, 2, 3]);
        assert_eq!(certs[0].file_offset, 0x10);
        assert_eq!(certs[1].dw_length, 8);
        assert_eq!(certs[1].w_certificate_type, 0x0001);
        assert_eq!(certs[1].file_offset, 0x10 + first.len() as u64);
    }

    #[test]
    fn truncated_header_is_an_error() {
        let data = vec![0u8; 0x20];

        assert!(parse_certificates(&data, 0x10, 4).is_err());
    }

    #[test]
    fn dw_length_below_header_size_is_an_error() {
        let mut data = vec![0u8; 0x20];

        data[0x10..0x14].copy_from_slice(&4u32.to_le_bytes());

        assert!(parse_certificates(&data, 0x10, 16).is_err());
    }

    #[test]
    fn dw_length_beyond_table_is_an_error() {
        let mut data = vec![0u8; 0x20];

        data[0x10..0x14].copy_from_slice(&64u32.to_le_bytes());

        assert!(parse_certificates(&data, 0x10, 16).is_err());
    }

    #[test]
    fn table_past_end_of_file_is_an_error() {
        let data = vec![0u8; 0x20];

        assert!(parse_certificates(&data, 0x10, 0x20).is_err());
        assert!(parse_certificates(&data, 0x30, 8).is_err());
    }

    #[test]
    fn certificate_type_names() {
        assert_eq!(
            certificate_type_name(0x0002),
            Some("WIN_CERT_TYPE_PKCS_SIGNED_DATA")
        );
        assert_eq!(
            certificate_type_name(0x0EF1),
            Some("WIN_CERT_TYPE_EFI_GUID")
        );
        assert_eq!(certificate_type_name(0x9999), None);
    }
}
