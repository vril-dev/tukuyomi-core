//! The error codes of HTTP/3 (RFC 9114, section 8.1) and of QPACK (RFC 9204, section 6) that the proxy sends.

pub const H3_NO_ERROR: u32 = 0x0100;
pub const H3_INTERNAL_ERROR: u32 = 0x0102;
pub const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
pub const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
pub const H3_FRAME_UNEXPECTED: u32 = 0x0105;
pub const H3_FRAME_ERROR: u32 = 0x0106;
pub const H3_EXCESSIVE_LOAD: u32 = 0x0107;
pub const H3_ID_ERROR: u32 = 0x0108;
pub const H3_SETTINGS_ERROR: u32 = 0x0109;
pub const H3_MISSING_SETTINGS: u32 = 0x010a;
pub const H3_REQUEST_REJECTED: u32 = 0x010b;
pub const H3_REQUEST_CANCELLED: u32 = 0x010c;
pub const H3_REQUEST_INCOMPLETE: u32 = 0x010d;
pub const H3_MESSAGE_ERROR: u32 = 0x010e;
pub const QPACK_DECOMPRESSION_FAILED: u32 = 0x0200;
pub const QPACK_ENCODER_STREAM_ERROR: u32 = 0x0201;
pub const QPACK_DECODER_STREAM_ERROR: u32 = 0x0202;
