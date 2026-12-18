//! Raw FFI bindings to NetFilter SDK (netfilter2 / nfapi).
//!
//! Provides C-compatible ABI declarations for `nfapi.dll` and its kernel driver `netfilter2.sys`.

#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(non_upper_case_globals)]

use std::ffi::{c_char, c_int, c_uint};
// Windows SDK LONG/ULONG remain 32-bit on every target.
type c_long = i32;
type c_ulong = u32;

#[cfg(all(windows, feature = "dynamic"))]
pub mod dynamic;

pub const NF_TCP_PACKET_BUF_SIZE: usize = 8192;
pub const NF_UDP_PACKET_BUF_SIZE: usize = 2 * 65536;

pub const NF_MAX_ADDRESS_LENGTH: usize = 28;
pub const NF_MAX_IP_ADDRESS_LENGTH: usize = 16;
pub const MAX_PATH: usize = 260;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;

pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;

// Return status codes
pub const NF_STATUS_SUCCESS: i32 = 0;
pub const NF_STATUS_FAIL: i32 = -1;
pub const NF_STATUS_INVALID_ENDPOINT_ID: i32 = -2;
pub const NF_STATUS_NOT_INITIALIZED: i32 = -3;
pub const NF_STATUS_IO_ERROR: i32 = -4;
pub const NF_STATUS_REBOOT_REQUIRED: i32 = -5;

// Traffic direction
pub const NF_D_IN: u8 = 1;
pub const NF_D_OUT: u8 = 2;
pub const NF_D_BOTH: u8 = 3;

// Filtering flags
pub const NF_ALLOW: c_ulong = 0;
pub const NF_BLOCK: c_ulong = 1;
pub const NF_FILTER: c_ulong = 2;
pub const NF_SUSPENDED: c_ulong = 4;
pub const NF_OFFLINE: c_ulong = 8;
pub const NF_INDICATE_CONNECT_REQUESTS: c_ulong = 16;
pub const NF_DISABLE_REDIRECT_PROTECTION: c_ulong = 32;
pub const NF_PEND_CONNECT_REQUEST: c_ulong = 64;
pub const NF_FILTER_AS_IP_PACKETS: c_ulong = 128;
pub const NF_READONLY: c_ulong = 256;
pub const NF_CONTROL_FLOW: c_ulong = 512;
pub const NF_REDIRECT: c_ulong = 1024;
pub const NF_BYPASS_IP_PACKETS: c_ulong = 2048;

// Initialization flags
pub const NFF_NONE: c_ulong = 0;
pub const NFF_DONT_DISABLE_TEREDO: c_ulong = 1;
pub const NFF_DONT_DISABLE_TCP_OFFLOADING: c_ulong = 2;
pub const NFF_DISABLE_AUTO_REGISTER: c_ulong = 4;
pub const NFF_DISABLE_AUTO_START: c_ulong = 8;

// Driver types
pub const DT_UNKNOWN: c_ulong = 0;
pub const DT_TDI: c_ulong = 1;
pub const DT_WFP: c_ulong = 2;
pub const DT_SOCK: c_ulong = 3;

// IP flags
pub const NFIF_NONE: c_ulong = 0;
pub const NFIF_READONLY: c_ulong = 1;

pub type ENDPOINT_ID = u64;
pub type NF_STATUS = i32;

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NF_PORT_RANGE {
    pub valueLow: u16,
    pub valueHigh: u16,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_RULE {
    pub protocol: c_int,
    pub processId: c_ulong,
    pub direction: u8,
    pub localPort: u16,
    pub remotePort: u16,
    pub ip_family: u16,
    pub localIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub localIpAddressMask: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub remoteIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub remoteIpAddressMask: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub filteringFlag: c_ulong,
}

impl Default for NF_RULE {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_RULE_EX {
    pub protocol: c_int,
    pub processId: c_ulong,
    pub direction: u8,
    pub localPort: u16,
    pub remotePort: u16,
    pub ip_family: u16,
    pub localIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub localIpAddressMask: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub remoteIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub remoteIpAddressMask: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub filteringFlag: c_ulong,
    pub processName: [u16; MAX_PATH],
    pub localPortRange: NF_PORT_RANGE,
    pub remotePortRange: NF_PORT_RANGE,
    pub redirectTo: [u8; NF_MAX_ADDRESS_LENGTH],
    pub localProxyProcessId: c_ulong,
}

impl Default for NF_RULE_EX {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_TCP_CONN_INFO {
    pub filteringFlag: c_ulong,
    pub processId: c_ulong,
    pub direction: u8,
    pub ip_family: u16,
    pub localAddress: [u8; NF_MAX_ADDRESS_LENGTH],
    pub remoteAddress: [u8; NF_MAX_ADDRESS_LENGTH],
}

impl Default for NF_TCP_CONN_INFO {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_UDP_CONN_INFO {
    pub processId: c_ulong,
    pub ip_family: u16,
    pub localAddress: [u8; NF_MAX_ADDRESS_LENGTH],
}

impl Default for NF_UDP_CONN_INFO {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_UDP_CONN_REQUEST {
    pub filteringFlag: c_ulong,
    pub processId: c_ulong,
    pub ip_family: u16,
    pub localAddress: [u8; NF_MAX_ADDRESS_LENGTH],
    pub remoteAddress: [u8; NF_MAX_ADDRESS_LENGTH],
}

impl Default for NF_UDP_CONN_REQUEST {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_UDP_OPTIONS {
    pub flags: c_ulong,
    pub optionsLength: c_long,
    pub options: [u8; 1],
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_IP_PACKET_OPTIONS {
    pub ip_family: u16,
    pub ipHeaderSize: c_uint,
    pub compartmentId: c_ulong,
    pub interfaceIndex: c_ulong,
    pub subInterfaceIndex: c_ulong,
    pub flags: c_ulong,
}

impl Default for NF_IP_PACKET_OPTIONS {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_DATA {
    pub code: c_int,
    pub id: ENDPOINT_ID,
    pub bufferSize: c_ulong,
    pub buffer: [c_char; 1],
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NF_BUFFERS {
    pub inBuf: u64,
    pub inBufLen: u64,
    pub outBuf: u64,
    pub outBufLen: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NF_READ_RESULT {
    pub length: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NF_FLOWCTL_DATA {
    pub inLimit: u64,
    pub outLimit: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NF_FLOWCTL_MODIFY_DATA {
    pub fcHandle: c_uint,
    pub data: NF_FLOWCTL_DATA,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NF_FLOWCTL_STAT {
    pub inBytes: u64,
    pub outBytes: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug, Default)]
pub struct NF_FLOWCTL_SET_DATA {
    pub endpointId: u64,
    pub fcHandle: c_uint,
}

#[repr(C, packed)]
#[derive(Copy, Clone, Debug)]
pub struct NF_BINDING_RULE {
    pub protocol: c_int,
    pub processId: c_ulong,
    pub processName: [u16; MAX_PATH],
    pub localPort: u16,
    pub ip_family: u16,
    pub localIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub localIpAddressMask: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub newLocalIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub newLocalPort: u16,
    pub filteringFlag: c_ulong,
}

impl Default for NF_BINDING_RULE {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct NF_EventHandler {
    pub threadStart: Option<unsafe extern "C" fn()>,
    pub threadEnd: Option<unsafe extern "C" fn()>,
    pub tcpConnectRequest:
        Option<unsafe extern "C" fn(id: ENDPOINT_ID, pConnInfo: *mut NF_TCP_CONN_INFO)>,
    pub tcpConnected:
        Option<unsafe extern "C" fn(id: ENDPOINT_ID, pConnInfo: *mut NF_TCP_CONN_INFO)>,
    pub tcpClosed: Option<unsafe extern "C" fn(id: ENDPOINT_ID, pConnInfo: *mut NF_TCP_CONN_INFO)>,
    pub tcpReceive: Option<unsafe extern "C" fn(id: ENDPOINT_ID, buf: *const c_char, len: c_int)>,
    pub tcpSend: Option<unsafe extern "C" fn(id: ENDPOINT_ID, buf: *const c_char, len: c_int)>,
    pub tcpCanReceive: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
    pub tcpCanSend: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
    pub udpCreated: Option<unsafe extern "C" fn(id: ENDPOINT_ID, pConnInfo: *mut NF_UDP_CONN_INFO)>,
    pub udpConnectRequest:
        Option<unsafe extern "C" fn(id: ENDPOINT_ID, pConnReq: *mut NF_UDP_CONN_REQUEST)>,
    pub udpClosed: Option<unsafe extern "C" fn(id: ENDPOINT_ID, pConnInfo: *mut NF_UDP_CONN_INFO)>,
    pub udpReceive: Option<
        unsafe extern "C" fn(
            id: ENDPOINT_ID,
            remoteAddress: *const u8,
            buf: *const c_char,
            len: c_int,
            options: *mut NF_UDP_OPTIONS,
        ),
    >,
    pub udpSend: Option<
        unsafe extern "C" fn(
            id: ENDPOINT_ID,
            remoteAddress: *const u8,
            buf: *const c_char,
            len: c_int,
            options: *mut NF_UDP_OPTIONS,
        ),
    >,
    pub udpCanReceive: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
    pub udpCanSend: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
}

impl Default for NF_EventHandler {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct NF_IPEventHandler {
    pub ipReceive: Option<
        unsafe extern "C" fn(buf: *const c_char, len: c_int, options: *mut NF_IP_PACKET_OPTIONS),
    >,
    pub ipSend: Option<
        unsafe extern "C" fn(buf: *const c_char, len: c_int, options: *mut NF_IP_PACKET_OPTIONS),
    >,
}

impl Default for NF_IPEventHandler {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[cfg(all(windows, feature = "static-link"))]
unsafe extern "C" {
    pub fn nf_init(driverName: *const c_char, pHandler: *mut NF_EventHandler) -> NF_STATUS;
    pub fn nf_free();

    pub fn nf_registerDriver(driverName: *const c_char) -> NF_STATUS;
    pub fn nf_registerDriverEx(driverName: *const c_char, driverPath: *const c_char) -> NF_STATUS;
    pub fn nf_unRegisterDriver(driverName: *const c_char) -> NF_STATUS;

    pub fn nf_tcpSetConnectionState(id: ENDPOINT_ID, suspended: c_int) -> NF_STATUS;
    pub fn nf_tcpPostSend(id: ENDPOINT_ID, buf: *const c_char, len: c_int) -> NF_STATUS;
    pub fn nf_tcpPostReceive(id: ENDPOINT_ID, buf: *const c_char, len: c_int) -> NF_STATUS;
    pub fn nf_tcpClose(id: ENDPOINT_ID) -> NF_STATUS;
    pub fn nf_setTCPTimeout(timeout: c_ulong) -> c_ulong;
    pub fn nf_tcpDisableFiltering(id: ENDPOINT_ID) -> NF_STATUS;

    pub fn nf_udpSetConnectionState(id: ENDPOINT_ID, suspended: c_int) -> NF_STATUS;
    pub fn nf_udpPostSend(
        id: ENDPOINT_ID,
        remoteAddress: *const u8,
        buf: *const c_char,
        len: c_int,
        options: *mut NF_UDP_OPTIONS,
    ) -> NF_STATUS;
    pub fn nf_udpPostReceive(
        id: ENDPOINT_ID,
        remoteAddress: *const u8,
        buf: *const c_char,
        len: c_int,
        options: *mut NF_UDP_OPTIONS,
    ) -> NF_STATUS;
    pub fn nf_udpDisableFiltering(id: ENDPOINT_ID) -> NF_STATUS;

    pub fn nf_ipPostSend(
        buf: *const c_char,
        len: c_int,
        options: *mut NF_IP_PACKET_OPTIONS,
    ) -> NF_STATUS;
    pub fn nf_ipPostReceive(
        buf: *const c_char,
        len: c_int,
        options: *mut NF_IP_PACKET_OPTIONS,
    ) -> NF_STATUS;

    pub fn nf_addRule(pRule: *const NF_RULE, toHead: c_int) -> NF_STATUS;
    pub fn nf_deleteRules() -> NF_STATUS;
    pub fn nf_setRules(pRules: *const NF_RULE, count: c_int) -> NF_STATUS;
    pub fn nf_addRuleEx(pRule: *const NF_RULE_EX, toHead: c_int) -> NF_STATUS;
    pub fn nf_setRulesEx(pRules: *const NF_RULE_EX, count: c_int) -> NF_STATUS;

    pub fn nf_getConnCount() -> c_ulong;
    pub fn nf_tcpSetSockOpt(
        id: ENDPOINT_ID,
        optname: c_int,
        optval: *const c_char,
        optlen: c_int,
    ) -> NF_STATUS;

    pub fn nf_getProcessNameA(processId: c_ulong, buf: *mut c_char, len: c_ulong) -> c_int;
    pub fn nf_getProcessNameW(processId: c_ulong, buf: *mut u16, len: c_ulong) -> c_int;
    pub fn nf_getProcessNameFromKernel(processId: c_ulong, buf: *mut u16, len: c_ulong) -> c_int;

    pub fn nf_adjustProcessPriviledges();
    pub fn nf_tcpIsProxy(processId: c_ulong) -> c_int;
    pub fn nf_setOptions(nThreads: c_ulong, flags: c_ulong);

    pub fn nf_completeTCPConnectRequest(
        id: ENDPOINT_ID,
        pConnInfo: *mut NF_TCP_CONN_INFO,
    ) -> NF_STATUS;
    pub fn nf_completeUDPConnectRequest(
        id: ENDPOINT_ID,
        pConnInfo: *mut NF_UDP_CONN_REQUEST,
    ) -> NF_STATUS;

    pub fn nf_getTCPConnInfo(id: ENDPOINT_ID, pConnInfo: *mut NF_TCP_CONN_INFO) -> NF_STATUS;
    pub fn nf_getUDPConnInfo(id: ENDPOINT_ID, pConnInfo: *mut NF_UDP_CONN_INFO) -> NF_STATUS;

    pub fn nf_setIPEventHandler(pHandler: *mut NF_IPEventHandler);

    pub fn nf_addFlowCtl(pData: *mut NF_FLOWCTL_DATA, pFcHandle: *mut c_uint) -> NF_STATUS;
    pub fn nf_deleteFlowCtl(fcHandle: c_uint) -> NF_STATUS;
    pub fn nf_setTCPFlowCtl(id: ENDPOINT_ID, fcHandle: c_uint) -> NF_STATUS;
    pub fn nf_setUDPFlowCtl(id: ENDPOINT_ID, fcHandle: c_uint) -> NF_STATUS;
    pub fn nf_modifyFlowCtl(fcHandle: c_uint, pData: *mut NF_FLOWCTL_DATA) -> NF_STATUS;
    pub fn nf_getFlowCtlStat(fcHandle: c_uint, pStat: *mut NF_FLOWCTL_STAT) -> NF_STATUS;
    pub fn nf_getTCPStat(id: ENDPOINT_ID, pStat: *mut NF_FLOWCTL_STAT) -> NF_STATUS;
    pub fn nf_getUDPStat(id: ENDPOINT_ID, pStat: *mut NF_FLOWCTL_STAT) -> NF_STATUS;

    pub fn nf_addBindingRule(pRule: *const NF_BINDING_RULE, toHead: c_int) -> NF_STATUS;
    pub fn nf_deleteBindingRules() -> NF_STATUS;

    pub fn nf_getDriverType() -> c_ulong;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn verify_abi_sizes_and_offsets() {
        assert_eq!(size_of::<NF_RULE>(), 83);
        assert_eq!(offset_of!(NF_RULE, filteringFlag), 79);

        assert_eq!(size_of::<NF_RULE_EX>(), 643);
        assert_eq!(offset_of!(NF_RULE_EX, filteringFlag), 79);
        assert_eq!(offset_of!(NF_RULE_EX, processName), 83);
        assert_eq!(offset_of!(NF_RULE_EX, redirectTo), 611);
        assert_eq!(offset_of!(NF_RULE_EX, localProxyProcessId), 639);

        assert_eq!(size_of::<NF_PORT_RANGE>(), 4);

        assert_eq!(size_of::<NF_TCP_CONN_INFO>(), 67);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, localAddress), 11);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, remoteAddress), 39);

        assert_eq!(size_of::<NF_UDP_CONN_INFO>(), 34);
        assert_eq!(size_of::<NF_UDP_CONN_REQUEST>(), 66);
        assert_eq!(size_of::<NF_UDP_OPTIONS>(), 9);
        assert_eq!(size_of::<NF_IP_PACKET_OPTIONS>(), 22);

        assert_eq!(size_of::<NF_DATA>(), 17);
        assert_eq!(size_of::<NF_BUFFERS>(), 32);
        assert_eq!(size_of::<NF_FLOWCTL_DATA>(), 16);
        assert_eq!(size_of::<NF_FLOWCTL_MODIFY_DATA>(), 20);
        assert_eq!(size_of::<NF_FLOWCTL_STAT>(), 16);
        assert_eq!(size_of::<NF_FLOWCTL_SET_DATA>(), 12);
        assert_eq!(size_of::<NF_BINDING_RULE>(), 586);

        assert_eq!(size_of::<NF_EventHandler>(), 16 * size_of::<usize>());
        assert_eq!(
            offset_of!(NF_EventHandler, tcpConnectRequest),
            2 * size_of::<usize>()
        );
        assert_eq!(
            offset_of!(NF_EventHandler, udpSend),
            13 * size_of::<usize>()
        );

        assert_eq!(size_of::<NF_IPEventHandler>(), 2 * size_of::<usize>());
    }
}
