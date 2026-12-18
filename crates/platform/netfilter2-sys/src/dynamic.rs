//! Runtime loading of the NetFilter SDK C API.
use crate::{
    NF_EventHandler as Handler, NF_RULE as Rule, NF_UDP_CONN_INFO as UdpInfo, NF_UDP_OPTIONS,
};
use libloading::Library;
use std::{ffi::c_char, path::Path};

pub type UdpPost =
    unsafe extern "C" fn(u64, *const u8, *const c_char, i32, *mut NF_UDP_OPTIONS) -> i32;
pub type TcpPost = unsafe extern "C" fn(u64, *const c_char, i32) -> i32;
pub struct Api {
    // Kept alive until nf_free has joined the callback threads.
    _library: Library,
    pub init: unsafe extern "C" fn(*const c_char, *mut Handler) -> i32,
    pub free: unsafe extern "C" fn(),
    pub options: unsafe extern "C" fn(u32, u32),
    pub set_rules: unsafe extern "C" fn(*const Rule, i32) -> i32,
    pub set_rules_ex: unsafe extern "C" fn(*const crate::NF_RULE_EX, i32) -> i32,
    pub udp_send: UdpPost,
    pub udp_receive: UdpPost,
    pub udp_disable: unsafe extern "C" fn(u64) -> i32,
    pub udp_info: unsafe extern "C" fn(u64, *mut UdpInfo) -> i32,
    pub tcp_send: TcpPost,
    pub tcp_receive: TcpPost,
    pub process_name: unsafe extern "C" fn(u32, *mut u16, u32) -> i32,
    pub process_name_w: unsafe extern "C" fn(u32, *mut u16, u32) -> i32,
    pub driver_type: unsafe extern "C" fn() -> u32,
}
impl Api {
    pub fn load(path: &Path) -> Result<Self, String> {
        // Full path and restricted dependency search avoid current-directory DLL loading.
        let library =
            unsafe { libloading::os::windows::Library::load_with_flags(path, 0x100 | 0x1000) }
                .map(Library::from)
                .map_err(|e| format!("Failed to load NetFilter API: {e}"))?;
        unsafe fn symbol<T: Copy>(library: &Library, name: &[u8]) -> Result<T, String> {
            unsafe { library.get::<T>(name) }
                .map(|s| *s)
                .map_err(|e| format!("Incompatible NetFilter API: {e}"))
        }
        // SAFETY: Function types match the SDK's _C_API declarations (__cdecl).
        unsafe {
            Ok(Self {
                init: symbol(&library, b"nf_init\0")?,
                free: symbol(&library, b"nf_free\0")?,
                options: symbol(&library, b"nf_setOptions\0")?,
                set_rules: symbol(&library, b"nf_setRules\0")?,
                set_rules_ex: symbol(&library, b"nf_setRulesEx\0")?,
                udp_send: symbol(&library, b"nf_udpPostSend\0")?,
                udp_receive: symbol(&library, b"nf_udpPostReceive\0")?,
                udp_disable: symbol(&library, b"nf_udpDisableFiltering\0")?,
                udp_info: symbol(&library, b"nf_getUDPConnInfo\0")?,
                tcp_send: symbol(&library, b"nf_tcpPostSend\0")?,
                tcp_receive: symbol(&library, b"nf_tcpPostReceive\0")?,
                process_name: symbol(&library, b"nf_getProcessNameFromKernel\0")?,
                process_name_w: symbol(&library, b"nf_getProcessNameW\0")?,
                driver_type: symbol(&library, b"nf_getDriverType\0")?,
                _library: library,
            })
        }
    }
}
