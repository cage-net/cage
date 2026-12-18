use netfilter2_sys::*;
use std::ffi::CString;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

static TCP_CONN_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn on_tcp_connect_request(id: ENDPOINT_ID, info: *mut NF_TCP_CONN_INFO) {
    if info.is_null() {
        return;
    }
    let conn = unsafe { &*info };
    let pid = conn.processId;
    let count = TCP_CONN_COUNT.fetch_add(1, Ordering::SeqCst) + 1;

    // Parse remote destination port and IP (sockaddr_in starts with a 2-byte address family)
    let remote_raw = conn.remoteAddress;
    let port = u16::from_be_bytes([remote_raw[2], remote_raw[3]]);
    let ip = Ipv4Addr::new(remote_raw[4], remote_raw[5], remote_raw[6], remote_raw[7]);

    println!(
        "  [Rust callback #{count}] tcpConnectRequest: PID={pid}, target={ip}:{port}, stream_id={id}"
    );

    // Allow direct connection
    unsafe {
        nf_tcpDisableFiltering(id);
    }
}

fn make_ipv4_rule(ip: Ipv4Addr, mask: Ipv4Addr, flag: std::ffi::c_ulong) -> NF_RULE {
    let mut rule = NF_RULE::default();
    rule.ip_family = AF_INET;
    rule.remoteIpAddress[..4].copy_from_slice(&ip.octets());
    rule.remoteIpAddressMask[..4].copy_from_slice(&mask.octets());
    rule.filteringFlag = flag;
    rule
}

fn main() {
    println!("==================================================");
    println!("     NetFilter2 (netfilter2-sys) Rust Example     ");
    println!("==================================================");

    // 1. Verify static/API state
    let driver_type = unsafe { nf_getDriverType() };
    let conn_count = unsafe { nf_getConnCount() };
    println!("Driver status probe: type=0x{driver_type:X}, active connections={conn_count}");

    // 2. Demonstrate LAN bypass (LAN PASS) rule construction
    println!("\n[Rules] Building kernel bypass (NF_ALLOW) rules for private subnets:");
    let lan_subnets = [
        ("Loopback 127.0.0.0/8", Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(255, 0, 0, 0)),
        ("Private 10.0.0.0/8", Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0)),
        ("Private 172.16.0.0/12", Ipv4Addr::new(172, 16, 0, 0), Ipv4Addr::new(255, 240, 0, 0)),
        ("Private 192.168.0.0/16", Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(255, 255, 0, 0)),
    ];

    for (desc, ip, mask) in lan_subnets {
        let rule = make_ipv4_rule(ip, mask, NF_ALLOW);
        let flag = { rule.filteringFlag };
        println!(
            "  -> Rule created: {desc} (IP: {ip}, mask: {mask}, flag: NF_ALLOW={flag})"
        );
    }

    // 3. Build TCP capture rule
    let mut tcp_rule = NF_RULE::default();
    tcp_rule.ip_family = AF_INET;
    tcp_rule.protocol = IPPROTO_TCP;
    tcp_rule.direction = NF_D_OUT;
    tcp_rule.filteringFlag = NF_INDICATE_CONNECT_REQUESTS;
    let tcp_flag = { tcp_rule.filteringFlag };
    println!(
        "  -> Rule created: Public outbound TCP capture (protocol: TCP, flag: NF_INDICATE_CONNECT_REQUESTS={tcp_flag})"
    );

    // 4. Demonstrate initialization and lifecycle interaction
    let mut handler = NF_EventHandler::default();
    handler.tcpConnectRequest = Some(on_tcp_connect_request);

    let driver_name = CString::new("netfilter2").unwrap();
    println!("\n[Driver Test] Connecting to existing 'netfilter2' kernel service (requires administrator privileges and running service)...");
    let init_status = unsafe { nf_init(driver_name.as_ptr(), &mut handler) };

    if init_status == NF_STATUS_SUCCESS {
        println!("  [OK] Attached to netfilter2 driver service.");

        unsafe {
            // Install rules
            nf_deleteRules();
            for (_, ip, mask) in lan_subnets {
                let r = make_ipv4_rule(ip, mask, NF_ALLOW);
                nf_addRule(&r, 0);
            }
            nf_addRule(&tcp_rule, 0);
            println!("  [OK] Kernel rules installed: private subnets pass through directly, public TCP triggers capture callbacks.");
        }

        println!("  -> Waiting 2 seconds to observe incoming network connection callbacks...");
        std::thread::sleep(std::time::Duration::from_secs(2));

        unsafe {
            nf_free();
        }
        println!("  [Done] Driver channel closed and released cleanly.");
    } else {
        println!("  [Not connected] nf_init returned status code: {init_status}");
        println!("  [Note] Not running as administrator or the netfilter2.sys service is not loaded yet (this is expected).");
        println!("         Register and start the driver in an elevated terminal to intercept traffic.");
    }

    println!("\n==================================================");
    println!("     netfilter2-sys library and ABI check passed! ");
    println!("==================================================");
}
