use super::*;
#[test]
#[ignore = "manual performance measurement"]
fn route_trace_cost_bridge() {
    let config=br#"{"rules":["TAG,browser,work"],"classifiers":[{"when":"MATCH","set":{"browser":true}}],"proxies":[{"name":"landing","type":"socks5","server":"127.0.0.1","port":1080,"dialer":"entry"},{"name":"entry","type":"http","server":"127.0.0.1","port":1081}],"groups":[{"name":"work","source":{"type":"manual","members":["landing"]},"selected":"landing","type":"select"}]}"#;
    let engine = engine_create(config.as_ptr(), config.len());
    assert!(!engine.is_null());
    let run = |recorded| {
        let mut rule = std::ptr::null_mut();
        let mut tags = std::ptr::null_mut();
        let mut trace = std::ptr::null_mut();
        unsafe {
            engine_decide_with_rule_recorded(
                engine,
                b"1.1.1.1".as_ptr(),
                7,
                443,
                std::ptr::null(),
                0,
                0,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                0,
                std::ptr::null(),
                0,
                0,
                &mut rule,
                std::ptr::null_mut(),
                &mut tags,
                if recorded {
                    &mut trace
                } else {
                    std::ptr::null_mut()
                },
            );
            if recorded {
                let bytes = std::ffi::CStr::from_ptr(trace).to_bytes();
                std::hint::black_box(
                    serde_json::from_slice::<std::sync::Arc<flow::RouteTrace>>(bytes).unwrap(),
                );
            }
            for pointer in [rule, tags, trace] {
                if !pointer.is_null() {
                    free_string(pointer);
                }
            }
        }
    };
    for recorded in [false, true] {
        let before = std::time::Instant::now();
        for _ in 0..100_000 {
            run(recorded);
        }
        eprintln!(
            "ffi_recorded={recorded} ns_per_call={}",
            before.elapsed().as_nanos() / 100_000
        );
    }
    unsafe {
        engine_destroy(engine);
    }
}
