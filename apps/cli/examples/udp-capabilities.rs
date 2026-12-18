//! Queries batch-send and receive-coalescing capabilities of Quinn's native UDP socket on the current platform.
use quinn::Runtime;

fn main() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _entered = runtime.enter();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = quinn::TokioRuntime.wrap_udp_socket(socket).unwrap();
    println!("{}", serde_json::json!({
        "platform": std::env::consts::OS,
        "max_transmit_segments": socket.max_transmit_segments(),
        "max_receive_segments": socket.max_receive_segments(),
    }));
}
