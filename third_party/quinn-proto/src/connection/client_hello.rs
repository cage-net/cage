use std::{net::SocketAddr, sync::Arc};

use crate::config::ClientHelloObserver;

const MAX_CLIENT_HELLO: usize = 32 * 1024;

pub(super) struct ClientHelloCapture {
    observer: Arc<ClientHelloObserver>,
    prefix: Vec<u8>,
}

impl ClientHelloCapture {
    pub(super) fn new(observer: Arc<ClientHelloObserver>) -> Self {
        Self {
            observer,
            prefix: Vec::new(),
        }
    }

    /// Return true when observation is finished and this capture can be dropped.
    pub(super) fn push(&mut self, peer: SocketAddr, mut data: &[u8]) -> bool {
        if let Some(header) = data.get(..4).filter(|_| self.prefix.is_empty()) {
            let Some(length) = hello_length(header) else {
                return true;
            };
            if let Some(hello) = data.get(..length) {
                (self.observer)(peer, hello);
                return true;
            }
        }
        if self.prefix.len() < 4 {
            let count = data.len().min(4 - self.prefix.len());
            self.prefix.extend_from_slice(&data[..count]);
            data = &data[count..];
            if self.prefix.len() < 4 {
                return false;
            }
        }
        let Some(length) = hello_length(&self.prefix[..4]) else {
            return true;
        };
        let count = data.len().min(length - self.prefix.len());
        self.prefix.extend_from_slice(&data[..count]);
        if self.prefix.len() == length {
            (self.observer)(peer, &self.prefix);
            return true;
        }
        false
    }
}

fn hello_length(header: &[u8]) -> Option<usize> {
    let size = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize + 4;
    (header[0] == 1 && size <= MAX_CLIENT_HELLO).then_some(size)
}
