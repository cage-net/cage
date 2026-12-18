//! The direct profiles supply separate, channel-bound keys and unambiguous
//! request and response encodings. This proof never confirms a target dial.
use ring::hmac;
use subtle::ConstantTimeEq;

pub const PROOF_LEN: usize = 16;

#[derive(Debug, Clone)]
pub struct ServerProof([u8; PROOF_LEN]);

impl ServerProof {
    pub fn calculate(key: &[u8; 32], client_auth: &[u8], response_context: &[u8]) -> Self {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let mut mac = hmac::Context::with_key(&key);
        mac.update(client_auth);
        mac.update(response_context);
        Self(mac.sign().as_ref()[..PROOF_LEN].try_into().unwrap())
    }

    pub fn bytes(&self) -> &[u8; PROOF_LEN] {
        &self.0
    }

    pub fn verify(&self, received: &[u8]) -> bool {
        bool::from(self.0.as_slice().ct_eq(received))
    }
}

impl PartialEq for ServerProof {
    fn eq(&self, other: &Self) -> bool {
        self.verify(other.bytes())
    }
}

impl Eq for ServerProof {}
