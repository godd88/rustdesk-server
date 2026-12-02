use crate::peer::PeerMap;
use hbb_common::{
    bail,
    bytes::Bytes,
    bytes_codec::BytesCodec,
    futures_util::{sink::SinkExt, stream::StreamExt},
    timeout,
    tokio::net::TcpStream,
    tokio_util::codec::Framed,
    ResultType,
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{UnparsedPublicKey, ED25519},
};
use serde_derive::{Deserialize, Serialize};

pub(crate) const START_FRAME: &[u8] = b"\0every1s-register-v1";
const MAX_PROOF_BYTES: usize = 2048;
const MAX_PEER_ID_BYTES: usize = 253;
const EXCHANGE_TIMEOUT_MS: u64 = 5_000;

pub(crate) struct Registration {
    receipt_key: hmac::Key,
}

#[derive(Deserialize)]
struct Proof {
    rustdesk_id: String,
    public_key: String,
    session_sha256: String,
    rustdesk_signature: String,
    device_signature: String,
}

#[derive(Serialize)]
struct Receipt<'a> {
    rustdesk_id: &'a str,
    public_key: &'a str,
    session_sha256: &'a str,
    issued_at: u64,
}

impl Registration {
    pub(crate) fn from_config() -> ResultType<Option<Self>> {
        let secret = crate::common::get_arg("EVERY1S_REGISTRATION_SECRET");
        if secret.is_empty() {
            return Ok(None);
        }
        if secret.len() < 32 {
            bail!("EVERY1S_REGISTRATION_SECRET must contain at least 32 bytes");
        }
        Ok(Some(Self {
            receipt_key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        }))
    }

    pub(crate) async fn exchange(
        &self,
        stream: &mut Framed<TcpStream, BytesCodec>,
        peers: &PeerMap,
    ) -> ResultType<()> {
        stream.codec_mut().set_max_packet_length(MAX_PROOF_BYTES);
        let mut nonce = [0; 32];
        if SystemRandom::new().fill(&mut nonce).is_err() {
            bail!("Failed to generate an every1s registration challenge");
        }
        let nonce = base64::encode(nonce);
        let challenge = serde_json::to_vec(&serde_json::json!({"nonce": &nonce}))?;
        timeout(EXCHANGE_TIMEOUT_MS, stream.send(Bytes::from(challenge))).await??;

        let Some(frame) = timeout(EXCHANGE_TIMEOUT_MS, stream.next()).await? else {
            return Ok(());
        };
        let proof: Proof = serde_json::from_slice(&frame?)?;
        if !proof.valid_fields() {
            bail!("Invalid every1s registration fields");
        }
        let Some(peer) = peers.get(&proof.rustdesk_id).await else {
            bail!("Unregistered every1s device ID");
        };
        let receipt = {
            let peer = peer.read().await;
            if peer.guid.is_empty() || !proof.verifies(&nonce, &peer.pk) {
                bail!("Invalid every1s registration proof");
            }
            self.issue(&proof, crate::common::now())?
        };
        let response = serde_json::to_vec(&serde_json::json!({"registration_receipt": receipt}))?;
        timeout(EXCHANGE_TIMEOUT_MS, stream.send(Bytes::from(response))).await??;
        Ok(())
    }

    fn issue(&self, proof: &Proof, issued_at: u64) -> ResultType<String> {
        let receipt = Receipt {
            rustdesk_id: &proof.rustdesk_id,
            public_key: &proof.public_key,
            session_sha256: &proof.session_sha256,
            issued_at,
        };
        let payload = base64::encode_config(serde_json::to_vec(&receipt)?, base64::URL_SAFE_NO_PAD);
        let mac = hmac::sign(&self.receipt_key, payload.as_bytes());
        let signature = base64::encode_config(mac.as_ref(), base64::URL_SAFE_NO_PAD);
        Ok(format!("{payload}.{signature}"))
    }
}

impl Proof {
    fn valid_fields(&self) -> bool {
        (6..=MAX_PEER_ID_BYTES).contains(&self.rustdesk_id.len())
            && !self.rustdesk_id.chars().any(|ch| {
                ch.is_whitespace() || ch.is_control() || "\"<>/\\|?*".contains(ch)
            })
            && self.session_sha256.len() == 64
            && self
                .session_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && canonical_base64(&self.public_key, 32).is_some()
    }

    fn verifies(&self, nonce: &str, rustdesk_key: &[u8]) -> bool {
        let Some(device_key) = canonical_base64(&self.public_key, 32) else {
            return false;
        };
        let Some(rustdesk_signature) = canonical_base64(&self.rustdesk_signature, 64) else {
            return false;
        };
        let Some(device_signature) = canonical_base64(&self.device_signature, 64) else {
            return false;
        };
        UnparsedPublicKey::new(&ED25519, rustdesk_key)
            .verify(&self.signed_message(nonce, "rustdesk"), &rustdesk_signature)
            .is_ok()
            && UnparsedPublicKey::new(&ED25519, device_key)
                .verify(&self.signed_message(nonce, "device"), &device_signature)
                .is_ok()
    }

    fn signed_message(&self, nonce: &str, signer: &str) -> Vec<u8> {
        format!(
            "every1s-registration-{signer}-v1\n{nonce}\n{}\n{}\n{}",
            self.rustdesk_id, self.public_key, self.session_sha256
        )
        .into_bytes()
    }
}

fn canonical_base64(encoded: &str, size: usize) -> Option<Vec<u8>> {
    let decoded = base64::decode(encoded).ok()?;
    (decoded.len() == size && base64::encode(&decoded) == encoded).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn registration_requires_both_keys_for_this_challenge_and_session() {
        let rustdesk_key = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let device_key = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        let mut proof = Proof {
            rustdesk_id: "123456789".to_owned(),
            public_key: base64::encode(device_key.public_key().as_ref()),
            session_sha256: "a".repeat(64),
            rustdesk_signature: String::new(),
            device_signature: String::new(),
        };
        let nonce = base64::encode([3; 32]);
        proof.rustdesk_signature =
            base64::encode(rustdesk_key.sign(&proof.signed_message(&nonce, "rustdesk")).as_ref());
        proof.device_signature =
            base64::encode(device_key.sign(&proof.signed_message(&nonce, "device")).as_ref());
        let registered_key = rustdesk_key.public_key().as_ref();
        assert!(proof.valid_fields());
        assert!(proof.verifies(&nonce, registered_key));
        assert!(!proof.verifies(&base64::encode([4; 32]), registered_key));
        assert!(!proof.verifies(&nonce, device_key.public_key().as_ref()));
        proof.rustdesk_id = "987654321".to_owned();
        assert!(!proof.verifies(&nonce, registered_key));
        proof.rustdesk_id = "123456789".to_owned();
        proof.session_sha256 = "b".repeat(64);
        assert!(!proof.verifies(&nonce, registered_key));
    }

    #[test]
    fn receipt_uses_the_web_payload_and_mac_format() {
        let registration = Registration {
            receipt_key: hmac::Key::new(hmac::HMAC_SHA256, &[3; 32]),
        };
        let proof = Proof {
            rustdesk_id: "123456789".to_owned(),
            public_key: base64::encode([2; 32]),
            session_sha256: "a".repeat(64),
            rustdesk_signature: String::new(),
            device_signature: String::new(),
        };
        let receipt = registration.issue(&proof, 1_700_000_000).unwrap();
        let (_, mac) = receipt.split_once('.').unwrap();
        // Generated independently with Python's json, base64 and hmac modules.
        assert_eq!(mac, "PSOK9NM2BfwHRMKur-NRwkTGHbzh-LXhwd3lMkK4fgA");
    }
}
