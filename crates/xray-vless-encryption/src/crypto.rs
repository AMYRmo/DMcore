use std::io;

use aes::Aes256;
use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ctr::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

use crate::{crypto_error, invalid_data};

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const MAX_NONCE: [u8; 12] = [0xff; 12];

/// The pinned peer detects the client's AEAD from the authenticated length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Default for CipherSuite {
    fn default() -> Self {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("aes") {
            return Self::Aes256Gcm;
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq") {
            return Self::Aes256Gcm;
        }
        Self::ChaCha20Poly1305
    }
}

pub(crate) fn derive(context: &[u8], material: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(blake3::Hasher::new_derive_key_bytes(context));
    hasher.update(material);
    let mut output = Zeroizing::new([0; 32]);
    // Zeroize the XOF state as well as the material-bearing hasher.
    let mut reader = Zeroizing::new(hasher.finalize_xof());
    reader.fill(output.as_mut());
    output
}

pub(crate) struct Aead {
    key: LessSafeKey,
    pub(crate) nonce: [u8; 12],
    pub(crate) suite: CipherSuite,
}

impl Aead {
    pub(crate) fn new(context: &[u8], material: &[u8], suite: CipherSuite) -> io::Result<Self> {
        let key = derive(context, material);
        let algorithm = match suite {
            CipherSuite::Aes256Gcm => &aead::AES_256_GCM,
            CipherSuite::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        Ok(Self {
            key: LessSafeKey::new(
                UnboundKey::new(algorithm, key.as_ref()).map_err(|_| crypto_error())?,
            ),
            nonce: [0; 12],
            suite,
        })
    }

    fn advance(&mut self) -> Nonce {
        for byte in self.nonce.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
        Nonce::assume_unique_for_key(self.nonce)
    }

    pub(crate) fn seal(&mut self, data: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
        let nonce = self.advance();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad), data)
            .map_err(|_| crypto_error())
    }

    pub(crate) fn open(&mut self, data: &mut [u8], aad: &[u8]) -> io::Result<usize> {
        let nonce = self.advance();
        self.key
            .open_in_place(nonce, Aad::from(aad), data)
            .map(|plain| plain.len())
            .map_err(|_| invalid_data())
    }

    // Reserved nonce for the server's NFS-authenticated 1-RTT reply. This does
    // not advance the client's NFS message counter.
    pub(crate) fn open_server_hello(&self, data: &mut [u8]) -> io::Result<usize> {
        self.key
            .open_in_place(Nonce::assume_unique_for_key(MAX_NONCE), Aad::empty(), data)
            .map(|plain| plain.len())
            .map_err(|_| invalid_data())
    }
}

pub(crate) struct HeaderMask(ctr::Ctr128BE<Aes256>);

impl HeaderMask {
    pub(crate) fn new(material: &[u8], iv: &[u8; 16]) -> Self {
        let key = derive(b"VLESS", material);
        Self(ctr::Ctr128BE::<Aes256>::new((&*key).into(), iv.into()))
    }

    pub(crate) fn apply(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.0.try_apply_keystream(data).map_err(|_| crypto_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| (i.wrapping_mul(197).wrapping_add(131)) as u8)
            .collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn binary_kdf_and_both_aeads_match_pinned_go_vectors() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/vless-encryption/primitives.json"
        ))
        .unwrap();
        assert_eq!(
            fixture["upstream"],
            "676eaf66f8f05d4d558ee7a74b4736623d3feeb9"
        );
        for vector in fixture["vectors"].as_array().unwrap() {
            let context = unhex(vector["context"].as_str().unwrap());
            let material = unhex(vector["material"].as_str().unwrap());
            assert_eq!(
                derive(&context, &material).as_slice(),
                unhex(vector["derived"].as_str().unwrap())
            );
            for (name, suite) in [
                ("aes", CipherSuite::Aes256Gcm),
                ("chacha", CipherSuite::ChaCha20Poly1305),
            ] {
                let mut aead = Aead::new(&context, &material, suite).unwrap();
                let mut data = pattern(31);
                aead.seal(&mut data, &[23, 3, 3, 0, 47]).unwrap();
                assert_eq!(data, unhex(vector[name].as_str().unwrap()));
                assert_eq!(aead.nonce[11], 1);
            }
        }
        let mut mask = HeaderMask::new(&pattern(96), pattern(16).as_slice().try_into().unwrap());
        let mut data = pattern(1088);
        // CTR state must survive arbitrary header/key-blob fragmentation.
        for chunk in data.chunks_mut(5) {
            mask.apply(chunk).unwrap();
        }
        assert_eq!(data, unhex(fixture["ctr"].as_str().unwrap()));
    }

    #[test]
    fn header_mask_counter_carries_like_pinned_go() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/vless-encryption/primitives.json"
        ))
        .unwrap();
        // The IVs carry out of the low 32 and 64 counter bits and wrap all 128,
        // which a narrower big-endian counter would get wrong.
        let vectors = fixture["ctrCarry"].as_array().unwrap();
        assert_eq!(vectors.len(), 3);
        for vector in vectors {
            let iv: [u8; 16] = unhex(vector["iv"].as_str().unwrap()).try_into().unwrap();
            let mut mask = HeaderMask::new(&pattern(96), &iv);
            let mut data = pattern(80);
            for chunk in data.chunks_mut(7) {
                mask.apply(chunk).unwrap();
            }
            assert_eq!(
                data,
                unhex(vector["masked"].as_str().unwrap()),
                "{}",
                vector["iv"]
            );
        }
    }

    #[test]
    fn byte_context_api_preserves_utf8_api() {
        for context in ["", "VLESS", "ключ 🔑"] {
            assert_eq!(
                *derive(context.as_bytes(), &pattern(96)),
                blake3::derive_key(context, &pattern(96))
            );
        }
    }

    #[test]
    fn aead_seal_open_round_trips_and_rejects_tampering() {
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let mut seal = Aead::new(b"ctx", &pattern(96), suite).unwrap();
            let mut open = Aead::new(b"ctx", &pattern(96), suite).unwrap();
            let mut data = pattern(64);
            seal.seal(&mut data, &[23, 3, 3, 0, 80]).unwrap();
            let mut bad = data.clone();
            bad[10] ^= 1;
            assert!(open.open(&mut bad, &[23, 3, 3, 0, 80]).is_err());
            let plain = open.open(&mut data, &[23, 3, 3, 0, 80]).unwrap();
            assert_eq!(plain, 64);
            assert_eq!(&data[..plain], pattern(64).as_slice());
        }
    }
}
