use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{AeadInPlace, KeyInit},
};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    crypto::{
        ALGORITHM, CryptoError, Digest, EXPANDED_SECRET_KEY_LEN, PrivateKey, Signature, keccak256,
    },
    storage_fs::{atomic_write, read_bounded, secure_directory},
};

const VERSION: u8 = 1;
const STORE_MARKER: &[u8] = b"QuantumSafe store verifier v1";
const HANDLE_LEN: usize = 16;
const HEADER_LEN: usize = 1 + HANDLE_LEN + 2 + 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const OVERHEAD: usize = SALT_LEN + NONCE_LEN + TAG_LEN;
const PUBLIC_END: usize = HEADER_LEN + crate::crypto::PUBLIC_KEY_LEN;
const RECORD_LEN: usize = PUBLIC_END + EXPANDED_SECRET_KEY_LEN + OVERHEAD;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    InvalidPassword,
    InvalidHandle,
    NotFound,
    AlreadyExists,
    Busy,
    InvalidRecord,
    Authentication,
    Randomness,
    Storage,
    Crypto(CryptoError),
    ConfirmationRequired,
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::NotFound,
            io::ErrorKind::AlreadyExists => Self::AlreadyExists,
            io::ErrorKind::InvalidData => Self::InvalidRecord,
            _ => Self::Storage,
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Password(Vec<u8>);

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Password {
    pub fn new(mut bytes: Vec<u8>) -> Result<Self, StoreError> {
        if !(12..=1024).contains(&bytes.len()) {
            bytes.zeroize();
            return Err(StoreError::InvalidPassword);
        }
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyHandle([u8; HANDLE_LEN]);

impl KeyHandle {
    pub fn parse(value: &str) -> Result<Self, StoreError> {
        let mut bytes = [0; HANDLE_LEN];
        hex::decode_to_slice(value, &mut bytes).map_err(|_| StoreError::InvalidHandle)?;
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(StoreError::InvalidHandle);
        }
        Ok(Self(bytes))
    }

    pub fn encode(self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    pub key_handle: String,
    pub public_key: String,
    pub pk_hash: String,
    pub algorithm: u16,
}

pub struct Store {
    root: PathBuf,
    password: Password,
    _lock: fs::File,
}

impl Store {
    pub fn open(root: &Path, password: Password) -> Result<Self, StoreError> {
        secure_directory(root)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("store.lock"))?;
        lock.try_lock().map_err(|_| StoreError::Busy)?;
        let marker = root.join("store.qsv");
        let size = STORE_MARKER.len() + OVERHEAD;
        match read_bounded(&marker, size) {
            Ok(bytes) => {
                let check = unseal(&password, STORE_MARKER, &bytes)?;
                if check.as_slice() != STORE_MARKER {
                    return Err(StoreError::Authentication);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let check = seal(&password, STORE_MARKER, STORE_MARKER)?;
                atomic_write(&marker, &check, false)?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            root: root.to_path_buf(),
            password,
            _lock: lock,
        })
    }

    pub fn create_key(&self) -> Result<KeyInfo, StoreError> {
        let handle = KeyHandle(random()?);
        let (pk, sk) = PrivateKey::generate().map_err(StoreError::Crypto)?;
        let hash = keccak256(&pk);
        let mut record = Vec::with_capacity(RECORD_LEN);
        record.push(VERSION);
        record.extend_from_slice(&handle.0);
        record.extend_from_slice(&ALGORITHM.to_be_bytes());
        record.extend_from_slice(&hash);
        let encrypted = seal(&self.password, &record, sk.bytes())?;
        record.extend_from_slice(&pk);
        record.extend(encrypted);
        atomic_write(&self.record_path(handle), &record, false)?;
        Ok(key_info(handle, &pk, &hash))
    }

    pub fn get(&self, handle: KeyHandle) -> Result<KeyInfo, StoreError> {
        let record = self.read_record(handle)?;
        let public_key = &record[HEADER_LEN..PUBLIC_END];
        Ok(key_info(handle, public_key, &keccak256(public_key)))
    }

    pub fn list(&self) -> Result<Vec<KeyInfo>, StoreError> {
        let mut keys = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let path = entry?.path();
            if path.extension().is_some_and(|value| value == "qsk") {
                let handle = path
                    .file_stem()
                    .and_then(|value| value.to_str())
                    .ok_or(StoreError::InvalidRecord)
                    .and_then(KeyHandle::parse)?;
                keys.push(self.get(handle)?);
            }
        }
        keys.sort_unstable_by(|a, b| a.key_handle.cmp(&b.key_handle));
        Ok(keys)
    }

    pub fn export_backup(&self, handle: KeyHandle, confirmed: bool) -> Result<String, StoreError> {
        if !confirmed {
            return Err(StoreError::ConfirmationRequired);
        }
        let record = self.read_record(handle)?;
        let _ = self.decrypt(&record)?;
        let filename = format!("{}.qsbak", handle.encode());
        atomic_write(&self.root.join(&filename), &record, false)?;
        Ok(filename)
    }

    pub(crate) fn sign_digest(
        &self,
        handle: KeyHandle,
        digest: &Digest,
    ) -> Result<Signature, StoreError> {
        let record = self.read_record(handle)?;
        self.decrypt(&record)?
            .sign(digest)
            .map_err(StoreError::Crypto)
    }

    fn decrypt(&self, record: &[u8]) -> Result<PrivateKey, StoreError> {
        let secret = unseal(&self.password, &record[..HEADER_LEN], &record[PUBLIC_END..])?;
        PrivateKey::from_bytes(&secret).map_err(StoreError::Crypto)
    }

    fn record_path(&self, handle: KeyHandle) -> PathBuf {
        self.root.join(format!("{}.qsk", handle.encode()))
    }

    fn read_record(&self, handle: KeyHandle) -> Result<Vec<u8>, StoreError> {
        let record = read_bounded(&self.record_path(handle), RECORD_LEN)?;
        if record.len() != RECORD_LEN
            || record[0] != VERSION
            || record[1..1 + HANDLE_LEN] != handle.0
            || record[1 + HANDLE_LEN..1 + HANDLE_LEN + 2] != ALGORITHM.to_be_bytes()
            || record[HEADER_LEN - 32..HEADER_LEN] != keccak256(&record[HEADER_LEN..PUBLIC_END])
        {
            return Err(StoreError::InvalidRecord);
        }
        Ok(record)
    }
}

fn key_info(handle: KeyHandle, public_key: &[u8], pk_hash: &Digest) -> KeyInfo {
    KeyInfo {
        key_handle: handle.encode(),
        public_key: hex::encode(public_key),
        pk_hash: hex::encode(pk_hash),
        algorithm: ALGORITHM,
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Randomness)?;
    Ok(bytes)
}

fn cipher(password: &Password, salt: &[u8]) -> Result<Aes256Gcm, StoreError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| StoreError::Storage)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(&password.0, salt, key.as_mut())
        .map_err(|_| StoreError::Storage)?;
    Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| StoreError::Storage)
}

fn seal(password: &Password, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, StoreError> {
    let salt: [u8; SALT_LEN] = random()?;
    let nonce: [u8; NONCE_LEN] = random()?;
    let mut record = Vec::with_capacity(plaintext.len() + OVERHEAD);
    let mut encrypted = Zeroizing::new(plaintext.to_vec());
    let tag = cipher(password, &salt)?
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut encrypted)
        .map_err(|_| StoreError::Storage)?;
    record.extend_from_slice(&salt);
    record.extend_from_slice(&nonce);
    record.extend_from_slice(&encrypted);
    record.extend_from_slice(&tag);
    Ok(record)
}

fn unseal(
    password: &Password,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    if sealed.len() < OVERHEAD {
        return Err(StoreError::InvalidRecord);
    }
    let (salt, rest) = sealed.split_at(SALT_LEN);
    let (nonce, rest) = rest.split_at(NONCE_LEN);
    let (encrypted, tag) = rest.split_at(rest.len() - TAG_LEN);
    let mut decrypted = Zeroizing::new(encrypted.to_vec());
    cipher(password, salt)?
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut decrypted, tag.into())
        .map_err(|_| StoreError::Authentication)?;
    Ok(decrypted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{PublicKey, verify};

    fn password() -> Password {
        Password::new(random::<32>().unwrap().to_vec()).unwrap()
    }

    #[test]
    fn encrypted_store_round_trip_and_backup_confirmation() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("keys");
        let raw: [u8; 32] = random().unwrap();
        let store = Store::open(&root, Password::new(raw.to_vec()).unwrap()).unwrap();
        assert!(matches!(
            Store::open(&root, password()),
            Err(StoreError::Busy)
        ));
        let info = store.create_key().unwrap();
        let handle = KeyHandle::parse(&info.key_handle).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
        assert_eq!(store.get(handle).unwrap().pk_hash, info.pk_hash);
        let digest = [1; 32];
        let pk: PublicKey = hex::decode(&info.public_key).unwrap().try_into().unwrap();
        assert!(verify(
            &pk,
            &digest,
            &store.sign_digest(handle, &digest).unwrap()
        ));
        assert_eq!(
            store.export_backup(handle, false),
            Err(StoreError::ConfirmationRequired)
        );
        let backup = root.join(store.export_backup(handle, true).unwrap());
        assert_eq!(
            fs::read(backup).unwrap(),
            fs::read(store.record_path(handle)).unwrap()
        );
        assert_eq!(
            store.export_backup(handle, true),
            Err(StoreError::AlreadyExists)
        );
        drop(store);
        assert!(matches!(
            Store::open(&root, password()),
            Err(StoreError::Authentication)
        ));
        let store = Store::open(&root, Password::new(raw.to_vec()).unwrap()).unwrap();
        assert!(verify(
            &pk,
            &digest,
            &store.sign_digest(handle, &digest).unwrap()
        ));
    }

    #[test]
    fn rejects_tampered_truncated_and_swapped_records() {
        let parent = tempfile::tempdir().unwrap();
        let store = Store::open(&parent.path().join("keys"), password()).unwrap();
        let first = KeyHandle::parse(&store.create_key().unwrap().key_handle).unwrap();
        let second = KeyHandle::parse(&store.create_key().unwrap().key_handle).unwrap();
        let path = store.record_path(first);
        let original = fs::read(&path).unwrap();
        let mut altered = original.clone();
        altered[PUBLIC_END + SALT_LEN + NONCE_LEN] ^= 1;
        fs::write(&path, altered).unwrap();
        assert_eq!(
            store.sign_digest(first, &[0; 32]),
            Err(StoreError::Authentication)
        );
        fs::write(&path, &original[..RECORD_LEN - 1]).unwrap();
        assert_eq!(store.get(first).err(), Some(StoreError::InvalidRecord));
        fs::write(&path, fs::read(store.record_path(second)).unwrap()).unwrap();
        assert_eq!(store.get(first).err(), Some(StoreError::InvalidRecord));
        let mut altered = original;
        altered[PUBLIC_END - 1] ^= 1;
        fs::write(&path, altered).unwrap();
        assert_eq!(store.get(first).err(), Some(StoreError::InvalidRecord));
    }

    #[test]
    fn password_is_redacted_and_zeroizes() {
        fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
        zeroizes_on_drop::<Password>();
        let mut password = password();
        assert_eq!(format!("{password:?}"), "[REDACTED]");
        password.zeroize();
        assert!(password.0.is_empty());
        assert!(Password::new(vec![]).is_err());
    }
}
