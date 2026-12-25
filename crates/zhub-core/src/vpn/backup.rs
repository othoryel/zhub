use super::*;

pub(super) fn derive_backup_key(passphrase: &str, salt: &[u8]) -> ZhubResult<Zeroizing<[u8; 32]>> {
    if passphrase.chars().count() < PASSWORD_MIN_LENGTH {
        return Err(ZhubError::validation(
            "passphrase",
            format!("passphrase must be at least {PASSWORD_MIN_LENGTH} characters"),
        ));
    }
    let params = scrypt::Params::new(15, 8, 1, 32)
        .map_err(|e| ZhubError::Crypto(format!("invalid scrypt params: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, key.as_mut())
        .map_err(|e| ZhubError::Crypto(format!("scrypt key derivation failed: {e}")))?;
    Ok(key)
}

pub fn encrypt_backup(payload: &Value, passphrase: &str) -> ZhubResult<Vec<u8>> {
    if !payload.is_object() {
        return Err(ZhubError::validation(
            "payload",
            "backup payload must be a JSON object",
        ));
    }
    let plain = Zeroizing::new(serde_json::to_vec(payload)?);
    if plain.len() > MAX_BACKUP_SIZE - (HEADER_SIZE + TAG_SIZE) {
        return Err(ZhubError::validation("payload", "backup payload too large"));
    }

    let mut salt = [0u8; SALT_SIZE];
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = [0u8; HEADER_SIZE];
    header[..8].copy_from_slice(BACKUP_MAGIC);
    header[8..8 + SALT_SIZE].copy_from_slice(&salt);
    header[8 + SALT_SIZE..HEADER_SIZE].copy_from_slice(&nonce_bytes);

    let key = derive_backup_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| ZhubError::Crypto(format!("failed to initialize AES-256-GCM: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plain.as_slice(),
                aad: &header,
            },
        )
        .map_err(|e| ZhubError::Crypto(format!("backup encryption failed: {e}")))?;

    let mut out = Vec::with_capacity(HEADER_SIZE + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_backup(blob: &[u8], passphrase: &str) -> ZhubResult<Value> {
    if blob.len() > MAX_BACKUP_SIZE {
        return Err(ZhubError::validation(
            "backup",
            "backup exceeds maximum size of 1 MiB",
        ));
    }
    if blob.len() < HEADER_SIZE + TAG_SIZE || &blob[..8] != BACKUP_MAGIC {
        return Err(ZhubError::Crypto(
            "unrecognized backup format".to_string(),
        ));
    }

    let salt = &blob[8..8 + SALT_SIZE];
    let nonce_bytes = &blob[8 + SALT_SIZE..HEADER_SIZE];
    let header = &blob[..HEADER_SIZE];
    let ciphertext = &blob[HEADER_SIZE..];

    let key = derive_backup_key(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| ZhubError::Crypto(format!("failed to initialize AES-256-GCM: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| ZhubError::Crypto("invalid passphrase or corrupted backup".to_string()))?,
    );

    let payload: Value = serde_json::from_slice(plain.as_slice())
        .map_err(|_| ZhubError::Crypto("corrupted backup JSON payload".to_string()))?;
    if !payload.is_object() || payload.get("schema") != Some(&json!(1)) {
        return Err(ZhubError::Crypto("unsupported backup schema version".to_string()));
    }
    Ok(payload)
}

