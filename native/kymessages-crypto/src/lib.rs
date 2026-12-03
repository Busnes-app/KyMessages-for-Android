//! KyMessages Android JNI bridge over vodozemac 0.11.2 (Olm and Megolm).
//!
//! Mirrors `KyMessages-Native/web/crypto/src/lib.rs` byte-for-byte: keys, ciphertexts and
//! signatures cross the boundary as unpadded base64 strings; pickles are encrypted under a
//! caller-supplied 32-byte key. Nothing here talks to the network or touches disk.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{LazyLock, Mutex};

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use vodozemac::megolm::{
    ExportedSessionKey, GroupSession as VGroupSession, GroupSessionPickle,
    InboundGroupSession as VInboundGroupSession, InboundGroupSessionPickle, MegolmMessage,
    SessionConfig as MegolmConfig, SessionKey,
};
use vodozemac::olm::{
    Account as VAccount, AccountPickle, OlmMessage, Session as VSession, SessionConfig as OlmConfig,
    SessionPickle,
};
use vodozemac::{
    Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature, base64_decode, base64_encode,
};

struct HandleStore<T> {
    next_id: i64,
    items: BTreeMap<i64, T>,
}

impl<T> HandleStore<T> {
    fn new() -> Self {
        Self { next_id: 1, items: BTreeMap::new() }
    }

    fn insert(&mut self, value: T) -> i64 {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).expect("handle overflow");
        self.items.insert(id, value);
        id
    }

    fn get(&self, id: i64) -> Result<&T, String> {
        self.items.get(&id).ok_or_else(|| "invalid or closed crypto handle".to_string())
    }

    fn get_mut(&mut self, id: i64) -> Result<&mut T, String> {
        self.items.get_mut(&id).ok_or_else(|| "invalid or closed crypto handle".to_string())
    }

    fn remove(&mut self, id: i64) {
        self.items.remove(&id);
    }
}

static ACCOUNTS: LazyLock<Mutex<HandleStore<VAccount>>> =
    LazyLock::new(|| Mutex::new(HandleStore::new()));
static SESSIONS: LazyLock<Mutex<HandleStore<VSession>>> =
    LazyLock::new(|| Mutex::new(HandleStore::new()));
static GROUP_SESSIONS: LazyLock<Mutex<HandleStore<VGroupSession>>> =
    LazyLock::new(|| Mutex::new(HandleStore::new()));
static INBOUND_GROUP_SESSIONS: LazyLock<Mutex<HandleStore<VInboundGroupSession>>> =
    LazyLock::new(|| Mutex::new(HandleStore::new()));

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    m.lock().map_err(|_| "crypto mutex poisoned".to_string())
}

fn jstr(env: &mut JNIEnv, s: &JString) -> Result<String, String> {
    env.get_string(s).map(|v| v.into()).map_err(|e| e.to_string())
}

fn jkey32(env: &JNIEnv, arr: &JByteArray) -> Result<[u8; 32], String> {
    let bytes = env.convert_byte_array(arr).map_err(|e| e.to_string())?;
    bytes.try_into().map_err(|_| "pickle key must be 32 bytes".to_string())
}

fn curve(key: &str) -> Result<Curve25519PublicKey, String> {
    Curve25519PublicKey::from_base64(key).map_err(|e| e.to_string())
}

fn keys_json(keys: impl IntoIterator<Item = (String, Curve25519PublicKey)>) -> String {
    let map: BTreeMap<String, String> = keys.into_iter().map(|(id, k)| (id, k.to_base64())).collect();
    serde_json::to_string(&map).expect("string map always serializes")
}

fn throw(env: &mut JNIEnv, msg: &str) {
    let _ = env.throw_new("java/lang/IllegalStateException", msg);
}

fn run_str<F>(env: &mut JNIEnv, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv) -> Result<String, String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(s)) => env
            .new_string(s)
            .map(|js| js.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        Ok(Err(e)) => {
            throw(env, &e);
            std::ptr::null_mut()
        }
        Err(_) => {
            throw(env, "native crypto panic");
            std::ptr::null_mut()
        }
    }
}

fn run_long<F>(env: &mut JNIEnv, f: F) -> jlong
where
    F: FnOnce(&mut JNIEnv) -> Result<i64, String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            throw(env, &e);
            0
        }
        Err(_) => {
            throw(env, "native crypto panic");
            0
        }
    }
}

fn run_int<F>(env: &mut JNIEnv, f: F) -> jint
where
    F: FnOnce(&mut JNIEnv) -> Result<i32, String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            throw(env, &e);
            -1
        }
        Err(_) => {
            throw(env, "native crypto panic");
            -1
        }
    }
}

fn run_unit<F>(env: &mut JNIEnv, f: F)
where
    F: FnOnce(&mut JNIEnv) -> Result<(), String>,
{
    match catch_unwind(AssertUnwindSafe(|| f(env))) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => throw(env, &e),
        Err(_) => throw(env, "native crypto panic"),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_verifyEd25519(
    mut env: JNIEnv,
    _cls: JClass,
    key: JString,
    message: JString,
    signature: JString,
) -> jboolean {
    let ok = catch_unwind(AssertUnwindSafe(|| -> bool {
        let Ok(k) = jstr(&mut env, &key) else { return false };
        let Ok(m) = jstr(&mut env, &message) else { return false };
        let Ok(s) = jstr(&mut env, &signature) else { return false };
        match (Ed25519PublicKey::from_base64(&k), Ed25519Signature::from_base64(&s)) {
            (Ok(pk), Ok(sig)) => pk.verify(m.as_bytes(), &sig).is_ok(),
            _ => false,
        }
    }))
    .unwrap_or(false);
    if ok { JNI_TRUE } else { JNI_FALSE }
}

// --- Account ---

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountNew(
    mut env: JNIEnv,
    _cls: JClass,
) -> jlong {
    run_long(&mut env, |_| Ok(lock(&ACCOUNTS)?.insert(VAccount::new())))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountFromPickle(
    mut env: JNIEnv,
    _cls: JClass,
    pickle: JString,
    key: JByteArray,
) -> jlong {
    run_long(&mut env, |env| {
        let p = jstr(env, &pickle)?;
        let k = jkey32(env, &key)?;
        let dec = AccountPickle::from_encrypted(&p, &k).map_err(|e| e.to_string())?;
        Ok(lock(&ACCOUNTS)?.insert(VAccount::from_pickle(dec)))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountDestroy(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    run_unit(&mut env, |_| {
        lock(&ACCOUNTS)?.remove(handle);
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountPickle(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    key: JByteArray,
) -> jstring {
    run_str(&mut env, |env| {
        let k = jkey32(env, &key)?;
        let store = lock(&ACCOUNTS)?;
        Ok(store.get(handle)?.pickle().encrypt(&k))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountEd25519(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| Ok(lock(&ACCOUNTS)?.get(handle)?.ed25519_key().to_base64()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountCurve25519(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| Ok(lock(&ACCOUNTS)?.get(handle)?.curve25519_key().to_base64()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountSign(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    message: JString,
) -> jstring {
    run_str(&mut env, |env| {
        let msg = jstr(env, &message)?;
        Ok(lock(&ACCOUNTS)?.get(handle)?.sign(&msg).to_base64())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountMaxOneTimeKeys(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jint {
    run_int(&mut env, |_| {
        let n = lock(&ACCOUNTS)?.get(handle)?.max_number_of_one_time_keys();
        i32::try_from(n).map_err(|_| "count overflow".to_string())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountGenerateOneTimeKeys(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    count: jint,
) {
    run_unit(&mut env, |_| {
        let n = usize::try_from(count).map_err(|_| "negative count".to_string())?;
        lock(&ACCOUNTS)?.get_mut(handle)?.generate_one_time_keys(n);
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountOneTimeKeysJson(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| {
        let store = lock(&ACCOUNTS)?;
        let acct = store.get(handle)?;
        Ok(keys_json(acct.one_time_keys().into_iter().map(|(id, k)| (id.to_base64(), k))))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountGenerateFallbackKey(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    run_unit(&mut env, |_| {
        lock(&ACCOUNTS)?.get_mut(handle)?.generate_fallback_key();
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountFallbackKeyJson(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| {
        let store = lock(&ACCOUNTS)?;
        let acct = store.get(handle)?;
        Ok(keys_json(acct.fallback_key().into_iter().map(|(id, k)| (id.to_base64(), k))))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountMarkKeysAsPublished(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    run_unit(&mut env, |_| {
        lock(&ACCOUNTS)?.get_mut(handle)?.mark_keys_as_published();
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountCreateOutboundSession(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    identity_key: JString,
    one_time_key: JString,
) -> jlong {
    run_long(&mut env, |env| {
        let id = jstr(env, &identity_key)?;
        let otk = jstr(env, &one_time_key)?;
        let session = {
            let store = lock(&ACCOUNTS)?;
            store
                .get(handle)?
                .create_outbound_session(OlmConfig::version_1(), curve(&id)?, curve(&otk)?)
                .map_err(|e| e.to_string())?
        };
        Ok(lock(&SESSIONS)?.insert(session))
    })
}

/// Returns JSON `{"session_handle": <i64>, "plaintext": "..."}`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_accountCreateInboundSession(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    identity_key: JString,
    ciphertext: JString,
) -> jstring {
    run_str(&mut env, |env| {
        let id = jstr(env, &identity_key)?;
        let ct = jstr(env, &ciphertext)?;
        let bytes = base64_decode(&ct).map_err(|e| e.to_string())?;
        let OlmMessage::PreKey(m) = OlmMessage::from_parts(0, &bytes).map_err(|e| e.to_string())?
        else {
            return Err("not a pre-key message".to_string());
        };
        let r = {
            let mut store = lock(&ACCOUNTS)?;
            store
                .get_mut(handle)?
                .create_inbound_session(OlmConfig::version_1(), curve(&id)?, &m)
                .map_err(|e| e.to_string())?
        };
        let plaintext = String::from_utf8(r.plaintext).map_err(|e| e.to_string())?;
        let session_handle = lock(&SESSIONS)?.insert(r.session);
        Ok(serde_json::json!({
            "session_handle": session_handle,
            "plaintext": plaintext,
        })
        .to_string())
    })
}

// --- Olm Session ---

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_sessionFromPickle(
    mut env: JNIEnv,
    _cls: JClass,
    pickle: JString,
    key: JByteArray,
) -> jlong {
    run_long(&mut env, |env| {
        let p = jstr(env, &pickle)?;
        let k = jkey32(env, &key)?;
        let dec = SessionPickle::from_encrypted(&p, &k).map_err(|e| e.to_string())?;
        Ok(lock(&SESSIONS)?.insert(VSession::from_pickle(dec)))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_sessionDestroy(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    run_unit(&mut env, |_| {
        lock(&SESSIONS)?.remove(handle);
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_sessionPickle(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    key: JByteArray,
) -> jstring {
    run_str(&mut env, |env| {
        let k = jkey32(env, &key)?;
        Ok(lock(&SESSIONS)?.get(handle)?.pickle().encrypt(&k))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_sessionId(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| Ok(lock(&SESSIONS)?.get(handle)?.session_id()))
}

/// Returns JSON `{"type": <0|1>, "ciphertext": "..."}`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_sessionEncrypt(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    plaintext: JString,
) -> jstring {
    run_str(&mut env, |env| {
        let pt = jstr(env, &plaintext)?;
        let (msg_type, bytes) = lock(&SESSIONS)?
            .get_mut(handle)?
            .encrypt(&pt)
            .map_err(|e| e.to_string())?
            .to_parts();
        Ok(serde_json::json!({
            "type": msg_type,
            "ciphertext": base64_encode(bytes),
        })
        .to_string())
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_sessionDecrypt(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    message_type: jint,
    ciphertext: JString,
) -> jstring {
    run_str(&mut env, |env| {
        let msg_type = usize::try_from(message_type).map_err(|_| "invalid message type".to_string())?;
        let ct = jstr(env, &ciphertext)?;
        let bytes = base64_decode(&ct).map_err(|e| e.to_string())?;
        let m = OlmMessage::from_parts(msg_type, &bytes).map_err(|e| e.to_string())?;
        let pt = lock(&SESSIONS)?
            .get_mut(handle)?
            .decrypt(&m)
            .map_err(|e| e.to_string())?;
        String::from_utf8(pt).map_err(|e| e.to_string())
    })
}

// --- Megolm Outbound GroupSession ---

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionNew(
    mut env: JNIEnv,
    _cls: JClass,
) -> jlong {
    run_long(&mut env, |_| {
        Ok(lock(&GROUP_SESSIONS)?.insert(VGroupSession::new(MegolmConfig::version_1())))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionFromPickle(
    mut env: JNIEnv,
    _cls: JClass,
    pickle: JString,
    key: JByteArray,
) -> jlong {
    run_long(&mut env, |env| {
        let p = jstr(env, &pickle)?;
        let k = jkey32(env, &key)?;
        let dec = GroupSessionPickle::from_encrypted(&p, &k).map_err(|e| e.to_string())?;
        Ok(lock(&GROUP_SESSIONS)?.insert(VGroupSession::from_pickle(dec)))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionDestroy(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    run_unit(&mut env, |_| {
        lock(&GROUP_SESSIONS)?.remove(handle);
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionPickle(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    key: JByteArray,
) -> jstring {
    run_str(&mut env, |env| {
        let k = jkey32(env, &key)?;
        Ok(lock(&GROUP_SESSIONS)?.get(handle)?.pickle().encrypt(&k))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionId(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| Ok(lock(&GROUP_SESSIONS)?.get(handle)?.session_id()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionMessageIndex(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jlong {
    run_long(&mut env, |_| {
        Ok(i64::from(lock(&GROUP_SESSIONS)?.get(handle)?.message_index()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionKey(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| Ok(lock(&GROUP_SESSIONS)?.get(handle)?.session_key().to_base64()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_groupSessionEncrypt(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    plaintext: JString,
) -> jstring {
    run_str(&mut env, |env| {
        let pt = jstr(env, &plaintext)?;
        Ok(lock(&GROUP_SESSIONS)?.get_mut(handle)?.encrypt(&pt).to_base64())
    })
}

// --- Megolm InboundGroupSession ---

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionNew(
    mut env: JNIEnv,
    _cls: JClass,
    session_key: JString,
) -> jlong {
    run_long(&mut env, |env| {
        let sk = jstr(env, &session_key)?;
        let key = SessionKey::from_base64(&sk).map_err(|e| e.to_string())?;
        let s = VInboundGroupSession::new(&key, MegolmConfig::version_1());
        Ok(lock(&INBOUND_GROUP_SESSIONS)?.insert(s))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionImport(
    mut env: JNIEnv,
    _cls: JClass,
    exported_key: JString,
) -> jlong {
    run_long(&mut env, |env| {
        let ek = jstr(env, &exported_key)?;
        let key = ExportedSessionKey::from_base64(&ek).map_err(|e| e.to_string())?;
        let s = VInboundGroupSession::import(&key, MegolmConfig::version_1());
        Ok(lock(&INBOUND_GROUP_SESSIONS)?.insert(s))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionFromPickle(
    mut env: JNIEnv,
    _cls: JClass,
    pickle: JString,
    key: JByteArray,
) -> jlong {
    run_long(&mut env, |env| {
        let p = jstr(env, &pickle)?;
        let k = jkey32(env, &key)?;
        let dec = InboundGroupSessionPickle::from_encrypted(&p, &k).map_err(|e| e.to_string())?;
        Ok(lock(&INBOUND_GROUP_SESSIONS)?.insert(VInboundGroupSession::from_pickle(dec)))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionDestroy(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) {
    run_unit(&mut env, |_| {
        lock(&INBOUND_GROUP_SESSIONS)?.remove(handle);
        Ok(())
    });
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionPickle(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    key: JByteArray,
) -> jstring {
    run_str(&mut env, |env| {
        let k = jkey32(env, &key)?;
        Ok(lock(&INBOUND_GROUP_SESSIONS)?.get(handle)?.pickle().encrypt(&k))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionId(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| Ok(lock(&INBOUND_GROUP_SESSIONS)?.get(handle)?.session_id()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionFirstKnownIndex(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jlong {
    run_long(&mut env, |_| {
        Ok(i64::from(lock(&INBOUND_GROUP_SESSIONS)?.get(handle)?.first_known_index()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionExportAtFirstKnownIndex(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
) -> jstring {
    run_str(&mut env, |_| {
        Ok(lock(&INBOUND_GROUP_SESSIONS)?
            .get(handle)?
            .export_at_first_known_index()
            .to_base64())
    })
}

/// Returns JSON `{"plaintext": "...", "message_index": <u32>}`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_kysecurity_messages_core_crypto_VodozemacNative_inboundGroupSessionDecrypt(
    mut env: JNIEnv,
    _cls: JClass,
    handle: jlong,
    ciphertext: JString,
) -> jstring {
    run_str(&mut env, |env| {
        let ct = jstr(env, &ciphertext)?;
        let m = MegolmMessage::from_base64(&ct).map_err(|e| e.to_string())?;
        let d = lock(&INBOUND_GROUP_SESSIONS)?
            .get_mut(handle)?
            .decrypt(&m)
            .map_err(|e| e.to_string())?;
        let plaintext = String::from_utf8(d.plaintext).map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "plaintext": plaintext,
            "message_index": d.message_index,
        })
        .to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn olm_and_megolm_roundtrip() {
        let mut bob = VAccount::new();
        bob.generate_one_time_keys(1);
        let otk = *bob.one_time_keys().values().next().unwrap();
        let alice = VAccount::new();
        let mut out = alice
            .create_outbound_session(OlmConfig::version_1(), bob.curve25519_key(), otk)
            .unwrap();
        let (msg_type, ct) = out.encrypt("hello").unwrap().to_parts();
        assert_eq!(msg_type, 0);
        let OlmMessage::PreKey(pk) = OlmMessage::from_parts(msg_type, &ct).unwrap() else {
            panic!("expected pre-key");
        };
        let inbound = bob.create_inbound_session(OlmConfig::version_1(), alice.curve25519_key(), &pk).unwrap();
        assert_eq!(inbound.plaintext, b"hello");

        let mut gs = VGroupSession::new(MegolmConfig::version_1());
        let sk = gs.session_key();
        let mut igs = VInboundGroupSession::new(&sk, MegolmConfig::version_1());
        let enc = gs.encrypt("room-msg").to_base64();
        let dec = igs.decrypt(&MegolmMessage::from_base64(&enc).unwrap()).unwrap();
        assert_eq!(dec.plaintext, b"room-msg");
        assert_eq!(dec.message_index, 0);
    }
}
