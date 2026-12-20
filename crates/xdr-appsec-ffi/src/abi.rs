//! Cross-language FFI bridges:
//! - Flat C-ABI + `wasm32-unknown-unknown` linear-memory exports (Python `ctypes` & Go `wazero`)
//! - Pure-Rust zero-header JNI exports for `io.xdr.rasp.bridge.NativeBridge` (JDK 8–25)
//! - Opt-in raw Node-API v8 exports (`--features node-napi`) for Node.js native addons
//!
//! Every exported function wraps its execution inside [`std::panic::catch_unwind`] so a Rust panic
//! can never unwind across a foreign ABI boundary.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use xdr_appsec_engine::VERDICT_WIRE_LEN;

use crate::runtime::RaspRuntime;

/// Current binary FFI/TLV ABI version returned by `xdr_rasp_abi_version`.
pub const RASP_ABI_VERSION: u32 = 1;

/// Hard maximum byte ceiling for any single inbound FFI/JNI/Node-API/Wasm frame or allocation (16 MiB).
pub const MAX_FFI_FRAME_BYTES: usize = 16 * 1024 * 1024;

static LAST_LEN: AtomicUsize = AtomicUsize::new(0);

/// Opaque handle owning a live [`RaspRuntime`] instance across C-ABI, JNI, and Wasm boundaries.
pub struct RaspHandle {
    runtime: Arc<RaspRuntime>,
}

impl RaspHandle {
    pub(crate) fn from_runtime(runtime: Arc<RaspRuntime>) -> *mut Self {
        Box::into_raw(Box::new(Self { runtime }))
    }

    pub(crate) fn runtime(&self) -> &Arc<RaspRuntime> {
        &self.runtime
    }
}

/// Safely turns an FFI `(ptr, len)` pair into a byte slice, treating `len == 0` as empty even when
/// `ptr` is null, and rejecting lengths exceeding [`MAX_FFI_FRAME_BYTES`].
///
/// # Safety
/// When `len > 0`, `ptr` must be valid for reads of `len` bytes for `'a`.
unsafe fn slice_from_ffi<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len > MAX_FFI_FRAME_BYTES {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` points to `len` readable bytes (`len <= MAX_FFI_FRAME_BYTES`).
    Some(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn alloc_boxed_bytes(mut bytes: Vec<u8>) -> (*mut u8, usize) {
    let len = bytes.len();
    if len == 0 {
        return (ptr::null_mut(), 0);
    }
    bytes.shrink_to_fit();
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let ptr = Box::into_raw(boxed) as *mut u8;
    (ptr, len)
}

/// # Safety
/// `ptr` must have been allocated by [`alloc_boxed_bytes`] or [`xdr_wasm_alloc`] with exact `len`.
unsafe fn free_boxed_bytes(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: Reconstructs the exact `Box<[u8]>` slice allocated via `into_boxed_slice`.
    let _ = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len)) };
}

fn return_owned_bytes(bytes: Vec<u8>, out_len: *mut usize) -> *mut u8 {
    let (ptr, len) = alloc_boxed_bytes(bytes);
    LAST_LEN.store(len, Ordering::Release);
    if !out_len.is_null() {
        // SAFETY: Caller passed a valid writable pointer (or null, checked above).
        unsafe {
            *out_len = len;
        }
    }
    ptr
}

fn clear_out_len(out_len: *mut usize) {
    LAST_LEN.store(0, Ordering::Release);
    if !out_len.is_null() {
        // SAFETY: Caller passed a valid writable pointer (or null, checked above).
        unsafe {
            *out_len = 0;
        }
    }
}

// ============================================================================
// Flat C-ABI + Wasm Linear-Memory Exports
// ============================================================================

/// Returns the ABI version (`1`).
#[unsafe(no_mangle)]
pub extern "C" fn xdr_rasp_abi_version() -> u32 {
    RASP_ABI_VERSION
}

/// Allocates a zero-initialized `len`-byte buffer for Wasm/C hosts; free with [`xdr_wasm_free`].
/// Returns null if `len == 0` or `len > MAX_FFI_FRAME_BYTES`.
#[unsafe(no_mangle)]
pub extern "C" fn xdr_wasm_alloc(len: usize) -> *mut u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if len == 0 || len > MAX_FFI_FRAME_BYTES {
            return ptr::null_mut();
        }
        let buf = vec![0u8; len].into_boxed_slice();
        Box::into_raw(buf) as *mut u8
    }))
    .unwrap_or(ptr::null_mut())
}

/// Injects the current wall-clock Unix timestamp (in milliseconds) for `wasm32` hosts so trust
/// rotation expiry validation and OCSF timestamps have an accurate wall clock.
#[unsafe(no_mangle)]
pub extern "C" fn xdr_wasm_set_now_ms(now_ms: i64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        crate::runtime::set_injected_now_ms(now_ms);
    }));
}

/// Verifies and applies a DSSE-signed TUF-lite trust rotation or offline root recovery JSON
/// envelope against an explicit wall-clock timestamp `now_ms` (Unix milliseconds; pass `0` to fall
/// back to the timestamp previously injected via [`xdr_wasm_set_now_ms`]).
///
/// Returns `0` on success, `-1` on invalid arguments, `-2` on trust/expiry/signature rejection,
/// or `-3` on internal panic.
///
/// # Safety
/// `handle` must be a live handle returned by [`xdr_rasp_init`]; `dsse_ptr` must be readable for
/// `dsse_len` bytes when non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_wasm_apply_trust_rotation_at(
    handle: *mut RaspHandle,
    dsse_ptr: *const u8,
    dsse_len: usize,
    now_ms: i64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return -1;
        }
        // SAFETY: Validated by `slice_from_ffi`.
        let Some(dsse_bytes) = (unsafe { slice_from_ffi(dsse_ptr, dsse_len) }) else {
            return -1;
        };
        if dsse_bytes.is_empty() {
            return -1;
        }
        let Ok(dsse_str) = core::str::from_utf8(dsse_bytes) else {
            return -1;
        };
        let now_unix = if now_ms > 0 {
            now_ms / 1_000
        } else if now_ms == 0 {
            crate::runtime::injected_now_ms() / 1_000
        } else {
            -1
        };
        // SAFETY: Caller passed live handle from `xdr_rasp_init`.
        let rt = unsafe { &*handle }.runtime();
        match rt.apply_trust_rotation_dsse_at(dsse_str, now_unix) {
            Ok(_) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-3)
}

/// Frees a buffer previously allocated by [`xdr_wasm_alloc`].
///
/// # Safety
/// `ptr` must be null or a pointer returned by [`xdr_wasm_alloc`] with matching `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_wasm_free(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Delegated to caller's matching allocation contract.
        unsafe { free_boxed_bytes(ptr, len) };
    }));
}

/// Returns the exact byte length of the buffer most recently returned by
/// [`xdr_rasp_pop_events_jsonl`] or [`xdr_rasp_health_json`].
#[unsafe(no_mangle)]
pub extern "C" fn xdr_rasp_last_len() -> usize {
    LAST_LEN.load(Ordering::Acquire)
}

/// Initializes a [`RaspRuntime`] from JSON configuration bytes. Returns null on invalid config.
///
/// # Safety
/// When `cfg_len > 0`, `cfg_ptr` must be valid for reads of `cfg_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_init(cfg_ptr: *const u8, cfg_len: usize) -> *mut RaspHandle {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Validated by `slice_from_ffi`.
        let Some(cfg_bytes) = (unsafe { slice_from_ffi(cfg_ptr, cfg_len) }) else {
            return ptr::null_mut();
        };
        match RaspRuntime::from_json_bytes(cfg_bytes) {
            Ok(rt) => RaspHandle::from_runtime(rt),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

/// Verifies and hot-applies a DSSE-signed `app_policy` bundle JSON.
/// Returns `0` on success, `< 0` on rejection (`-1` invalid args, `-2` verify/version/compile fail).
///
/// # Safety
/// `handle` must be a live handle returned by [`xdr_rasp_init`]; `dsse_ptr`/`trust_ptr` must be
/// valid for reads of their respective byte lengths when non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_apply_policy_dsse(
    handle: *mut RaspHandle,
    dsse_ptr: *const u8,
    dsse_len: usize,
    trust_ptr: *const u8,
    trust_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return -1;
        }
        // SAFETY: Checked non-null and validated by `slice_from_ffi`.
        let (Some(dsse_bytes), Some(trust_bytes)) =
            (unsafe { slice_from_ffi(dsse_ptr, dsse_len) }, unsafe {
                slice_from_ffi(trust_ptr, trust_len)
            })
        else {
            return -1;
        };
        if dsse_bytes.is_empty() {
            return -1;
        }
        let Ok(dsse_str) = core::str::from_utf8(dsse_bytes) else {
            return -1;
        };
        let trust_override = if trust_bytes.is_empty() {
            None
        } else {
            let Ok(s) = core::str::from_utf8(trust_bytes) else {
                return -1;
            };
            Some(s)
        };
        // SAFETY: Caller passed live handle from `xdr_rasp_init`.
        let rt = unsafe { &*handle }.runtime();
        match rt.apply_policy_dsse(dsse_str, trust_override) {
            Ok(_) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-3)
}

/// Enables (`isolated != 0`) or disables (`isolated == 0`) workload HTTP 503 circuit isolation.
/// Returns `0` on success, `-1` on null handle.
///
/// # Safety
/// `handle` must be null or a live handle returned by [`xdr_rasp_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_set_workload_isolation(
    handle: *mut RaspHandle,
    isolated: u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return -1;
        }
        // SAFETY: Caller passed live handle from `xdr_rasp_init`.
        unsafe { &*handle }
            .runtime()
            .set_workload_isolation(isolated != 0);
        0
    }))
    .unwrap_or(-3)
}

/// Evaluates an inbound binary TLV frame (`XDRB`) and writes the 64-byte `VerdictWire` (`XDRV`)
/// into `out_verdict64_ptr`. Returns `0` on success, `< 0` on invalid pointers.
///
/// # Safety
/// `handle` must be a live handle, `frame_ptr` readable for `frame_len` bytes when non-zero, and
/// `out_verdict64_ptr` writable for at least 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_eval_tlv(
    handle: *mut RaspHandle,
    frame_ptr: *const u8,
    frame_len: usize,
    out_verdict64_ptr: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_verdict64_ptr.is_null() {
            return -1;
        }
        // SAFETY: Validated by `slice_from_ffi`.
        let Some(frame) = (unsafe { slice_from_ffi(frame_ptr, frame_len) }) else {
            return -1;
        };
        // SAFETY: Caller passed live handle.
        let verdict = unsafe { &*handle }.runtime().eval_tlv(frame);
        // SAFETY: Caller guarantees `out_verdict64_ptr` points to 64 writable bytes.
        unsafe {
            ptr::copy_nonoverlapping(verdict.as_ptr(), out_verdict64_ptr, VERDICT_WIRE_LEN);
        }
        0
    }))
    .unwrap_or(-3)
}

/// Stages a runtime class/script bytecode dump and writes its 64-byte ASCII hex SHA-256 ID into
/// `out_id_buf`. Returns `64` on success, `< 0` on error.
///
/// # Safety
/// `handle` must be a live handle, `label_ptr`/`data_ptr` readable for their lengths, and
/// `out_id_buf` writable for `out_id_cap` bytes (`>= 64`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_stage_class_dump(
    handle: *mut RaspHandle,
    label_ptr: *const u8,
    label_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    out_id_buf: *mut u8,
    out_id_cap: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_id_buf.is_null() || out_id_cap < 64 {
            return -1;
        }
        // SAFETY: Validated by `slice_from_ffi`.
        let (Some(label_bytes), Some(data_bytes)) =
            (unsafe { slice_from_ffi(label_ptr, label_len) }, unsafe {
                slice_from_ffi(data_ptr, data_len)
            })
        else {
            return -1;
        };
        let Ok(label) = core::str::from_utf8(label_bytes) else {
            return -1;
        };
        // SAFETY: Caller passed live handle.
        let rt = unsafe { &*handle }.runtime();
        match rt.stage_class_dump(label, data_bytes) {
            Ok(id) if id.len() == 64 => {
                // SAFETY: `out_id_buf` is non-null and `out_id_cap >= 64`.
                unsafe {
                    ptr::copy_nonoverlapping(id.as_ptr(), out_id_buf, 64);
                }
                64
            }
            _ => -2,
        }
    }))
    .unwrap_or(-3)
}

/// Drains up to `max_events` OCSF JSONL events from the outbox into a newly allocated buffer.
/// Writes length into `*out_len` (if non-null) and updates [`xdr_rasp_last_len`].
/// Free the returned non-null buffer with [`xdr_rasp_free_buf`].
///
/// # Safety
/// `handle` must be a live handle and `out_len` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_pop_events_jsonl(
    handle: *mut RaspHandle,
    max_events: u32,
    out_len: *mut usize,
) -> *mut u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            clear_out_len(out_len);
            return ptr::null_mut();
        }
        // SAFETY: Caller passed live handle.
        let jsonl = unsafe { &*handle }
            .runtime()
            .pop_events_jsonl(max_events as usize);
        return_owned_bytes(jsonl.into_bytes(), out_len)
    }))
    .unwrap_or_else(|_| {
        clear_out_len(out_len);
        ptr::null_mut()
    })
}

/// Returns the JSON health snapshot in a newly allocated buffer, updating `*out_len` (if non-null)
/// and [`xdr_rasp_last_len`]. Free with [`xdr_rasp_free_buf`].
///
/// # Safety
/// `handle` must be a live handle and `out_len` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_health_json(
    handle: *mut RaspHandle,
    out_len: *mut usize,
) -> *mut u8 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            clear_out_len(out_len);
            return ptr::null_mut();
        }
        // SAFETY: Caller passed live handle.
        let json = unsafe { &*handle }.runtime().health_json();
        return_owned_bytes(json.into_bytes(), out_len)
    }))
    .unwrap_or_else(|_| {
        clear_out_len(out_len);
        ptr::null_mut()
    })
}

/// Frees a buffer previously returned by [`xdr_rasp_pop_events_jsonl`] or [`xdr_rasp_health_json`].
///
/// # Safety
/// `ptr` must be null or a pointer returned by one of the buffer-returning exports with matching `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_free_buf(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Delegated to caller's matching allocation contract.
        unsafe { free_boxed_bytes(ptr, len) };
    }));
}

/// Shuts down and frees a [`RaspHandle`] allocated by [`xdr_rasp_init`]. Null is a no-op.
///
/// # Safety
/// `handle` must be null or a live handle returned by [`xdr_rasp_init`] and not previously freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xdr_rasp_shutdown(handle: *mut RaspHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        // SAFETY: Ownership transfers back to Box and shuts down background transport cleanly.
        let boxed = unsafe { Box::from_raw(handle) };
        boxed.runtime.shutdown();
    }));
}

// ============================================================================
// Pure-Rust Zero-Header JNI Exports (JDK 8–25)
// ============================================================================

#[cfg(not(target_arch = "wasm32"))]
pub mod jni {
    use std::ffi::c_void;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr;

    use crate::abi::{MAX_FFI_FRAME_BYTES, RASP_ABI_VERSION, RaspHandle};
    use crate::runtime::RaspRuntime;

    pub type JniEnv = *mut c_void;
    pub type JClass = *mut c_void;
    pub type JByteArray = *mut c_void;
    pub type JInt = i32;
    pub type JLong = i64;
    pub type JSize = i32;

    // Verified exact 0-based function pointer slots from OpenJDK `JNINativeInterface_` (`jni.h`).
    pub const JNI_SLOT_EXCEPTION_CLEAR: usize = 17;
    pub const JNI_SLOT_GET_ARRAY_LENGTH: usize = 171;
    pub const JNI_SLOT_NEW_BYTE_ARRAY: usize = 176;
    pub const JNI_SLOT_GET_BYTE_ARRAY_REGION: usize = 200;
    pub const JNI_SLOT_SET_BYTE_ARRAY_REGION: usize = 208;
    pub const JNI_SLOT_EXCEPTION_CHECK: usize = 228;

    type FnExceptionClear = unsafe extern "system" fn(JniEnv);
    type FnGetArrayLength = unsafe extern "system" fn(JniEnv, JByteArray) -> JSize;
    type FnNewByteArray = unsafe extern "system" fn(JniEnv, JSize) -> JByteArray;
    type FnGetByteArrayRegion =
        unsafe extern "system" fn(JniEnv, JByteArray, JSize, JSize, *mut i8);
    type FnSetByteArrayRegion =
        unsafe extern "system" fn(JniEnv, JByteArray, JSize, JSize, *const i8);
    type FnExceptionCheck = unsafe extern "system" fn(JniEnv) -> u8;

    /// # Safety
    /// `env` must be a valid JNIEnv pointer whose first word points to a `JNINativeInterface_` table.
    unsafe fn jni_vtable(env: JniEnv) -> Option<*const *const c_void> {
        if env.is_null() {
            return None;
        }
        // SAFETY: `JNIEnv*` points to `const struct JNINativeInterface_*`.
        let vtable = unsafe { *(env as *const *const *const c_void) };
        if vtable.is_null() { None } else { Some(vtable) }
    }

    /// Returns `true` if a JVM exception is pending on `env` (or if `env` is invalid).
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` whose vtable includes slot 228 (`ExceptionCheck`).
    unsafe fn jni_exception_check(env: JniEnv) -> bool {
        // SAFETY: Checked by `jni_vtable`.
        let Some(vtable) = (unsafe { jni_vtable(env) }) else {
            return true;
        };
        // SAFETY: Slot 228 is `ExceptionCheck` in OpenJDK `JNINativeInterface_`.
        let check_ptr = unsafe { *vtable.add(JNI_SLOT_EXCEPTION_CHECK) };
        if check_ptr.is_null() {
            return false;
        }
        // SAFETY: Function pointer signature matches OpenJDK `ExceptionCheck`.
        let check: FnExceptionCheck = unsafe { std::mem::transmute(check_ptr) };
        unsafe { check(env) != 0 }
    }

    /// Clears a pending JVM exception raised by our own JNI call (slot 17 `ExceptionClear`) so
    /// fail-open paths never leak pending JVM exceptions back to the caller.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` whose vtable includes slot 17 (`ExceptionClear`).
    unsafe fn jni_exception_clear(env: JniEnv) {
        // SAFETY: Checked by `jni_vtable`.
        let Some(vtable) = (unsafe { jni_vtable(env) }) else {
            return;
        };
        // SAFETY: Slot 17 is `ExceptionClear` in OpenJDK `JNINativeInterface_`.
        let clear_ptr = unsafe { *vtable.add(JNI_SLOT_EXCEPTION_CLEAR) };
        if clear_ptr.is_null() {
            return;
        }
        // SAFETY: Function pointer signature matches OpenJDK `ExceptionClear`.
        let clear: FnExceptionClear = unsafe { std::mem::transmute(clear_ptr) };
        unsafe { clear(env) };
    }

    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `arr` must be null or a valid `jbyteArray`.
    unsafe fn jni_read_bytes(env: JniEnv, arr: JByteArray) -> Option<Vec<u8>> {
        if arr.is_null() {
            return None;
        }
        // SAFETY: Valid JNIEnv*.
        if unsafe { jni_exception_check(env) } {
            return None;
        }
        // SAFETY: Checked by `jni_vtable`.
        let vtable = unsafe { jni_vtable(env) }?;
        // SAFETY: Slot 171 is `GetArrayLength` in OpenJDK `JNINativeInterface_`.
        let get_len_ptr = unsafe { *vtable.add(JNI_SLOT_GET_ARRAY_LENGTH) };
        if get_len_ptr.is_null() {
            return None;
        }
        // SAFETY: Function pointer signature matches OpenJDK `GetArrayLength`.
        let get_len: FnGetArrayLength = unsafe { std::mem::transmute(get_len_ptr) };
        let len = unsafe { get_len(env, arr) };
        if unsafe { jni_exception_check(env) } {
            unsafe { jni_exception_clear(env) };
            return None;
        }
        if len < 0 || (len as usize) > MAX_FFI_FRAME_BYTES {
            return None;
        }
        if len == 0 {
            return Some(Vec::new());
        }

        // SAFETY: Slot 200 is `GetByteArrayRegion` in OpenJDK `JNINativeInterface_`.
        let get_region_ptr = unsafe { *vtable.add(JNI_SLOT_GET_BYTE_ARRAY_REGION) };
        if get_region_ptr.is_null() {
            return None;
        }
        // SAFETY: Function pointer signature matches OpenJDK `GetByteArrayRegion`.
        let get_region: FnGetByteArrayRegion = unsafe { std::mem::transmute(get_region_ptr) };
        let mut buf = vec![0u8; len as usize];
        // SAFETY: `buf` has capacity and length `len` (`<= MAX_FFI_FRAME_BYTES`).
        unsafe { get_region(env, arr, 0, len, buf.as_mut_ptr().cast::<i8>()) };
        if unsafe { jni_exception_check(env) } {
            unsafe { jni_exception_clear(env) };
            return None;
        }
        Some(buf)
    }

    /// # Safety
    /// `env` must be a valid `JNIEnv*`.
    unsafe fn jni_new_byte_array(env: JniEnv, bytes: &[u8]) -> JByteArray {
        let Ok(len) = JSize::try_from(bytes.len()) else {
            return ptr::null_mut();
        };
        // SAFETY: Valid JNIEnv*.
        if unsafe { jni_exception_check(env) } {
            return ptr::null_mut();
        }
        // SAFETY: Checked by `jni_vtable`.
        let Some(vtable) = (unsafe { jni_vtable(env) }) else {
            return ptr::null_mut();
        };
        // SAFETY: Slot 176 is `NewByteArray` in OpenJDK `JNINativeInterface_`.
        let new_arr_ptr = unsafe { *vtable.add(JNI_SLOT_NEW_BYTE_ARRAY) };
        if new_arr_ptr.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: Function pointer signature matches OpenJDK `NewByteArray`.
        let new_arr: FnNewByteArray = unsafe { std::mem::transmute(new_arr_ptr) };
        let arr = unsafe { new_arr(env, len) };
        if unsafe { jni_exception_check(env) } {
            unsafe { jni_exception_clear(env) };
            return ptr::null_mut();
        }
        if arr.is_null() {
            return ptr::null_mut();
        }
        if len == 0 {
            return arr;
        }
        // SAFETY: Slot 208 is `SetByteArrayRegion` in OpenJDK `JNINativeInterface_`.
        let set_region_ptr = unsafe { *vtable.add(JNI_SLOT_SET_BYTE_ARRAY_REGION) };
        if set_region_ptr.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: Function pointer signature matches OpenJDK `SetByteArrayRegion`.
        let set_region: FnSetByteArrayRegion = unsafe { std::mem::transmute(set_region_ptr) };
        // SAFETY: `bytes` has exact length `len`.
        unsafe { set_region(env, arr, 0, len, bytes.as_ptr().cast::<i8>()) };
        if unsafe { jni_exception_check(env) } {
            unsafe { jni_exception_clear(env) };
            return ptr::null_mut();
        }
        arr
    }

    fn handle_from_jlong(handle: JLong) -> *mut RaspHandle {
        if handle == 0 {
            ptr::null_mut()
        } else {
            handle as u64 as usize as *mut RaspHandle
        }
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.abiVersion()`.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_abiVersion(
        _env: JniEnv,
        _cls: JClass,
    ) -> JInt {
        RASP_ABI_VERSION as JInt
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.init(byte[] cfgBytes)`.
    ///
    /// # Safety
    /// Invoked by JVM JNI runtime with a valid `JNIEnv*` and optional `jbyteArray`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_init(
        env: JniEnv,
        _cls: JClass,
        cfg_bytes: JByteArray,
    ) -> JLong {
        catch_unwind(AssertUnwindSafe(|| {
            let bytes = if cfg_bytes.is_null() {
                Vec::new()
            } else {
                // SAFETY: Valid JNI array passed by JVM.
                match unsafe { jni_read_bytes(env, cfg_bytes) } {
                    Some(b) => b,
                    None => return 0,
                }
            };
            match RaspRuntime::from_json_bytes(&bytes) {
                Ok(rt) => RaspHandle::from_runtime(rt) as usize as u64 as JLong,
                Err(_) => 0,
            }
        }))
        .unwrap_or(0)
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.applyPolicyDsse(long handle, byte[] dsse, byte[] trust)`.
    ///
    /// # Safety
    /// Invoked by JVM JNI runtime with valid `JNIEnv*` and a live handle returned by `init`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_applyPolicyDsse(
        env: JniEnv,
        _cls: JClass,
        handle: JLong,
        dsse_bytes: JByteArray,
        trust_bytes: JByteArray,
    ) -> JInt {
        catch_unwind(AssertUnwindSafe(|| {
            let h = handle_from_jlong(handle);
            if h.is_null() {
                return -1;
            }
            // SAFETY: Valid JNI array passed by JVM.
            let Some(dsse_raw) = (unsafe { jni_read_bytes(env, dsse_bytes) }) else {
                return -1;
            };
            let Ok(dsse_str) = core::str::from_utf8(&dsse_raw) else {
                return -1;
            };
            let trust_opt = if trust_bytes.is_null() {
                None
            } else {
                // SAFETY: Valid JNI array passed by JVM.
                let Some(tb) = (unsafe { jni_read_bytes(env, trust_bytes) }) else {
                    return -1;
                };
                if tb.is_empty() {
                    None
                } else {
                    match String::from_utf8(tb) {
                        Ok(s) => Some(s),
                        Err(_) => return -1,
                    }
                }
            };
            // SAFETY: Live handle owned by JVM caller.
            let rt = unsafe { &*h }.runtime();
            match rt.apply_policy_dsse(dsse_str, trust_opt.as_deref()) {
                Ok(_) => 0,
                Err(_) => -2,
            }
        }))
        .unwrap_or(-3)
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.setWorkloadIsolation(long handle, boolean isolated)`.
    ///
    /// # Safety
    /// `handle` must be a live handle returned by `init`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_setWorkloadIsolation(
        _env: JniEnv,
        _cls: JClass,
        handle: JLong,
        isolated: u8,
    ) -> JInt {
        catch_unwind(AssertUnwindSafe(|| {
            let h = handle_from_jlong(handle);
            if h.is_null() {
                return -1;
            }
            // SAFETY: Live handle owned by JVM caller.
            unsafe { &*h }
                .runtime()
                .set_workload_isolation(isolated != 0);
            0
        }))
        .unwrap_or(-3)
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.evalTlv(long handle, byte[] frame)`.
    ///
    /// # Safety
    /// Invoked by JVM JNI runtime with valid `JNIEnv*`, live handle, and `frame_bytes`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_evalTlv(
        env: JniEnv,
        _cls: JClass,
        handle: JLong,
        frame_bytes: JByteArray,
    ) -> JByteArray {
        catch_unwind(AssertUnwindSafe(|| {
            let h = handle_from_jlong(handle);
            if h.is_null() {
                return ptr::null_mut();
            }
            let frame = if frame_bytes.is_null() {
                Vec::new()
            } else {
                // SAFETY: Valid JNI array passed by JVM.
                match unsafe { jni_read_bytes(env, frame_bytes) } {
                    Some(b) => b,
                    None => return ptr::null_mut(),
                }
            };
            // SAFETY: Live handle owned by JVM caller.
            let verdict = unsafe { &*h }.runtime().eval_tlv(&frame);
            // SAFETY: Valid JNIEnv*.
            unsafe { jni_new_byte_array(env, &verdict) }
        }))
        .unwrap_or(ptr::null_mut())
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.stageClassDump(long handle, byte[] label, byte[] data)`.
    ///
    /// # Safety
    /// Invoked by JVM JNI runtime with valid `JNIEnv*` and live handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_stageClassDump(
        env: JniEnv,
        _cls: JClass,
        handle: JLong,
        label_bytes: JByteArray,
        data_bytes: JByteArray,
    ) -> JByteArray {
        catch_unwind(AssertUnwindSafe(|| {
            let h = handle_from_jlong(handle);
            if h.is_null() {
                return ptr::null_mut();
            }
            let label_raw = if label_bytes.is_null() {
                Vec::new()
            } else {
                // SAFETY: Valid JNI array passed by JVM.
                match unsafe { jni_read_bytes(env, label_bytes) } {
                    Some(b) => b,
                    None => return ptr::null_mut(),
                }
            };
            let Ok(label) = core::str::from_utf8(&label_raw) else {
                return ptr::null_mut();
            };
            // SAFETY: Valid JNI array passed by JVM.
            let Some(data) = (unsafe { jni_read_bytes(env, data_bytes) }) else {
                return ptr::null_mut();
            };
            // SAFETY: Live handle owned by JVM caller.
            let rt = unsafe { &*h }.runtime();
            match rt.stage_class_dump(label, &data) {
                // SAFETY: Valid JNIEnv*.
                Ok(id) => unsafe { jni_new_byte_array(env, id.as_bytes()) },
                Err(_) => ptr::null_mut(),
            }
        }))
        .unwrap_or(ptr::null_mut())
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.popEventsJsonl(long handle, int maxEvents)`.
    ///
    /// # Safety
    /// Invoked by JVM JNI runtime with valid `JNIEnv*` and live handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_popEventsJsonl(
        env: JniEnv,
        _cls: JClass,
        handle: JLong,
        max_events: JInt,
    ) -> JByteArray {
        catch_unwind(AssertUnwindSafe(|| {
            let h = handle_from_jlong(handle);
            if h.is_null() {
                return ptr::null_mut();
            }
            let max = usize::try_from(max_events).unwrap_or(0);
            // SAFETY: Live handle owned by JVM caller.
            let jsonl = unsafe { &*h }.runtime().pop_events_jsonl(max);
            // SAFETY: Valid JNIEnv*.
            unsafe { jni_new_byte_array(env, jsonl.as_bytes()) }
        }))
        .unwrap_or(ptr::null_mut())
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.healthJson(long handle)`.
    ///
    /// # Safety
    /// Invoked by JVM JNI runtime with valid `JNIEnv*` and live handle.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_healthJson(
        env: JniEnv,
        _cls: JClass,
        handle: JLong,
    ) -> JByteArray {
        catch_unwind(AssertUnwindSafe(|| {
            let h = handle_from_jlong(handle);
            if h.is_null() {
                return ptr::null_mut();
            }
            // SAFETY: Live handle owned by JVM caller.
            let json = unsafe { &*h }.runtime().health_json();
            // SAFETY: Valid JNIEnv*.
            unsafe { jni_new_byte_array(env, json.as_bytes()) }
        }))
        .unwrap_or(ptr::null_mut())
    }

    /// JNI export for `io.xdr.rasp.bridge.NativeBridge.shutdown(long handle)`.
    ///
    /// # Safety
    /// `handle` must be `0` or a live handle returned by `init` and not previously shut down.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_io_xdr_rasp_bridge_NativeBridge_shutdown(
        _env: JniEnv,
        _cls: JClass,
        handle: JLong,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let h = handle_from_jlong(handle);
            if h.is_null() {
                return;
            }
            // SAFETY: Ownership transfers back to Box and shuts down background transport cleanly.
            let boxed = unsafe { Box::from_raw(h) };
            boxed.runtime.shutdown();
        }));
    }
}

// ============================================================================
// Opt-In Raw Node-API v8 Exports (`--features node-napi`)
// ============================================================================

#[cfg(all(not(target_arch = "wasm32"), feature = "node-napi"))]
pub mod napi {
    use std::ffi::{c_char, c_void};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr;
    use std::sync::{Arc, Mutex};

    use crate::abi::{MAX_FFI_FRAME_BYTES, RASP_ABI_VERSION};
    use crate::runtime::RaspRuntime;

    pub type NapiEnv = *mut c_void;
    pub type NapiValue = *mut c_void;
    pub type NapiCallbackInfo = *mut c_void;
    pub type NapiStatus = i32;
    pub type NapiValueType = i32;
    pub type NapiCallback = unsafe extern "C" fn(NapiEnv, NapiCallbackInfo) -> NapiValue;
    pub type NapiFinalize = unsafe extern "C" fn(NapiEnv, *mut c_void, *mut c_void);

    /// Node-API v8 128-bit object/external type tag (`napi_type_tag`).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[allow(non_camel_case_types)]
    pub struct napi_type_tag {
        pub lower: u64,
        pub upper: u64,
    }

    /// Unique 128-bit type tag binding `NapiHandleCell` externals against arbitrary JS external
    /// handle forgery (`H-01`).
    const XDR_NAPI_HANDLE_TAG: napi_type_tag = napi_type_tag {
        lower: 0x5844_5252_4153_5048, // "XDRRASPH"
        upper: 0x9F3A_6C21_D84E_7B05,
    };

    const NAPI_OK: NapiStatus = 0;
    const NAPI_AUTO_LENGTH: usize = usize::MAX;
    const NAPI_TYPE_EXTERNAL: NapiValueType = 8;

    unsafe extern "C" {
        fn napi_create_function(
            env: NapiEnv,
            utf8name: *const c_char,
            length: usize,
            cb: NapiCallback,
            data: *mut c_void,
            result: *mut NapiValue,
        ) -> NapiStatus;
        fn napi_set_named_property(
            env: NapiEnv,
            object: NapiValue,
            utf8name: *const c_char,
            value: NapiValue,
        ) -> NapiStatus;
        fn napi_get_cb_info(
            env: NapiEnv,
            cbinfo: NapiCallbackInfo,
            argc: *mut usize,
            argv: *mut NapiValue,
            this_arg: *mut NapiValue,
            data: *mut *mut c_void,
        ) -> NapiStatus;
        fn napi_get_buffer_info(
            env: NapiEnv,
            value: NapiValue,
            data: *mut *mut c_void,
            length: *mut usize,
        ) -> NapiStatus;
        fn napi_is_buffer(env: NapiEnv, value: NapiValue, result: *mut bool) -> NapiStatus;
        fn napi_create_buffer_copy(
            env: NapiEnv,
            length: usize,
            data: *const c_void,
            result_data: *mut *mut c_void,
            result: *mut NapiValue,
        ) -> NapiStatus;
        fn napi_create_int32(env: NapiEnv, value: i32, result: *mut NapiValue) -> NapiStatus;
        fn napi_get_value_int32(env: NapiEnv, value: NapiValue, result: *mut i32) -> NapiStatus;
        fn napi_create_external(
            env: NapiEnv,
            data: *mut c_void,
            finalize_cb: Option<NapiFinalize>,
            finalize_hint: *mut c_void,
            result: *mut NapiValue,
        ) -> NapiStatus;
        fn napi_get_value_external(
            env: NapiEnv,
            value: NapiValue,
            result: *mut *mut c_void,
        ) -> NapiStatus;
        fn napi_type_tag_object(
            env: NapiEnv,
            value: NapiValue,
            type_tag: *const napi_type_tag,
        ) -> NapiStatus;
        fn napi_check_object_type_tag(
            env: NapiEnv,
            value: NapiValue,
            type_tag: *const napi_type_tag,
            result: *mut bool,
        ) -> NapiStatus;
        fn napi_get_undefined(env: NapiEnv, result: *mut NapiValue) -> NapiStatus;
        fn napi_typeof(env: NapiEnv, value: NapiValue, result: *mut NapiValueType) -> NapiStatus;
    }

    /// Double-free-safe cell held inside a V8 `napi_external` handle so explicit `shutdown(handle)`
    /// and later GC finalization can never double-free the runtime.
    struct NapiHandleCell {
        inner: Mutex<Option<Arc<RaspRuntime>>>,
    }

    unsafe extern "C" fn napi_handle_finalize(
        _env: NapiEnv,
        finalize_data: *mut c_void,
        _finalize_hint: *mut c_void,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if finalize_data.is_null() {
                return;
            }
            // SAFETY: Allocated with `Box::into_raw` in `napi_init`.
            let cell = unsafe { Box::from_raw(finalize_data.cast::<NapiHandleCell>()) };
            if let Some(rt) = cell.inner.lock().unwrap_or_else(|e| e.into_inner()).take() {
                rt.shutdown();
            }
        }));
    }

    unsafe fn js_undefined(env: NapiEnv) -> NapiValue {
        let mut out = ptr::null_mut();
        // SAFETY: Valid Node-API env.
        let _ = unsafe { napi_get_undefined(env, &mut out) };
        out
    }

    unsafe fn js_int32(env: NapiEnv, val: i32) -> NapiValue {
        let mut out = ptr::null_mut();
        // SAFETY: Valid Node-API env.
        if unsafe { napi_create_int32(env, val, &mut out) } == NAPI_OK {
            out
        } else {
            // SAFETY: Valid Node-API env.
            unsafe { js_undefined(env) }
        }
    }

    unsafe fn js_buffer(env: NapiEnv, bytes: &[u8]) -> NapiValue {
        let mut out = ptr::null_mut();
        let mut result_data = ptr::null_mut();
        // SAFETY: `bytes.as_ptr()` is always non-null in Rust even when `bytes.is_empty()`.
        if unsafe {
            napi_create_buffer_copy(
                env,
                bytes.len(),
                bytes.as_ptr().cast::<c_void>(),
                &mut result_data,
                &mut out,
            )
        } == NAPI_OK
        {
            out
        } else {
            // SAFETY: Valid Node-API env.
            unsafe { js_undefined(env) }
        }
    }

    unsafe fn read_js_buffer(env: NapiEnv, val: NapiValue) -> Option<Vec<u8>> {
        if val.is_null() {
            return None;
        }
        let mut is_buf = false;
        // SAFETY: Valid Node-API env & value.
        if unsafe { napi_is_buffer(env, val, &mut is_buf) } != NAPI_OK || !is_buf {
            return None;
        }
        let mut ptr: *mut c_void = ptr::null_mut();
        let mut len: usize = 0;
        // SAFETY: Valid Node-API Buffer value.
        if unsafe { napi_get_buffer_info(env, val, &mut ptr, &mut len) } != NAPI_OK {
            return None;
        }
        if len > MAX_FFI_FRAME_BYTES {
            return None;
        }
        if len == 0 {
            return Some(Vec::new());
        }
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Node-API guarantees `ptr` points to `len` readable bytes (`len <= MAX_FFI_FRAME_BYTES`).
        Some(unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) }.to_vec())
    }

    unsafe fn with_js_handle_cell<R>(
        env: NapiEnv,
        val: NapiValue,
        f: impl FnOnce(&NapiHandleCell) -> R,
    ) -> Option<R> {
        if val.is_null() {
            return None;
        }
        let mut vtype: NapiValueType = 0;
        // SAFETY: Valid Node-API env & value.
        if unsafe { napi_typeof(env, val, &mut vtype) } != NAPI_OK || vtype != NAPI_TYPE_EXTERNAL {
            return None;
        }
        let mut is_tagged = false;
        // SAFETY: Valid Node-API v8 env, external value, and static `XDR_NAPI_HANDLE_TAG`.
        // Rejects any forged JS external created by another addon before reading raw pointer!
        if unsafe { napi_check_object_type_tag(env, val, &XDR_NAPI_HANDLE_TAG, &mut is_tagged) }
            != NAPI_OK
            || !is_tagged
        {
            return None;
        }
        let mut raw: *mut c_void = ptr::null_mut();
        // SAFETY: Verified both `NAPI_TYPE_EXTERNAL` and `XDR_NAPI_HANDLE_TAG`.
        if unsafe { napi_get_value_external(env, val, &mut raw) } != NAPI_OK || raw.is_null() {
            return None;
        }
        // SAFETY: Type tag guarantees `raw` was created by `cb_init` as `NapiHandleCell`.
        let cell = unsafe { &*raw.cast::<NapiHandleCell>() };
        Some(f(cell))
    }

    unsafe fn read_js_runtime(env: NapiEnv, val: NapiValue) -> Option<Arc<RaspRuntime>> {
        // SAFETY: Validated by `with_js_handle_cell`.
        unsafe {
            with_js_handle_cell(env, val, |cell| {
                cell.inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .cloned()
            })
        }
        .flatten()
    }

    unsafe fn read_args<const N: usize>(
        env: NapiEnv,
        info: NapiCallbackInfo,
    ) -> Option<(usize, [NapiValue; N])> {
        let mut argc = N;
        let mut argv = [ptr::null_mut(); N];
        // SAFETY: Valid callback info and array length `N`.
        let status = unsafe {
            napi_get_cb_info(
                env,
                info,
                &mut argc,
                argv.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if status == NAPI_OK {
            Some((argc, argv))
        } else {
            None
        }
    }

    unsafe extern "C" fn cb_abi_version(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API env.
            unsafe { js_int32(env, RASP_ABI_VERSION as i32) }
        }))
        .unwrap_or_else(|_| unsafe { js_undefined(env) })
    }

    unsafe extern "C" fn cb_init(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<1>(env, info) }) else {
                return unsafe { js_undefined(env) };
            };
            let cfg_bytes = if argc == 0 {
                Vec::new()
            } else {
                // SAFETY: `argc >= 1`.
                match unsafe { read_js_buffer(env, argv[0]) } {
                    Some(b) => b,
                    None => return unsafe { js_undefined(env) },
                }
            };
            let Ok(rt) = RaspRuntime::from_json_bytes(&cfg_bytes) else {
                return unsafe { js_undefined(env) };
            };
            let cell = Box::into_raw(Box::new(NapiHandleCell {
                inner: Mutex::new(Some(rt)),
            }));
            let mut ext = ptr::null_mut();
            // SAFETY: Valid Node-API env and owned `NapiHandleCell` paired with finalizer.
            if unsafe {
                napi_create_external(
                    env,
                    cell.cast::<c_void>(),
                    Some(napi_handle_finalize),
                    ptr::null_mut(),
                    &mut ext,
                )
            } != NAPI_OK
            {
                // SAFETY: Finalizer was not registered on error; reclaim allocation immediately.
                let boxed = unsafe { Box::from_raw(cell) };
                if let Some(r) = boxed.inner.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    r.shutdown();
                }
                return unsafe { js_undefined(env) };
            }
            // SAFETY: Tag external immediately with `XDR_NAPI_HANDLE_TAG` so arbitrary forged
            // externals can never be passed as `NapiHandleCell`.
            if unsafe { napi_type_tag_object(env, ext, &XDR_NAPI_HANDLE_TAG) } != NAPI_OK {
                // Finalizer is already registered on `ext`: shut down the runtime cleanly without
                // freeing `cell` so V8 GC finalization cannot double-free it.
                let cell_ref = unsafe { &*cell };
                if let Some(r) = cell_ref
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    r.shutdown();
                }
                return unsafe { js_undefined(env) };
            }
            ext
        }))
        .unwrap_or_else(|_| unsafe { js_undefined(env) })
    }

    unsafe extern "C" fn cb_apply_policy_dsse(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<3>(env, info) }) else {
                return unsafe { js_int32(env, -1) };
            };
            if argc < 2 {
                return unsafe { js_int32(env, -1) };
            }
            // SAFETY: Valid Node-API args.
            let Some(rt) = (unsafe { read_js_runtime(env, argv[0]) }) else {
                return unsafe { js_int32(env, -1) };
            };
            // SAFETY: Valid Node-API Buffer arg.
            let Some(dsse_bytes) = (unsafe { read_js_buffer(env, argv[1]) }) else {
                return unsafe { js_int32(env, -1) };
            };
            let Ok(dsse_str) = core::str::from_utf8(&dsse_bytes) else {
                return unsafe { js_int32(env, -1) };
            };
            let trust_opt = if argc >= 3 {
                // SAFETY: Optional Buffer argument.
                match unsafe { read_js_buffer(env, argv[2]) } {
                    Some(b) if !b.is_empty() => match String::from_utf8(b) {
                        Ok(s) => Some(s),
                        Err(_) => return unsafe { js_int32(env, -1) },
                    },
                    _ => None,
                }
            } else {
                None
            };
            let code = match rt.apply_policy_dsse(dsse_str, trust_opt.as_deref()) {
                Ok(_) => 0,
                Err(_) => -2,
            };
            unsafe { js_int32(env, code) }
        }))
        .unwrap_or_else(|_| unsafe { js_int32(env, -3) })
    }

    unsafe extern "C" fn cb_set_workload_isolation(
        env: NapiEnv,
        info: NapiCallbackInfo,
    ) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<2>(env, info) }) else {
                return unsafe { js_int32(env, -1) };
            };
            if argc < 2 {
                return unsafe { js_int32(env, -1) };
            }
            // SAFETY: Valid external handle.
            let Some(rt) = (unsafe { read_js_runtime(env, argv[0]) }) else {
                return unsafe { js_int32(env, -1) };
            };
            let mut isolated: i32 = 0;
            // SAFETY: Valid int32 argument.
            if unsafe { napi_get_value_int32(env, argv[1], &mut isolated) } != NAPI_OK {
                return unsafe { js_int32(env, -1) };
            }
            rt.set_workload_isolation(isolated != 0);
            unsafe { js_int32(env, 0) }
        }))
        .unwrap_or_else(|_| unsafe { js_int32(env, -3) })
    }

    unsafe extern "C" fn cb_eval_tlv(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<2>(env, info) }) else {
                return unsafe { js_buffer(env, &[]) };
            };
            if argc < 2 {
                return unsafe { js_buffer(env, &[]) };
            }
            // SAFETY: Valid external handle & Buffer arg.
            let (Some(rt), Some(frame)) = (unsafe { read_js_runtime(env, argv[0]) }, unsafe {
                read_js_buffer(env, argv[1])
            }) else {
                return unsafe { js_buffer(env, &[]) };
            };
            let verdict = rt.eval_tlv(&frame);
            unsafe { js_buffer(env, &verdict) }
        }))
        .unwrap_or_else(|_| unsafe { js_buffer(env, &[]) })
    }

    unsafe extern "C" fn cb_stage_class_dump(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<3>(env, info) }) else {
                return unsafe { js_buffer(env, &[]) };
            };
            if argc < 3 {
                return unsafe { js_buffer(env, &[]) };
            }
            // SAFETY: Valid external handle & Buffer args.
            let (Some(rt), Some(label_raw), Some(data)) = (
                unsafe { read_js_runtime(env, argv[0]) },
                unsafe { read_js_buffer(env, argv[1]) },
                unsafe { read_js_buffer(env, argv[2]) },
            ) else {
                return unsafe { js_buffer(env, &[]) };
            };
            let Ok(label) = core::str::from_utf8(&label_raw) else {
                return unsafe { js_buffer(env, &[]) };
            };
            match rt.stage_class_dump(label, &data) {
                Ok(id) => unsafe { js_buffer(env, id.as_bytes()) },
                Err(_) => unsafe { js_buffer(env, &[]) },
            }
        }))
        .unwrap_or_else(|_| unsafe { js_buffer(env, &[]) })
    }

    unsafe extern "C" fn cb_pop_events_jsonl(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<2>(env, info) }) else {
                return unsafe { js_buffer(env, &[]) };
            };
            if argc < 2 {
                return unsafe { js_buffer(env, &[]) };
            }
            // SAFETY: Valid external handle.
            let Some(rt) = (unsafe { read_js_runtime(env, argv[0]) }) else {
                return unsafe { js_buffer(env, &[]) };
            };
            let mut max_events: i32 = 0;
            // SAFETY: Valid int32 argument.
            if unsafe { napi_get_value_int32(env, argv[1], &mut max_events) } != NAPI_OK {
                return unsafe { js_buffer(env, &[]) };
            }
            let jsonl = rt.pop_events_jsonl(usize::try_from(max_events).unwrap_or(0));
            unsafe { js_buffer(env, jsonl.as_bytes()) }
        }))
        .unwrap_or_else(|_| unsafe { js_buffer(env, &[]) })
    }

    unsafe extern "C" fn cb_health_json(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<1>(env, info) }) else {
                return unsafe { js_buffer(env, &[]) };
            };
            if argc < 1 {
                return unsafe { js_buffer(env, &[]) };
            }
            // SAFETY: Valid external handle.
            let Some(rt) = (unsafe { read_js_runtime(env, argv[0]) }) else {
                return unsafe { js_buffer(env, &[]) };
            };
            let json = rt.health_json();
            unsafe { js_buffer(env, json.as_bytes()) }
        }))
        .unwrap_or_else(|_| unsafe { js_buffer(env, &[]) })
    }

    unsafe extern "C" fn cb_shutdown(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Valid Node-API callback args.
            let Some((argc, argv)) = (unsafe { read_args::<1>(env, info) }) else {
                return unsafe { js_int32(env, -1) };
            };
            if argc < 1 {
                return unsafe { js_int32(env, -1) };
            }
            // SAFETY: Verifies `NAPI_TYPE_EXTERNAL` + `XDR_NAPI_HANDLE_TAG` before dereferencing.
            let Some(()) = (unsafe {
                with_js_handle_cell(env, argv[0], |cell| {
                    if let Some(rt) = cell.inner.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        rt.shutdown();
                    }
                })
            }) else {
                return unsafe { js_int32(env, -1) };
            };
            unsafe { js_int32(env, 0) }
        }))
        .unwrap_or_else(|_| unsafe { js_int32(env, -3) })
    }

    unsafe fn export_fn(
        env: NapiEnv,
        exports: NapiValue,
        name_nul: &'static [u8],
        cb: NapiCallback,
    ) {
        let mut func = ptr::null_mut();
        let cname = name_nul.as_ptr().cast::<c_char>();
        // SAFETY: `name_nul` is a static NUL-terminated ASCII C string.
        if unsafe {
            napi_create_function(env, cname, NAPI_AUTO_LENGTH, cb, ptr::null_mut(), &mut func)
        } == NAPI_OK
        {
            // SAFETY: Valid exports object and static NUL-terminated property name.
            let _ = unsafe { napi_set_named_property(env, exports, cname, func) };
        }
    }

    /// Declares Node-API v8 compatibility for Node.js addon loader.
    #[unsafe(no_mangle)]
    pub extern "C" fn node_api_module_get_api_version_v1() -> i32 {
        8
    }

    /// Node-API v8 module registration entry point.
    ///
    /// # Safety
    /// Invoked by Node.js runtime with valid `napi_env` and `exports` object.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn napi_register_module_v1(
        env: NapiEnv,
        exports: NapiValue,
    ) -> NapiValue {
        catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: All property names are static NUL-terminated ASCII strings.
            unsafe {
                export_fn(env, exports, b"abiVersion\0", cb_abi_version);
                export_fn(env, exports, b"init\0", cb_init);
                export_fn(env, exports, b"applyPolicyDsse\0", cb_apply_policy_dsse);
                export_fn(
                    env,
                    exports,
                    b"setWorkloadIsolation\0",
                    cb_set_workload_isolation,
                );
                export_fn(env, exports, b"evalTlv\0", cb_eval_tlv);
                export_fn(env, exports, b"stageClassDump\0", cb_stage_class_dump);
                export_fn(env, exports, b"popEventsJsonl\0", cb_pop_events_jsonl);
                export_fn(env, exports, b"healthJson\0", cb_health_json);
                export_fn(env, exports, b"shutdown\0", cb_shutdown);
            }
            exports
        }))
        .unwrap_or(exports)
    }
}
