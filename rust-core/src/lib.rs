use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use std::fs::File;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?";

fn fill_random_bytes(buf: &mut [u8]) {
    if let Ok(mut file) = File::open("/dev/urandom") {
        if file.read_exact(buf).is_ok() {
            return;
        }
    }
    // Fallback PRNG (xorshift64*) seeded from monotonic clock + address entropy
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut state = nanos ^ (buf.as_ptr() as u64).rotate_left(17);
    if state == 0 {
        state = 0xD1B5_4A32_D192_ED03;
    }
    for byte in buf.iter_mut() {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let out = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        *byte = (out >> 56) as u8;
    }
}

fn generate_password_impl(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
) -> String {
    let mut pool = Vec::with_capacity(96);
    if upper {
        pool.extend_from_slice(UPPER);
    }
    if lower {
        pool.extend_from_slice(LOWER);
    }
    if digits {
        pool.extend_from_slice(DIGITS);
    }
    if symbols {
        pool.extend_from_slice(SYMBOLS);
    }
    if pool.is_empty() {
        pool.extend_from_slice(LOWER);
        pool.extend_from_slice(DIGITS);
    }

    let len = length.clamp(6, 64);
    let mut rnd = vec![0u8; len * 2];
    fill_random_bytes(&mut rnd);

    let mut out = String::with_capacity(len);
    let pool_len = pool.len();
    for i in 0..len {
        let word = u16::from_le_bytes([rnd[i * 2], rnd[i * 2 + 1]]) as usize;
        out.push(pool[word % pool_len] as char);
    }
    out
}

fn analyze_password_impl(password: &str) -> String {
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_symbol = false;

    for ch in password.chars() {
        if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }

    let mut charset = 0usize;
    if has_upper {
        charset += 26;
    }
    if has_lower {
        charset += 26;
    }
    if has_digit {
        charset += 10;
    }
    if has_symbol {
        charset += 32;
    }

    let char_count = password.chars().count();
    let entropy = if charset > 0 && char_count > 0 {
        (char_count as f64) * (charset as f64).log2()
    } else {
        0.0
    };

    let score = ((entropy / 128.0) * 100.0).round().clamp(0.0, 100.0) as i32;
    let label = if entropy < 40.0 {
        "Слабый"
    } else if entropy < 64.0 {
        "Средний"
    } else if entropy < 96.0 {
        "Надёжный"
    } else {
        "Очень сильный"
    };

    // Estimate at 1e10 guesses/sec (average modern GPU cluster)
    let log10_seconds = entropy * std::f64::consts::LOG10_2 - 10.0;
    let crack_time = if log10_seconds < 0.0 {
        "< 1 сек".to_string()
    } else if log10_seconds < 1.78 {
        "секунды".to_string()
    } else if log10_seconds < 3.55 {
        "минуты".to_string()
    } else if log10_seconds < 4.94 {
        "часы".to_string()
    } else if log10_seconds < 7.5 {
        "дни/месяцы".to_string()
    } else if log10_seconds < 9.5 {
        "годы".to_string()
    } else if log10_seconds < 13.5 {
        "тысячелетия".to_string()
    } else {
        "миллиарды лет+".to_string()
    };

    format!("{}|{:.1}|{}|{}", score, entropy, label, crack_time)
}

// Pure Rust SHA-256 (FIPS 180-4)
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{:08x}", word));
    }
    hex
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> String {
    let filtered: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() {
        return String::new();
    }
    if filtered.len() % 4 != 0 {
        return "Ошибка: некорректная длина Base64".to_string();
    }

    let mut out = Vec::with_capacity(filtered.len() / 4 * 3);
    for chunk in filtered.chunks_exact(4) {
        let v0 = match b64_val(chunk[0]) {
            Some(v) => v as u32,
            None => return "Ошибка: недопустимый символ Base64".to_string(),
        };
        let v1 = match b64_val(chunk[1]) {
            Some(v) => v as u32,
            None => return "Ошибка: недопустимый символ Base64".to_string(),
        };
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 {
            0
        } else {
            match b64_val(chunk[2]) {
                Some(v) => v as u32,
                None => return "Ошибка: недопустимый символ Base64".to_string(),
            }
        };
        let v3 = if pad3 {
            0
        } else {
            match b64_val(chunk[3]) {
                Some(v) => v as u32,
                None => return "Ошибка: недопустимый символ Base64".to_string(),
            }
        };

        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }

    String::from_utf8(out).unwrap_or_else(|e| hex_encode(e.as_bytes()))
}

fn hex_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn return_jstring(env: &mut JNIEnv, s: String) -> jstring {
    env.new_string(s)
        .map(|j| j.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn read_jstring(env: &mut JNIEnv, input: &JString) -> Option<String> {
    env.get_string(input).ok().map(|s| s.into())
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_rustInfo<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let arch = std::env::consts::ARCH;
    let info = format!("Rust Core v1.0 • Pure std • {}", arch);
    return_jstring(&mut env, info)
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_generatePassword<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    length: jint,
    upper: jboolean,
    lower: jboolean,
    digits: jboolean,
    symbols: jboolean,
) -> jstring {
    let pwd = generate_password_impl(
        length.max(0) as usize,
        upper != 0,
        lower != 0,
        digits != 0,
        symbols != 0,
    );
    return_jstring(&mut env, pwd)
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_analyzePassword<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    password: JString<'local>,
) -> jstring {
    let text = read_jstring(&mut env, &password).unwrap_or_default();
    let res = analyze_password_impl(&text);
    return_jstring(&mut env, res)
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_sha256Hex<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> jstring {
    let text = read_jstring(&mut env, &input).unwrap_or_default();
    let res = sha256_hex(text.as_bytes());
    return_jstring(&mut env, res)
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_base64Encode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> jstring {
    let text = read_jstring(&mut env, &input).unwrap_or_default();
    let res = base64_encode(text.as_bytes());
    return_jstring(&mut env, res)
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_base64Decode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> jstring {
    let text = read_jstring(&mut env, &input).unwrap_or_default();
    let res = base64_decode(&text);
    return_jstring(&mut env, res)
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_hexEncode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> jstring {
    let text = read_jstring(&mut env, &input).unwrap_or_default();
    let res = hex_encode(text.as_bytes());
    return_jstring(&mut env, res)
}

#[no_mangle]
pub extern "system" fn Java_com_koryachiy_rustpulse_RustBridge_textStats<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> jstring {
    let text = read_jstring(&mut env, &input).unwrap_or_default();
    let chars = text.chars().count();
    let words = text.split_whitespace().count();
    let lines = if text.is_empty() {
        0
    } else {
        text.lines().count()
    };
    let bytes = text.len();
    return_jstring(&mut env, format!("{}|{}|{}|{}", chars, words, lines, bytes))
}
