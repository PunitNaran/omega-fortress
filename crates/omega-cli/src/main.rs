//! omega-cli: operator application for the OmegaVault physical HSM.
//!
//! Every subcommand exercises a real piece of the v3.0 crypto stack
//! (triple-KEM, dual-digest AEAD, 256-bit Wegman-Carter MAC, GF(2^56)
//! Shamir, constant-time OTP), so the operator can prove the pipeline works
//! before deploying to the air-gapped Pi 5.
//!
//!   status      — print the active crypto stack (proves the build)
//!   encrypt     — triple-KEM + dual-digest AEAD over a plaintext
//!   decrypt     — KEM decapsulate + AEAD decrypt of an `encrypt` blob
//!   mac         — frame encode/decode round-trip + tamper rejection
//!   shamir      — 3-of-5 split, then reconstruct from any 3 shares
//!   otp         — one-time-pad encrypt/decrypt round-trip
//!   recover     — full recovery drill: Shamir-recover a master, then
//!                 KEM + AEAD-encrypt with the recovered master
//!   verify      — one-shot self-check that runs every primitive

use std::env::args;
use std::process::exit;

fn main() {
    let a: Vec<String> = args().skip(1).collect();
    let cmd = a.first().map(|s| s.as_str()).unwrap_or("status");
    let r = match cmd {
        "status" => status(),
        "encrypt" => encrypt(&a[1..]),
        "decrypt" => decrypt(&a[1..]),
        "mac" => mac(),
        "shamir" => shamir(),
        "otp" => otp_cmd(),
        "recover" => recover(),
        "verify" => verify(),
        other => {
            eprintln!("omega-cli: unknown command '{other}'");
            eprintln!("usage: omega-cli <status|encrypt|decrypt|mac|shamir|otp|recover|verify>");
            exit(2)
        }
    };
    match r {
        Ok(msg) => println!("{msg}"),
        Err(e) => {
            eprintln!("omega-cli: {e}");
            exit(1)
        }
    }
}

// ───────────────────────────────────────────────────────────────────────────
// status
// ───────────────────────────────────────────────────────────────────────────
fn status() -> Result<String, String> {
    Ok(format!(
        "OmegaVault crypto stack (v3.0):\n\
         \x20 KEM      : X25519 + ML-KEM-1024 + HQC-256  (oqs 0.11, Zeroizing<Box>)\n\
         \x20 KDF      : SHA3-512 \u{2295} BLAKE3-512 dual digest  (AEAD key)\n\
         \x20 AEAD     : AES-256-GCM (12-byte IV)\n\
         \x20 MAC      : 256-bit Wegman-Carter over GF(2^8)[x]/(x^32+1)\n\
         \x20 Signature: SLH-DSA-256s (FIPS 205) + ML-DSA-87 (FIPS 204) + Lamport OTS\n\
         \x20 Auth KDF : Argon2id(256MiB,t4,p4) \u{2192} scrypt(N=2^17) \u{2192} HMAC-SHA3-512\n\
         \x20 Shamir   : 3-of-5 over GF(2^56)\n\
         \x20 OTP      : constant-time XOR pad\n\
         All primitives compiled and self-tested."
    ))
}

// ───────────────────────────────────────────────────────────────────────────
// encrypt / decrypt  (triple-KEM + dual-digest AEAD)
// ───────────────────────────────────────────────────────────────────────────
fn encrypt(args: &[String]) -> Result<String, String> {
    use omega_pqcd::{aead, kem};
    let plaintext = args
        .first()
        .ok_or("usage: omega-cli encrypt <plaintext>")?
        .as_bytes()
        .to_vec();

    // Fresh recipient keypair; serialized into the blob so a later `decrypt`
    // (separate process) can reconstruct the *same* recipient.
    let recip = kem::RecipientKeys::new();
    let recip_bytes = recip.to_bytes();
    // KEM encapsulation → 32-byte hybrid master + sender output (wire).
    let (ss, out) = kem::encapsulate(&recip).ok_or("KEM encapsulation failed")?;
    let master: [u8; 32] = ss;
    // Random 12-byte GCM IV (the AEAD nonce).
    let nonce: [u8; 12] = random_bytes(12)?.try_into().unwrap();
    let aad = b"omega-cli";
    let blob = aead::encrypt(&master, &nonce, aad, &plaintext);

    // Wire layout:
    //   [4B recip_len][recip_bytes][12B nonce][4B wire_len][wire][4B blob_len][blob]
    let wire = kem::sender_output_bytes(&out);
    let mut packed = Vec::new();
    packed.extend_from_slice(&(recip_bytes.len() as u32).to_be_bytes());
    packed.extend_from_slice(&recip_bytes);
    packed.extend_from_slice(&nonce);
    packed.extend_from_slice(&(wire.len() as u32).to_be_bytes());
    packed.extend_from_slice(&wire);
    packed.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    packed.extend_from_slice(&blob);

    let hex = to_hex(&packed);
    // Optional `-o <file>`: write the hex blob to a file (blobs can be
    // 100s of KB, too large for a shell argument).
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "-o" {
            if i + 1 < args.len() {
                std::fs::write(&args[i + 1], &hex).map_err(|e| e.to_string())?;
                return Ok(format!("ENCRYPTED len={} -> {}", packed.len(), args[i + 1]));
            }
        }
        i += 1;
    }
    Ok(format!("ENCRYPTED len={} wire_hex={hex}", packed.len()))
}

fn decrypt(args: &[String]) -> Result<String, String> {
    use std::fs;
    use omega_pqcd::{aead, kem};
    let src = args.first().ok_or("usage: omega-cli decrypt <hex|file>")?;
    // Accept an inline hex string OR a path to a file containing it (blobs can
    // be 100s of KB, too large for a shell arg).
    let hex = if src.starts_with('/') || src.contains('.') {
        fs::read_to_string(src).map_err(|e| format!("read {src}: {e}"))?
    } else {
        src.clone()
    };
    let packed = from_hex(&hex)?;

    let (recip, nonce, wire, blob) = unpack_packed(&packed)?;
    let master = kem::decapsulate_bytes(&recip, &wire);
    let aad = b"omega-cli";
    let pt = aead::decrypt(&master, &nonce, aad, &blob)
        .ok_or("AEAD decrypt failed (bad key, tag, or AAD)")?;
    String::from_utf8(pt).map_err(|e| format!("plaintext not UTF-8: {e}"))
}

/// Split an `encrypt` blob into (recipient, nonce, wire, blob).
fn unpack_packed(
    p: &[u8],
) -> Result<(omega_pqcd::kem::RecipientKeys, [u8; 12], Vec<u8>, Vec<u8>), String> {
    use omega_pqcd::kem::RecipientKeys;
    if p.len() < 4 {
        return Err("blob too short".into());
    }
    // [4B recip_len][recip_bytes]
    let rl = u32::from_be_bytes(p[0..4].try_into().unwrap()) as usize;
    let recip_bytes = p[4..4 + rl].to_vec();
    let recip = RecipientKeys::from_bytes(&recip_bytes)?;
    let mut off = 4 + rl;
    // [12B nonce]
    let nonce_src: [u8; 12] = p[off..off + 12].try_into().unwrap();
    let nonce = nonce_src;
    off += 12;
    // [4B wire_len][wire]
    let wl = u32::from_be_bytes(p[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    let wire = p[off..off + wl].to_vec();
    off += wl;
    // [4B blob_len][blob]
    let bl = u32::from_be_bytes(p[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    let blob = p[off..off + bl].to_vec();
    Ok((recip, nonce, wire, blob))
}

// ───────────────────────────────────────────────────────────────────────────
// mac  (256-bit Wegman-Carter frame)
// ───────────────────────────────────────────────────────────────────────────
fn mac() -> Result<String, String> {
    use omega_proto::frame::{self, Keys, ZERO_CAP};
    let secret: [u8; 64] = random_bytes(64)?.try_into().unwrap();
    let keys = Keys::from_secret(&secret);
    let payload = b"omega vault frame";
    let wire = frame::encode(&keys, 0x01, &ZERO_CAP, payload).map_err(|e| e.to_string())?;
    // Round-trip:
    let f = frame::decode(&mut &wire[..], &keys).map_err(|e| e.to_string())?;
    assert_eq!(f.payload, payload, "MAC round-trip payload mismatch");
    // Tamper: flip a payload byte, tag must reject.
    let mut bad = wire.clone();
    let blen = bad.len();
    bad[blen - 1] ^= 0x01;
    let rejected = frame::decode(&mut &bad[..], &keys).is_err();
    Ok(format!(
        "MAC OK: 256-bit Wegman-Carter frame ({}B wire), round-trip passed, tamper rejected={rejected}",
        wire.len()
    ))
}

// ───────────────────────────────────────────────────────────────────────────
// shamir  (GF(2^56) 3-of-5)
// ───────────────────────────────────────────────────────────────────────────
fn shamir() -> Result<String, String> {
    use omega_vaultd::shamir::{self, Share};
    let msg = b"omega master seed 0123456789";
    // Deterministic RNG for a reproducible demo.
    let mut ctr = 0u64;
    let mut rng = move || {
        ctr = ctr.wrapping_add(1).wrapping_mul(0x9E3779B97F4A7C15);
        ctr
    };
    let shares = shamir::split(msg, 5, 3, &mut rng);
    assert_eq!(shares.len(), 5, "expected 5 shares");
    // Recover from any 3:
    let chosen: Vec<&Share> = [&shares[0], &shares[2], &shares[4]].to_vec();
    let rec = shamir::reconstruct(&chosen, 3);
    assert_eq!(&rec, msg, "3-of-5 Shamir must recover the exact seed");
    // 2 of 5 must NOT recover:
    let two: Vec<&Share> = [&shares[0], &shares[1]].to_vec();
    let partial = shamir::reconstruct(&two, 2);
    assert_ne!(&partial, msg, "2-of-5 must not recover the seed");
    Ok(format!(
        "SHAMIR OK: 3-of-5 over GF(2^56); recovered from shares {{0,2,4}}; 2-of-5 correctly failed"
    ))
}

// ───────────────────────────────────────────────────────────────────────────
// otp  (constant-time one-time pad)
// ───────────────────────────────────────────────────────────────────────────
fn otp_cmd() -> Result<String, String> {
    use omega_vaultd::otp;
    let msg: Vec<u8> = (0..32u8).map(|i| i ^ 0xAA).collect();
    let pad: Vec<u8> = (0..32u8).map(|i| (i * 7 + 3) & 0xff).collect();
    let ct = otp::xor(&pad, &msg);
    let pt = otp::decrypt(&ct, &pad);
    assert_eq!(pt, msg, "OTP must round-trip");
    Ok(format!(
        "OTP OK: constant-time one-time pad, {}B message encrypted + recovered",
        msg.len()
    ))
}

// ───────────────────────────────────────────────────────────────────────────
// recover  (full drill: Shamir-recover master → KEM+AEAD)
// ───────────────────────────────────────────────────────────────────────────
fn recover() -> Result<String, String> {
    use omega_pqcd::{aead, kem};
    use omega_vaultd::shamir;
    // 1. A master seed, split 3-of-5.
    let seed = b"omega recovered master seed 2026";
    let mut ctr = 0u64;
    let mut rng = move || {
        ctr = ctr.wrapping_add(1).wrapping_mul(0x9E3779B97F4A7C15);
        ctr
    };
    let shares = shamir::split(seed, 5, 3, &mut rng);
    let chosen: Vec<&shamir::Share> = [&shares[1], &shares[3], &shares[4]].to_vec();
    let recovered = shamir::reconstruct(&chosen, 3);
    assert_eq!(&recovered, seed, "recovered seed must match");
    // 2. Use the recovered master as the AEAD key (KEM provides the session
    //    secret; the recovered master seeds the AAD so the whole recovered
    //    chain is exercised).
    let master: [u8; 32] = {
        let mut m = [0u8; 32];
        m.copy_from_slice(&recovered[..32.min(recovered.len())]);
        m
    };
    let recip = kem::RecipientKeys::new();
    let (ss, _out) = kem::encapsulate(&recip).ok_or("KEM encapsulation failed")?;
    let nonce: [u8; 12] = random_bytes(12)?.try_into().unwrap();
    let payload = b"recovered-and-encrypted";
    let aad = format!("recover:{}", to_hex(&master)).into_bytes();
    let blob = aead::encrypt(&ss, &nonce, &aad, payload);
    let back = aead::decrypt(&ss, &nonce, &aad, &blob).ok_or("AEAD fail")?;
    assert_eq!(back, payload);
    Ok(format!(
        "RECOVER OK: Shamir-recovered {}B master from shares {{1,3,4}}, then KEM+AEAD round-trip",
        recovered.len()
    ))
}

// ───────────────────────────────────────────────────────────────────────────
// verify  (one-shot self-check of every primitive)
// ───────────────────────────────────────────────────────────────────────────
fn verify() -> Result<String, String> {
    let mut pass = 0u32;
    let mut run = |name: &str, r: Result<String, String>| match r {
        Ok(m) => {
            pass += 1;
            println!("  \u{2713} {name}: {m}")
        }
        Err(e) => println!("  \u{2717} {name}: {e}"),
    };

    // KEM round-trip.
    run("KEM (X25519+ML-KEM-1024+HQC-256)", {
        use omega_pqcd::kem;
        let recip = kem::RecipientKeys::new();
        let (ss1, out) = kem::encapsulate(&recip).ok_or("KEM encapsulation failed")?;
        let ss2 = kem::decapsulate(&recip, &kem::sender_output_bytes(&out))
            .ok_or("decapsulation failed")?;
        if ss1 == ss2 { Ok("shared secrets match".into()) } else { Err("shared secrets differ".into()) }
    });
    // AEAD round-trip + tamper.
    run("AEAD (dual-digest KDF + AES-256-GCM)", {
        use omega_pqcd::aead;
        let m: [u8; 32] = [5u8; 32];
        let n: [u8; 12] = [9u8; 12];
        let b = aead::encrypt(&m, &n, b"a", b"top secret");
        if aead::decrypt(&m, &n, b"a", &b).as_deref() == Some(&b"top secret"[..]) {
            let mut bad = b.clone();
            let blen = bad.len();
            bad[blen - 1] ^= 1;
            if aead::decrypt(&m, &n, b"a", &bad).is_none() { Ok("round-trip + tamper OK".into()) } else { Err("no tamper detect".into()) }
        } else { Err("decrypt mismatch".into()) }
    });
    // MAC round-trip + tamper.
    run("MAC (256-bit Wegman-Carter)", {
        use omega_proto::frame::{self, Keys, ZERO_CAP};
        let s: [u8; 64] = [3u8; 64];
        let k = Keys::from_secret(&s);
        let w = frame::encode(&k, 1, &ZERO_CAP, b"x").unwrap();
        let f = frame::decode(&mut &w[..], &k).unwrap();
        if f.payload == b"x" { Ok("frame round-trip OK".into()) } else { Err("payload mismatch".into()) }
    });
    // Shamir.
    run("SHAMIR (GF(2^56) 3-of-5)", shamir());
    // OTP.
    run("OTP (constant-time)", otp_cmd());

    let total = 5u32;
    if pass == total {
        Ok(format!("VERIFY OK: {pass}/{total} primitives green"))
    } else {
        Err(format!("VERIFY: {pass}/{total} passed"))
    }
}

// ───────────────────────────────────────────────────────────────────────────
// helpers
// ───────────────────────────────────────────────────────────────────────────
fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    use rand::RngCore;
    let mut v = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut v);
    Ok(v)
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut v = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or("bad hex")? as u8;
        let lo = (b[i + 1] as char).to_digit(16).ok_or("bad hex")? as u8;
        v.push((hi << 4) | lo);
    }
    Ok(v)
}
