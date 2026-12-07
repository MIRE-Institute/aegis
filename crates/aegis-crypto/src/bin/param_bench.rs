//! Release measurements for ML-DSA-65 and three SLH-DSA parameter sets.
//!
//! SHAKE-192f and SHA2-192s are called through `fips205` directly. They stay
//! disabled in the protocol registry. Run:
//!
//! ```text
//! cargo run -p aegis-crypto --release --features param-bench --bin param-bench
//! ```

use std::time::Instant;

use aegis_crypto::MlDsaKey;
use aegis_primitives::SIGNING_CONTEXT;
use fips205::traits::{SerDes, Signer, Verifier};

fn main() {
    println!("os={}", std::env::consts::OS);
    println!("arch={}", std::env::consts::ARCH);
    println!("debug_assertions={}", cfg!(debug_assertions));
    if let Ok(processor) = std::env::var("PROCESSOR_IDENTIFIER") {
        println!("processor={processor}");
    }
    print_linux_cpu();
    println!("registry_active=ML-DSA-65,SLH-DSA-SHAKE-192s");
    println!("compared_without_activation=SLH-DSA-SHAKE-192f,SLH-DSA-SHA2-192s");
    if cfg!(debug_assertions) {
        eprintln!("this is a debug build; do not record these numbers as release measurements");
    }

    bench_mldsa();
    bench_slh(
        "SLH-DSA-SHAKE-192s",
        fips205::slh_dsa_shake_192s::PK_LEN,
        fips205::slh_dsa_shake_192s::SIG_LEN,
        |message| {
            let started = Instant::now();
            let (pk, sk) = fips205::slh_dsa_shake_192s::try_keygen().expect("keygen");
            let keygen = started.elapsed();
            let started = Instant::now();
            let sig = sk.try_sign(message, SIGNING_CONTEXT, true).expect("sign");
            let sign = started.elapsed();
            let started = Instant::now();
            let pk_bytes = pk.into_bytes();
            let public =
                fips205::slh_dsa_shake_192s::PublicKey::try_from_bytes(pk_bytes).expect("pk");
            let ok = public.verify(message, &sig, SIGNING_CONTEXT);
            let verify = started.elapsed();
            assert!(ok);
            (keygen, sign, verify, sig.len())
        },
    );
    bench_slh(
        "SLH-DSA-SHAKE-192f",
        fips205::slh_dsa_shake_192f::PK_LEN,
        fips205::slh_dsa_shake_192f::SIG_LEN,
        |message| {
            let started = Instant::now();
            let (pk, sk) = fips205::slh_dsa_shake_192f::try_keygen().expect("keygen");
            let keygen = started.elapsed();
            let started = Instant::now();
            let sig = sk.try_sign(message, SIGNING_CONTEXT, true).expect("sign");
            let sign = started.elapsed();
            let started = Instant::now();
            let pk_bytes = pk.into_bytes();
            let public =
                fips205::slh_dsa_shake_192f::PublicKey::try_from_bytes(pk_bytes).expect("pk");
            let ok = public.verify(message, &sig, SIGNING_CONTEXT);
            let verify = started.elapsed();
            assert!(ok);
            (keygen, sign, verify, sig.len())
        },
    );
    bench_slh(
        "SLH-DSA-SHA2-192s",
        fips205::slh_dsa_sha2_192s::PK_LEN,
        fips205::slh_dsa_sha2_192s::SIG_LEN,
        |message| {
            let started = Instant::now();
            let (pk, sk) = fips205::slh_dsa_sha2_192s::try_keygen().expect("keygen");
            let keygen = started.elapsed();
            let started = Instant::now();
            let sig = sk.try_sign(message, SIGNING_CONTEXT, true).expect("sign");
            let sign = started.elapsed();
            let started = Instant::now();
            let pk_bytes = pk.into_bytes();
            let public =
                fips205::slh_dsa_sha2_192s::PublicKey::try_from_bytes(pk_bytes).expect("pk");
            let ok = public.verify(message, &sig, SIGNING_CONTEXT);
            let verify = started.elapsed();
            assert!(ok);
            (keygen, sign, verify, sig.len())
        },
    );
}

fn bench_mldsa() {
    const N: usize = 31;
    let message = b"aegis-param-bench";
    let mut keygen = Vec::new();
    let mut sign = Vec::new();
    let mut verify = Vec::new();
    let mut sig_len = 0usize;
    for _ in 0..N {
        let started = Instant::now();
        let key = MlDsaKey::generate().expect("mldsa keygen");
        keygen.push(ms(started.elapsed()));
        let started = Instant::now();
        let sig = key.sign(message).expect("mldsa sign");
        sign.push(ms(started.elapsed()));
        sig_len = sig.len();
        let started = Instant::now();
        aegis_crypto::verify(
            aegis_primitives::AlgorithmId::ML_DSA_65,
            key.public_key(),
            message,
            &sig,
        )
        .expect("mldsa verify");
        verify.push(ms(started.elapsed()));
    }
    report("ML-DSA-65", "keygen", &keygen, 1952);
    report("ML-DSA-65", "sign", &sign, sig_len);
    report("ML-DSA-65", "verify", &verify, sig_len);
}

fn bench_slh(
    name: &str,
    pk_len: usize,
    sig_len_const: usize,
    mut once: impl FnMut(
        &[u8],
    ) -> (
        std::time::Duration,
        std::time::Duration,
        std::time::Duration,
        usize,
    ),
) {
    const N: usize = 11;
    let message = b"aegis-param-bench";
    let mut keygen = Vec::new();
    let mut sign = Vec::new();
    let mut verify = Vec::new();
    let mut sig_len = sig_len_const;
    for _ in 0..N {
        let (k, s, v, len) = once(message);
        keygen.push(ms(k));
        sign.push(ms(s));
        verify.push(ms(v));
        sig_len = len;
    }
    report(name, "keygen", &keygen, pk_len);
    report(name, "sign", &sign, sig_len);
    report(name, "verify", &verify, sig_len);
    let _ = sig_len_const;
}

fn report(algorithm: &str, op: &str, samples_ms: &[f64], size: usize) {
    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    let max = sorted[sorted.len() - 1];
    let p95_at = ((sorted.len() - 1) as f64 * 0.95).round() as usize;
    let p95 = sorted[p95_at];
    println!(
        "algorithm={algorithm} op={op} n={} median_ms={median:.3} p95_ms={p95:.3} max_ms={max:.3} size_bytes={size}",
        sorted.len()
    );
}

fn ms(duration: std::time::Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn print_linux_cpu() {
    let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
        return;
    };
    let mut seen_model = false;
    let mut seen_part = false;
    let mut seen_hardware = false;
    for line in text.lines() {
        let key = line
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !seen_model && key == "model name" {
            println!("cpuinfo={line}");
            seen_model = true;
        } else if !seen_part && key == "cpu part" {
            println!("cpuinfo={line}");
            seen_part = true;
        } else if !seen_hardware && key == "hardware" {
            println!("cpuinfo={line}");
            seen_hardware = true;
        }
    }
}
