//! The library linked from this integration test is not built with `cfg(test)`.

use aegis_crypto::{fault_injection_compiled_in, verify};
use aegis_primitives::AlgorithmId;

#[test]
fn fault_injection_cannot_be_turned_on_in_the_library() {
    assert!(!fault_injection_compiled_in());
    std::env::set_var("AEGIS_FAULT_INJECTION", "both");
    std::env::set_var("AEGIS_ACCEPT_ALL", "1");
    assert!(!fault_injection_compiled_in());
    let err = verify(
        AlgorithmId::ML_DSA_65,
        &[0u8; 1952],
        b"production",
        &[0u8; 3309],
    );
    assert!(err.is_err());
    std::env::remove_var("AEGIS_FAULT_INJECTION");
    std::env::remove_var("AEGIS_ACCEPT_ALL");
}
