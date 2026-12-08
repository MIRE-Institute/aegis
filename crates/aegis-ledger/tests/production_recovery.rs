//! Ordinary-library recovery verification: no cfg(test) ledger bypass is linked.
use aegis_ledger as ledger;
mod support {
    include!("support/recovery_cases.rs");
}

#[test]
fn production_recovery_checks_each_authorization_and_possession_witness() {
    assert!(!aegis_crypto::fault_injection_compiled_in());
    std::env::set_var("AEGIS_FAULT_INJECTION", "both");
    std::env::set_var("AEGIS_ACCEPT_ALL", "1");
    let mut negatives = 0;
    for case in support::cases() {
        for target in 0..case.valid.len() {
            let bytes = case.invalid_bytes(target, None);
            assert_eq!(
                ledger::apply(&case.state, &bytes).unwrap_err(),
                ledger::LedgerError::Signature,
                "{} target {:?}",
                case.name,
                case.prepared.required[target]
            );
            case.assert_unchanged();
            negatives += 1;
        }
        let bytes = ledger::seal(&case.prepared.intent, case.valid.clone()).unwrap();
        let applied = ledger::apply(&case.state, &bytes).unwrap();
        assert_eq!(
            applied.state.encode().unwrap(),
            case.expected.encode().unwrap()
        );
        case.assert_unchanged();
    }
    assert_eq!(negatives, 16);
    std::env::remove_var("AEGIS_FAULT_INJECTION");
    std::env::remove_var("AEGIS_ACCEPT_ALL");
}
