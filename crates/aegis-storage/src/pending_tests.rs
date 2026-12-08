//! Snapshot selection and abrupt termination, using disposable homes only.
use super::*;
#[test]
fn pending_open_is_read_only_and_does_not_fall_back_from_corrupt_primary() {
    let home = tests::scratch();
    let old = [vec![1; 32]];
    let new = [vec![1; 32], vec![2; 48]];
    save_pending(&home, old.iter().map(Vec::as_slice)).unwrap();
    let staged = pending::encode(new.iter().map(Vec::as_slice)).unwrap();
    fs::write(home.join("pool.bin.tmp"), &staged).unwrap();
    let before = fs::read(home.join("pool.bin")).unwrap();
    assert_eq!(load_pending(&home).unwrap(), old);
    assert_eq!(fs::read(home.join("pool.bin")).unwrap(), before);
    assert_eq!(fs::read(home.join("pool.bin.tmp")).unwrap(), staged);
    let mut corrupt = before;
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(home.join("pool.bin"), &corrupt).unwrap();
    assert!(load_pending(&home).is_err());
    assert_eq!(fs::read(home.join("pool.bin")).unwrap(), corrupt);
    fs::remove_file(home.join("pool.bin")).unwrap();
    assert!(load_pending(&home).is_err());
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn acknowledged_pending_snapshot_survives_abrupt_process_termination() {
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    for round in 0..3 {
        let home = tests::scratch();
        save_pending(&home, [&[0x31; 32][..]]).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "pending_tests::pending_crash_child",
                "--nocapture",
            ])
            .env("AEGIS_PENDING_TEST_HOME", &home)
            .env("AEGIS_PENDING_TEST_ROUND", round.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !home.join("pending-test-ready").exists() {
            if child.try_wait().unwrap().is_some() {
                panic!("pending child exited before acknowledgement");
            }
            if Instant::now() > deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("pending child deadline");
            }
            thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            load_pending(&home).unwrap(),
            vec![vec![0x31; 32], vec![round; 48]]
        );
        fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn pending_crash_child() {
    let Some(home) = std::env::var_os("AEGIS_PENDING_TEST_HOME") else {
        return;
    };
    let round: u8 = std::env::var("AEGIS_PENDING_TEST_ROUND")
        .unwrap()
        .parse()
        .unwrap();
    let home = std::path::PathBuf::from(home);
    let txs = [vec![0x31; 32], vec![round; 48]];
    save_pending(&home, txs.iter().map(Vec::as_slice)).unwrap();
    fs::write(home.join("pending-test-ready"), b"acknowledged").unwrap();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
