//! Not to be merged: it proves that the arm64 job runs on arm64 and can fail.

#[test]
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn this_test_fails_on_arm64_linux_only() {
    panic!("the arm64 job can fail");
}
