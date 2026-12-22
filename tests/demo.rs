use std::process::Command;
#[test]
fn two_nodes() {
    let result = Command::new(env!("CARGO_BIN_EXE_scruple-payjoin"))
        .args(["demo", "1000000"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let j: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(j["fee_grains"], j["bytes"]);
    assert_eq!(j["fee_grains"], 604);
    assert_eq!(j["nodes"], 2);
    assert_eq!(j["net_received"], 1000000);
    assert_eq!(j["confirmed_height"], 4);
}
