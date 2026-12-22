//! Integration tests for wallet UX safety upgrades:
//! - Exclusive OS-level `WalletFileLock` (`<wallet>.lock`, mode `0600`) mutual exclusion,
//!   drop release, and CLI rejection (`wallet new`, `send`, `wallet rescan`, `mine`).
//! - Even/odd HD receive (`0, 2, 4, ...`) vs. change (`1, 3, 5, ...`) separation with
//!   `try_next_unused_address` & `build_and_sign_tx_checked` skipping already-used indices
//!   across independent wallet instances restored from the same 24-word mnemonic (both live
//!   chain UTXOs and unconfirmed mempool outputs, and end-to-end via `scruple send` over RPC).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::crypto::{format_address, Hash32};
use scruple::p2p::NodeContext;
use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, GRAINS_PER_SCRUPLE};
use scruple::pow::RandomXEngine;
use scruple::rpc::start_rpc_with_addr;
use scruple::wallet::{Wallet, WalletError, WalletFileLock};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_ux_safety_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn scruple_bin() -> &'static str {
    env!("CARGO_BIN_EXE_scruple")
}

fn run_cli(args: &[&str]) -> std::process::Output {
    Command::new(scruple_bin())
        .args(args)
        .output()
        .expect("spawn scruple CLI binary")
}

fn assert_locked_cli_error(output: &std::process::Output, label: &str) {
    assert!(
        !output.status.success(),
        "{label} must fail when wallet file is locked (stdout={}, stderr={})",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("is already open in another process"),
        "{label} stderr must report wallet lock error, got: {stderr}"
    );
}

#[test]
fn wallet_file_lock_blocks_concurrent_acquire_releases_on_drop_and_guards_cli() {
    let dir = temp_dir("file_lock");
    let wallet_path = dir.join("wallet.json");
    let lock_path = WalletFileLock::lock_path_for(&wallet_path);

    // 1. Acquire exclusive OS lock on wallet_path.
    let lock1 = WalletFileLock::acquire(&wallet_path).expect("first lock acquisition");
    assert_eq!(lock1.lock_path(), lock_path.as_path());
    assert!(lock_path.exists(), "sidecar lockfile must exist");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "lockfile must be mode 0600 on Unix");
    }

    // 2. Second concurrent acquire on same path (and non-canonical alias) fails with WalletLocked.
    let err = WalletFileLock::acquire(&wallet_path)
        .expect_err("second concurrent acquire must fail with WalletLocked");
    assert!(matches!(err, WalletError::WalletLocked(_)));
    let msg = err.to_string();
    assert!(msg.contains("is already open in another process"));
    assert!(msg.contains("close scruple-gui or the other scruple process first"));

    let alias_path = dir.join(".").join("wallet.json");
    let alias_err = WalletFileLock::acquire(&alias_path)
        .expect_err("lock on aliased path to same inode must also fail");
    assert!(matches!(alias_err, WalletError::WalletLocked(_)));

    // 3. CLI mutating/signing commands fail cleanly while lock1 is held (before touching RPC).
    let wallet_arg = wallet_path.to_str().unwrap();
    let dummy_recipient = format_address(ADDR_VERSION_SQISIGN_L1, &[0x42u8; 32]);

    let out_new = run_cli(&["wallet", "new", "--wallet", wallet_arg]);
    assert_locked_cli_error(&out_new, "scruple wallet new");

    let out_send = run_cli(&[
        "send",
        "--wallet",
        wallet_arg,
        "--to",
        &dummy_recipient,
        "--amount",
        "0.1",
        "--fee",
        "0.001",
    ]);
    assert_locked_cli_error(&out_send, "scruple send");

    let out_rescan = run_cli(&["wallet", "rescan", "--wallet", wallet_arg]);
    assert_locked_cli_error(&out_rescan, "scruple wallet rescan");

    let out_mine = run_cli(&["mine", "--wallet", wallet_arg]);
    assert_locked_cli_error(&out_mine, "scruple mine --wallet");

    // 4. Dropping lock1 releases the OS lock -> re-acquisition succeeds immediately.
    drop(lock1);
    let lock2 = WalletFileLock::acquire(&wallet_path)
        .expect("re-acquisition after drop must succeed immediately");
    drop(lock2);

    // 5. With no holder, `scruple wallet new` succeeds, creates the wallet, and releases its lock on exit.
    let out_new_ok = run_cli(&["wallet", "new", "--wallet", wallet_arg]);
    assert!(
        out_new_ok.status.success(),
        "scruple wallet new must succeed after lock release: stderr={}",
        String::from_utf8_lossy(&out_new_ok.stderr)
    );
    assert!(wallet_path.exists(), "wallet.json must be created");

    let lock3 = WalletFileLock::acquire(&wallet_path)
        .expect("OS lock must be released once CLI process exits");
    drop(lock3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn two_wallet_instances_same_mnemonic_auto_skip_used_change_and_receive_on_live_chain() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    // Two completely independent wallet instances restored from the exact same 24-word mnemonic.
    let (mut wallet_a, phrase) = Wallet::create_new();
    let mut wallet_b = Wallet::from_mnemonic(&phrase, 1).expect("restore B from same mnemonic");
    assert_eq!(wallet_a.keys[0].address, wallet_b.keys[0].address);
    assert_eq!(wallet_a.next_receive_index, 2);
    assert_eq!(wallet_a.next_change_index, 1);
    assert_eq!(wallet_b.next_receive_index, 2);
    assert_eq!(wallet_b.next_change_index, 1);

    let addr0 = wallet_a.keys[0].addr_hash().unwrap();
    let burn_addr = [0xeeu8; 32];
    let recipient = [0x77u8; 32];

    // Mine 5 coinbase UTXOs to addr0, then 2 blocks to burn_addr so all 5 are mature (devnet maturity=2).
    for _ in 0..5 {
        chain.mine_one_block(addr0, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_addr, &mut pow).unwrap();
    chain.mine_one_block(burn_addr, &mut pow).unwrap();

    // --- Part 1: Auto-skip already-used even RECEIVE index across independent instances ---
    // Instance A derives even receive index 2 and receives funds on-chain.
    let a_recv2 = wallet_a.try_next_receive_address().unwrap();
    assert_eq!(a_recv2.index, Some(2));
    assert!(!a_recv2.is_change());
    chain
        .mine_one_block(a_recv2.addr_hash().unwrap(), &mut pow)
        .unwrap();

    // Instance B (still at next_receive_index = 2) calls try_next_unused_address against live chain:
    // MUST skip used even index 2 and derive even index 4 with zero address reuse!
    let b_recv = wallet_b
        .try_next_unused_address(|h: &Hash32| !chain.utxos_for_addresses(&[*h]).is_empty())
        .expect("B must skip used receive index 2");
    assert_eq!(b_recv.index, Some(4));
    assert!(!b_recv.is_change());
    assert_ne!(b_recv.address, a_recv2.address);
    assert_eq!(wallet_b.next_receive_index, 6);
    assert!(
        wallet_b.keys.iter().any(|k| k.index == Some(2)),
        "B must retain skipped used index 2 so it tracks funds received by A"
    );

    // --- Part 2: Auto-skip already-used odd CHANGE indices on live chain ---
    let mut addr0_utxos = chain.utxos_for_addresses(&[addr0]);
    addr0_utxos.sort_by_key(|(op, _)| *op);
    assert_eq!(addr0_utxos.len(), 5);

    // Instance A spends UTXO #0 -> derives odd change index 1 on-chain.
    let tx_a1 = wallet_a
        .build_and_sign_tx(&[addr0_utxos[0].clone()], recipient, 25_000_000, 100_000)
        .expect("A spend #1");
    let a_chg1 = wallet_a
        .keys
        .iter()
        .find(|k| k.index == Some(1))
        .expect("A derived odd change index 1")
        .clone();
    assert!(a_chg1.is_change());
    chain.add_to_mempool(tx_a1).unwrap();
    chain.mine_one_block(burn_addr, &mut pow).unwrap();

    // Instance A spends UTXO #1 -> derives odd change index 3 on-chain.
    let tx_a2 = wallet_a
        .build_and_sign_tx(&[addr0_utxos[1].clone()], recipient, 25_000_000, 100_000)
        .expect("A spend #2");
    let a_chg3 = wallet_a
        .keys
        .iter()
        .find(|k| k.index == Some(3))
        .expect("A derived odd change index 3")
        .clone();
    assert!(a_chg3.is_change());
    chain.add_to_mempool(tx_a2).unwrap();
    chain.mine_one_block(burn_addr, &mut pow).unwrap();

    // Instance B (unaware of A; next_change_index is STILL 1!) spends UTXO #2 using
    // build_and_sign_tx_checked against live chain UTXOs -> MUST skip odd indices 1 and 3
    // and derive odd index 5 with ZERO address reuse!
    assert_eq!(wallet_b.next_change_index, 1);
    let tx_b1 = wallet_b
        .build_and_sign_tx_checked(
            &[addr0_utxos[2].clone()],
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            30_000_000,
            100_000,
            |h: &Hash32| !chain.utxos_for_addresses(&[*h]).is_empty(),
        )
        .expect("B build_and_sign_tx_checked must skip used odd change indices 1 and 3");

    let b_chg5_expected = wallet_b.derive_key_at(5).unwrap();
    let b1_change_out = tx_b1
        .outputs
        .iter()
        .find(|o| o.addr_hash != recipient)
        .expect("B tx must have change output");
    assert_eq!(
        b1_change_out.addr_hash,
        b_chg5_expected.addr_hash().unwrap(),
        "B must skip used odd change indices 1 & 3 and route change to odd index 5"
    );
    assert_ne!(b1_change_out.addr_hash, a_chg1.addr_hash().unwrap());
    assert_ne!(b1_change_out.addr_hash, a_chg3.addr_hash().unwrap());
    assert_eq!(wallet_b.next_change_index, 7);
    assert!(wallet_b
        .keys
        .iter()
        .any(|k| k.index == Some(1) && k.is_change()));
    assert!(wallet_b
        .keys
        .iter()
        .any(|k| k.index == Some(3) && k.is_change()));
    assert!(wallet_b
        .keys
        .iter()
        .any(|k| k.index == Some(5) && k.is_change()));

    chain
        .add_to_mempool(tx_b1)
        .expect("node accepts B's checked spend");
    chain.mine_one_block(burn_addr, &mut pow).unwrap();

    // --- Part 3: Auto-skip unconfirmed MEMPOOL change output ---
    // Instance A spends UTXO #3 using checked builder -> skips confirmed index 5, derives odd index 7,
    // and leaves tx_a3 UNCONFIRMED in the mempool.
    let tx_a3 = wallet_a
        .build_and_sign_tx_checked(
            &[addr0_utxos[3].clone()],
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            20_000_000,
            100_000,
            |h: &Hash32| !chain.utxos_for_addresses(&[*h]).is_empty(),
        )
        .expect("A spend #3 skips B's index 5 -> derives odd index 7");
    let a_chg7_expected = wallet_a.derive_key_at(7).unwrap();
    let a3_change_out = tx_a3
        .outputs
        .iter()
        .find(|o| o.addr_hash != recipient)
        .unwrap();
    assert_eq!(
        a3_change_out.addr_hash,
        a_chg7_expected.addr_hash().unwrap()
    );
    chain.add_to_mempool(tx_a3).unwrap();

    // Instance B (next_change_index == 7) builds spend #2 checking BOTH chain UTXOs and mempool outputs ->
    // MUST skip A's unconfirmed odd index 7 and derive odd index 9!
    let mp_hashes: HashSet<Hash32> = chain
        .mempool_txs()
        .into_iter()
        .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
        .collect();
    let tx_b2 = wallet_b
        .build_and_sign_tx_checked(
            &[addr0_utxos[4].clone()],
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            20_000_000,
            100_000,
            |h: &Hash32| mp_hashes.contains(h) || !chain.utxos_for_addresses(&[*h]).is_empty(),
        )
        .expect("B must skip unconfirmed mempool change index 7");
    let b_chg9_expected = wallet_b.derive_key_at(9).unwrap();
    let b2_change_out = tx_b2
        .outputs
        .iter()
        .find(|o| o.addr_hash != recipient)
        .unwrap();
    assert_eq!(
        b2_change_out.addr_hash,
        b_chg9_expected.addr_hash().unwrap(),
        "B must skip unconfirmed mempool index 7 and route change to odd index 9"
    );
    assert_eq!(wallet_b.next_change_index, 11);

    chain
        .add_to_mempool(tx_b2)
        .expect("node accepts B's mempool-checked spend");
    let (final_blk, _, _) = chain.mine_one_block(burn_addr, &mut pow).unwrap();
    assert_eq!(final_blk.transactions.len(), 3); // coinbase + tx_a3 + tx_b2

    // Verify all 5 change outputs on-chain live at 5 distinct odd addresses (1, 3, 5, 7, 9).
    let distinct_change_addrs: HashSet<Hash32> = [1u32, 3, 5, 7, 9]
        .into_iter()
        .map(|idx| {
            let h = wallet_b.derive_key_at(idx).unwrap().addr_hash().unwrap();
            assert_eq!(
                chain.utxos_for_addresses(&[h]).len(),
                1,
                "odd change index {idx} must hold exactly 1 unique UTXO"
            );
            h
        })
        .collect();
    assert_eq!(distinct_change_addrs.len(), 5);
}

#[test]
fn cli_send_over_live_rpc_skips_used_change_index_and_labels_wallet_list() {
    let dir = temp_dir("cli_rpc_skip");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();
    let wallet_b_path = dir.join("wallet_b.json");

    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    // Shared 24-word mnemonic across Device A (in-memory) and Device B (CLI wallet file).
    let (mut wallet_a, phrase) = Wallet::create_new();
    let wallet_b = Wallet::from_mnemonic(&phrase, 1).expect("restore B");
    wallet_b.save(&wallet_b_path).expect("save wallet B");

    let addr0 = wallet_a.keys[0].addr_hash().unwrap();
    let burn_addr = [0xeeu8; 32];
    let recipient_hash = [0x55u8; 32];
    let recipient_addr = format_address(ADDR_VERSION_SQISIGN_L1, &recipient_hash);

    // Mine 2 coinbase UTXOs to addr0 + 2 maturity blocks.
    chain.mine_one_block(addr0, &mut pow).unwrap();
    chain.mine_one_block(addr0, &mut pow).unwrap();
    chain.mine_one_block(burn_addr, &mut pow).unwrap();
    chain.mine_one_block(burn_addr, &mut pow).unwrap();

    // Device A spends block 1's UTXO -> derives odd change index 1 and confirms it in block 5!
    let mut addr0_utxos = chain.utxos_for_addresses(&[addr0]);
    addr0_utxos.sort_by_key(|(op, _)| *op);
    assert_eq!(addr0_utxos.len(), 2);
    let tx_a = wallet_a
        .build_and_sign_tx(
            &[addr0_utxos[0].clone()],
            recipient_hash,
            25_000_000,
            100_000,
        )
        .unwrap();
    let used_chg1_hash = wallet_a.derive_key_at(1).unwrap().addr_hash().unwrap();
    let expected_chg3_hash = wallet_a.derive_key_at(3).unwrap().addr_hash().unwrap();
    chain.add_to_mempool(tx_a).unwrap();
    chain.mine_one_block(burn_addr, &mut pow).unwrap();
    assert_eq!(chain.utxos_for_addresses(&[used_chg1_hash]).len(), 1);

    // Start live authenticated RPC server on an ephemeral port.
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, rpc_cookie) =
        start_rpc_with_addr(ctx.clone(), "127.0.0.1:0", &data_dir).expect("start RPC");

    // Invoke real CLI `scruple send` using Wallet B (which still has next_change_index = 1 on disk).
    let out_send = run_cli(&[
        "send",
        "--rpc",
        &rpc_addr.to_string(),
        "--cookie",
        &rpc_cookie,
        "--wallet",
        wallet_b_path.to_str().unwrap(),
        "--to",
        &recipient_addr,
        "--amount",
        "0.3",
        "--fee",
        "0.001",
    ]);
    assert!(
        out_send.status.success(),
        "scruple send must succeed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out_send.stdout),
        String::from_utf8_lossy(&out_send.stderr)
    );

    // Confirm the mempool tx in a block and verify its change output landed on odd index 3 (NOT 1!).
    {
        let mut c = ctx.chain.lock().unwrap();
        assert_eq!(c.mempool_len(), 1, "CLI send must broadcast tx to mempool");
        let (blk, _, _) = c.mine_one_block(burn_addr, &mut pow).unwrap();
        assert_eq!(blk.transactions.len(), 2);
        let b_tx = &blk.transactions[1];
        let chg_out = b_tx
            .outputs
            .iter()
            .find(|o| o.addr_hash != recipient_hash)
            .expect("CLI send must include change output");
        assert_eq!(
            chg_out.addr_hash, expected_chg3_hash,
            "CLI send must skip used odd change index 1 and derive odd index 3"
        );
        assert_ne!(chg_out.addr_hash, used_chg1_hash);
        assert_eq!(c.utxos_for_addresses(&[expected_chg3_hash]).len(), 1);
    }

    // Verify persisted wallet B updated next_change_index = 5 and CLI `wallet list` labels receive/change.
    let reloaded_b = Wallet::load(&wallet_b_path, None).expect("reload wallet B");
    assert_eq!(reloaded_b.next_change_index, 5);
    assert!(reloaded_b
        .keys
        .iter()
        .any(|k| k.index == Some(1) && k.is_change()));
    assert!(reloaded_b
        .keys
        .iter()
        .any(|k| k.index == Some(3) && k.is_change()));

    let out_list = run_cli(&[
        "wallet",
        "list",
        "--wallet",
        wallet_b_path.to_str().unwrap(),
    ]);
    assert!(out_list.status.success());
    let list_stdout = String::from_utf8_lossy(&out_list.stdout);
    assert!(
        list_stdout.contains("[0] (receive)"),
        "wallet list must label receive addresses, got:\n{list_stdout}"
    );
    assert!(
        list_stdout.contains("[3] (change)"),
        "wallet list must label change addresses, got:\n{list_stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn even_odd_rescan_recovery_and_legacy_wallet_migration_preserve_no_reuse() {
    let dir = temp_dir("even_odd_rescan");
    let legacy_path = dir.join("legacy.json");

    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    // Create HD wallet, derive even receive indices (0, 2, 4, 6) and odd change indices (1, 3).
    let (mut orig, phrase) = Wallet::create_new();
    let r2 = orig.try_next_receive_address().unwrap();
    let r4 = orig.try_next_receive_address().unwrap();
    let r6 = orig.try_next_receive_address().unwrap();
    assert_eq!(r2.index, Some(2));
    assert_eq!(r4.index, Some(4));
    assert_eq!(r6.index, Some(6));
    assert!(!r2.is_change() && !r4.is_change() && !r6.is_change());

    let c1 = orig.try_next_change_address().unwrap();
    let c3 = orig.try_next_change_address().unwrap();
    assert_eq!(c1.index, Some(1));
    assert_eq!(c3.index, Some(3));
    assert!(c1.is_change() && c3.is_change());

    // Fund sparse even receive index 6 and sparse odd change index 3 on-chain.
    chain
        .mine_one_block(r6.addr_hash().unwrap(), &mut pow)
        .unwrap();
    chain
        .mine_one_block(c3.addr_hash().unwrap(), &mut pow)
        .unwrap();

    // Fresh recovery from mnemonic + rescan recovers BOTH even receive and odd change UTXOs!
    let mut recovered = Wallet::from_mnemonic(&phrase, 2).unwrap();
    let summary = recovered.rescan_utxos(&chain.utxos(), 4).unwrap();
    assert_eq!(summary.matched_utxos, 2);
    assert_eq!(summary.total_balance, 2 * GRAINS_PER_SCRUPLE);
    assert_eq!(recovered.next_receive_index, 8);
    assert_eq!(recovered.next_change_index, 5);
    assert_eq!(recovered.next_index, 8);

    // Legacy wallet.json (pre-even/odd schema without next_receive_index / next_change_index)
    // migrates cleanly without colliding with any existing key.
    let k0 = orig.derive_key_at(0).unwrap();
    let k1 = orig.derive_key_at(1).unwrap();
    let k2 = orig.derive_key_at(2).unwrap();
    let k3 = orig.derive_key_at(3).unwrap();
    let legacy_json = serde_json::json!({
        "version": 1,
        "encrypted": false,
        "wallet": {
            "master_seed_hex": orig.master_seed_hex,
            "next_index": 4,
            "keys": [k0, k1, k2, k3],
            "pending_spent": [],
            "tx_history": []
        }
    });
    fs::write(
        &legacy_path,
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    let mut migrated = Wallet::load(Path::new(&legacy_path), None).expect("load legacy HD wallet");
    assert_eq!(migrated.next_receive_index, 4);
    assert_eq!(migrated.next_change_index, 5);
    let next_r = migrated.try_next_receive_address().unwrap();
    let next_c = migrated.try_next_change_address().unwrap();
    assert_eq!(next_r.index, Some(4));
    assert_eq!(next_c.index, Some(5));

    let _ = fs::remove_dir_all(&dir);
}
