//! Integration tests for:
//! - Consensus `DUST_FLOOR = 5_000` grains (4,999 rejected, 5,000 accepted in mempool & blocks)
//!   and `MIN_RELAY_FEE_PER_BYTE = 1` (exact 1 gr/B accepted, < 1 gr/B rejected).
//! - Bring-Your-Own-Entropy (BYOE) 24-word BIP-39 seed generation (dice rolls, coin flips,
//!   64-hex BIP-39 test vectors, text, OS-RNG mixing, domain separation, on-chain spend).
//! - Sparrow-grade coin control, UTXO freeze/labels, sub-dust change absorption, odd HD change
//!   auto-skip, and exact Send Max sweeps.
//! - End-to-end CLI tests for `scruple wallet new --entropy-dice ... --no-mix-os-rng` and
//!   `scruple send --fee-rate 1 --send-max --coin <h:t:o>`.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainError, ChainState};
use scruple::crypto::{format_address, Hash32};
use scruple::p2p::NodeContext;
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD, DUST_FLOOR,
    MIN_RELAY_FEE_PER_BYTE,
};
use scruple::pow::RandomXEngine;
use scruple::rpc::start_rpc_with_addr;
use scruple::types::{Block, OutPoint, Output, Transaction};
use scruple::wallet::{
    entropy_from_coin_flips, entropy_from_dice_rolls, entropy_from_hex, entropy_from_text,
    estimate_coin_entropy_bits, estimate_dice_entropy_bits, Wallet, MIN_COIN_FLIPS_PURE,
    MIN_DICE_ROLLS_PURE,
};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_dust_byoe_cc_{tag}_{}_{}",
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

fn seal_block(chain: &ChainState, pow: &mut RandomXEngine, txs: Vec<Transaction>) -> Block {
    let (tmpl, seed, _h) = chain.build_block_template([0u8; 32]);
    let mut block = Block {
        header: tmpl.header,
        transactions: txs,
    };
    block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
    while !pow.verify_header(seed, &block.header).unwrap() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    block
}

#[test]
fn dust_floor_5000_and_min_relay_fee_1_grain_per_byte_consensus_and_mempool() {
    assert_eq!(DUST_FLOOR, 5_000);
    assert_eq!(MIN_RELAY_FEE_PER_BYTE, 1);

    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x42u8; 32];
    let burn_hash = [0xeeu8; 32];

    // Mine 4 blocks to Alice and 2 burn blocks so all 4 coinbases are mature (devnet maturity = 2).
    for _ in 0..4 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    for _ in 0..2 {
        chain.mine_one_block(burn_hash, &mut pow).unwrap();
    }

    let mut alice_utxos = chain.utxos_for_addresses(&[alice_hash]);
    alice_utxos.sort_by_key(|(op, _)| *op);
    assert_eq!(alice_utxos.len(), 4);

    // 1. Consensus minimum output is 1 grain: 0-grain coinbase is rejected, while 1-grain and 5,000-grain coinbases are consensus-valid.
    let bad_cb_block = seal_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(chain.height() + 1, burn_hash, 0)],
    );
    assert!(matches!(
        chain.add_block(bad_cb_block, &mut pow),
        Err(ChainError::BadCoinbase(_))
    ));

    let exact_dust_cb_block = seal_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(
            chain.height() + 1,
            burn_hash,
            DUST_FLOOR,
        )],
    );
    let (h_cb, is_best) = chain.add_block(exact_dust_cb_block, &mut pow).unwrap();
    assert!(is_best);
    let cb_op = OutPoint {
        height: h_cb,
        tx_index: 0,
        out_index: 0,
    };
    assert_eq!(chain.utxos().get(&cb_op).unwrap().output.amount, 5_000);

    // 2. Normal transaction with 4,999-grain output (DUST_FLOOR - 1) is rejected by mempool policy,
    //    while a 0-grain output is rejected by BOTH mempool and block consensus validation.
    let (op0, u0) = alice_utxos[0].clone();
    let key0 = alice.keys[0].clone();
    let sk0 = key0.secret_key_bytes().unwrap();
    let pk0 = key0.pubkey_bytes().unwrap();

    let mut dust_outputs = vec![
        Output::new_v1(bob_hash, DUST_FLOOR - 1),
        Output::new_v1(alice_hash, BLOCK_REWARD - (DUST_FLOOR - 1) - 1_000),
    ];
    dust_outputs.sort();
    let mut dust_tx = Transaction {
        coinbase_height: None,
        inputs: vec![op0],
        outputs: dust_outputs,
        auth: Vec::new(),
    };
    let dust_sig =
        scruple::crypto::sign_message(&sk0, &dust_tx.sighash(std::slice::from_ref(&u0))).unwrap();
    dust_tx.auth = vec![scruple::types::TxAuth::single_sig(pk0, dust_sig)];

    assert!(matches!(
        chain.add_to_mempool(dust_tx),
        Err(ChainError::InvalidTx(_))
    ));

    let mut zero_outputs = vec![
        Output::new_v1(bob_hash, 0),
        Output::new_v1(alice_hash, BLOCK_REWARD - 1_000),
    ];
    zero_outputs.sort();
    let mut zero_tx = Transaction {
        coinbase_height: None,
        inputs: vec![op0],
        outputs: zero_outputs,
        auth: Vec::new(),
    };
    let zero_sig =
        scruple::crypto::sign_message(&sk0, &zero_tx.sighash(std::slice::from_ref(&u0))).unwrap();
    zero_tx.auth = vec![scruple::types::TxAuth::single_sig(pk0, zero_sig)];
    let zero_tx_block = seal_block(
        &chain,
        &mut pow,
        vec![
            Transaction::new_coinbase(chain.height() + 1, burn_hash, BLOCK_REWARD + 1_000),
            zero_tx,
        ],
    );
    assert!(matches!(
        chain.add_block(zero_tx_block, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));

    // 3. Exact 5,000-grain output at exact 1 grain/byte fee is accepted in mempool AND mined into a block.
    let (exact_tx, exact_prev) = alice
        .build_and_sign_tx_coin_control(
            &[(op0, u0.clone())],
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(DUST_FLOOR),
            MIN_RELAY_FEE_PER_BYTE,
            None,
            |_| false,
        )
        .expect("build exact 5,000-grain tx at 1 gr/B");
    assert_eq!(exact_tx.to_bytes().len(), exact_prev.exact_bytes);
    assert_eq!(exact_prev.send_amount, 5_000);
    assert_eq!(
        exact_prev.fee,
        exact_prev.exact_bytes as u64 * MIN_RELAY_FEE_PER_BYTE
    );

    // 4. Strictly less than 1 grain/byte (`exact_bytes - 1` grains) is rejected by mempool with FeeTooLow.
    let (op1, u1) = alice_utxos[1].clone();
    let probe_bytes = exact_prev.exact_bytes as u64;
    let under_fee = probe_bytes - 1;
    let mut under_outputs = vec![
        Output::new_v1(bob_hash, DUST_FLOOR),
        Output::new_v1(alice_hash, BLOCK_REWARD - DUST_FLOOR - under_fee),
    ];
    under_outputs.sort();
    let mut under_tx = Transaction {
        coinbase_height: None,
        inputs: vec![op1],
        outputs: under_outputs,
        auth: Vec::new(),
    };
    let under_sig =
        scruple::crypto::sign_message(&sk0, &under_tx.sighash(std::slice::from_ref(&u1))).unwrap();
    under_tx.auth = vec![scruple::types::TxAuth::single_sig(pk0, under_sig)];
    let under_size = under_tx.to_bytes().len() as u64;
    assert_eq!(
        under_fee,
        under_size * MIN_RELAY_FEE_PER_BYTE - 1,
        "constructed tx must be exactly 1 grain below 1 gr/B minimum"
    );
    assert!(matches!(
        chain.add_to_mempool(under_tx),
        Err(ChainError::FeeTooLow { .. })
    ));

    // Submit the exact 5,000-grain, exact 1 gr/B transaction to mempool and confirm in a block.
    let (txid, fee) = chain
        .add_to_mempool(exact_tx.clone())
        .expect("5,000-grain output at exact 1 gr/B must enter mempool");
    assert_eq!(fee, exact_prev.exact_bytes as u64);

    let (blk, _, _) = chain.mine_one_block(burn_hash, &mut pow).unwrap();
    assert_eq!(blk.transactions.len(), 2);
    assert_eq!(blk.transactions[1].txid(), txid);
    assert_eq!(
        blk.transactions[0].outputs[0].amount,
        BLOCK_REWARD + exact_prev.fee
    );
    let bob_utxos = chain.utxos_for_addresses(&[bob_hash]);
    assert_eq!(bob_utxos.len(), 1);
    assert_eq!(bob_utxos[0].1.output.amount, 5_000);
}

#[test]
fn byoe_dice_coins_hex_text_security_determinism_and_onchain_spend() {
    assert_eq!(MIN_DICE_ROLLS_PURE, 99);
    assert_eq!(MIN_COIN_FLIPS_PURE, 256);

    // 1. Dice rolls: 99+ pure deterministic (whitespace ignored), <99 rejected, '7'/'0' rejected.
    let (cnt, bits) = estimate_dice_entropy_bits("123456 \t\n 654321").unwrap();
    assert_eq!(cnt, 12);
    assert!((bits - 12.0 * 6.0_f64.log2()).abs() < 1e-9);
    assert!(estimate_dice_entropy_bits("1234567").is_err());
    assert!(estimate_dice_entropy_bits("012345").is_err());
    assert!(entropy_from_dice_rolls("1234567", true).is_err());
    assert!(entropy_from_dice_rolls("", true).is_err());

    let rolls_98 = "123456".repeat(16) + "12";
    assert_eq!(rolls_98.len(), 98);
    assert!(entropy_from_dice_rolls(&rolls_98, false).is_err());
    assert!(entropy_from_dice_rolls(&rolls_98, true).is_ok());

    let rolls_99_compact = "123456".repeat(16) + "123";
    let rolls_99_spaced = "123 456\n".repeat(16) + "1\t2 3";
    let dice_ent_a = entropy_from_dice_rolls(&rolls_99_compact, false).unwrap();
    let dice_ent_b = entropy_from_dice_rolls(&rolls_99_spaced, false).unwrap();
    assert_eq!(dice_ent_a, dice_ent_b);

    let (mut dice_wallet_a, dice_phrase_a) = Wallet::create_from_entropy_32(dice_ent_a).unwrap();
    let (dice_wallet_b, dice_phrase_b) = Wallet::create_from_entropy_32(dice_ent_b).unwrap();
    assert_eq!(dice_phrase_a, dice_phrase_b);
    assert_eq!(dice_phrase_a.split_whitespace().count(), 24);
    assert_eq!(dice_wallet_a.keys[0].address, dice_wallet_b.keys[0].address);

    // 2. Coin flips: 256+ pure deterministic, <256 rejected, invalid chars rejected.
    let (fcnt, fbits) = estimate_coin_entropy_bits("H T h t 1 0 \n").unwrap();
    assert_eq!(fcnt, 6);
    assert!((fbits - 6.0).abs() < 1e-9);
    assert!(estimate_coin_entropy_bits("HT2").is_err());
    assert!(entropy_from_coin_flips("HT2", true).is_err());

    let flips_255 = "HT".repeat(127) + "H";
    assert_eq!(flips_255.len(), 255);
    assert!(entropy_from_coin_flips(&flips_255, false).is_err());
    assert!(entropy_from_coin_flips(&flips_255, true).is_ok());

    let flips_256_ht = "Ht".repeat(128);
    let flips_256_01 = "10 ".repeat(128);
    let coin_ent_a = entropy_from_coin_flips(&flips_256_ht, false).unwrap();
    let coin_ent_b = entropy_from_coin_flips(&flips_256_01, false).unwrap();
    assert_eq!(coin_ent_a, coin_ent_b);

    // Domain separation: 256 '1's yields distinct entropy across dice, coins, and text!
    let all_ones = "1".repeat(256);
    let e_dice = entropy_from_dice_rolls(&all_ones, false).unwrap();
    let e_coins = entropy_from_coin_flips(&all_ones, false).unwrap();
    let e_text = entropy_from_text(&all_ones, false).unwrap();
    assert_ne!(e_dice, e_coins);
    assert_ne!(e_dice, e_text);
    assert_ne!(e_coins, e_text);

    // 3. Raw 64-hex direct BIP-39 test vectors (with and without 0x prefix).
    let vec_zero = entropy_from_hex(&"00".repeat(32), false).unwrap();
    assert_eq!(vec_zero, [0u8; 32]);
    let (_, phrase_zero) = Wallet::create_from_entropy_32(vec_zero).unwrap();
    assert_eq!(
        phrase_zero,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
    );

    let vec_7f = entropy_from_hex(&format!("0x{}", "7f".repeat(32)), false).unwrap();
    assert_eq!(vec_7f, [0x7fu8; 32]);
    let (_, phrase_7f) = Wallet::create_from_entropy_32(vec_7f).unwrap();
    assert_eq!(
        phrase_7f,
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
    );
    assert!(entropy_from_hex("00".repeat(31).as_str(), false).is_err());
    assert!(entropy_from_hex("gg".repeat(32).as_str(), false).is_err());

    // 4. Mixed OS-RNG produces unique mnemonics from the exact same user text.
    assert!(entropy_from_text("", true).is_err());
    assert!(entropy_from_text("short-pure-text", false).is_err());
    let sample_text = "the quick brown fox jumps over the lazy post-quantum dog 2026!";
    let pure_t1 = entropy_from_text(sample_text, false).unwrap();
    let pure_t2 = entropy_from_text(sample_text, false).unwrap();
    assert_eq!(pure_t1, pure_t2);

    let mut mixed_mnemonics = HashSet::new();
    for _ in 0..4 {
        let ent = entropy_from_text(sample_text, true).unwrap();
        assert_ne!(ent, pure_t1);
        let (_, phrase) = Wallet::create_from_entropy_32(ent).unwrap();
        mixed_mnemonics.insert(phrase);
    }
    assert_eq!(
        mixed_mnemonics.len(),
        4,
        "OS-RNG mixing must yield unique mnemonics for repeated identical user text"
    );

    // 5. BYOE wallet can receive, sign, and spend on-chain, and recovers identically from mnemonic.
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let dice_addr0 = dice_wallet_a.keys[0].addr_hash().unwrap();
    let (coin_wallet, coin_phrase) = Wallet::create_from_entropy_32(coin_ent_a).unwrap();
    let coin_addr0 = coin_wallet.keys[0].addr_hash().unwrap();
    let burn = [0xeeu8; 32];

    chain.mine_one_block(dice_addr0, &mut pow).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    let utxos = chain.utxos_for_addresses(&[dice_addr0]);
    assert_eq!(utxos.len(), 1);
    let (spend_tx, prev) = dice_wallet_a
        .build_and_sign_tx_coin_control(
            &utxos,
            ADDR_VERSION_SQISIGN_L1,
            coin_addr0,
            Some(25_000_000),
            1,
            None,
            |_| false,
        )
        .unwrap();
    chain.add_to_mempool(spend_tx).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    let coin_utxos = chain.utxos_for_addresses(&[coin_addr0]);
    assert_eq!(coin_utxos.len(), 1);
    assert_eq!(coin_utxos[0].1.output.amount, 25_000_000);

    // Recover coin_wallet from its 24-word mnemonic and sweep the 0.25 XSL on-chain.
    let mut recovered_coin = Wallet::from_mnemonic(&coin_phrase, 1).unwrap();
    assert_eq!(recovered_coin.keys[0].address, coin_wallet.keys[0].address);
    let (sweep_tx, sweep_prev) = recovered_coin
        .build_and_sign_tx_coin_control(
            &coin_utxos,
            ADDR_VERSION_SQISIGN_L1,
            dice_addr0,
            None,
            1,
            None,
            |_| false,
        )
        .unwrap();
    assert_eq!(sweep_prev.send_amount + sweep_prev.fee, 25_000_000);
    assert_eq!(prev.output_count, 2);
    chain.add_to_mempool(sweep_tx).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();
    assert!(chain.utxos_for_addresses(&[coin_addr0]).is_empty());
}

#[test]
fn coin_control_freeze_labels_change_routing_subdust_absorption_and_send_max() {
    let dir = temp_dir("coin_control");
    let wallet_path = dir.join("wallet.json");

    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _phrase) = Wallet::create_new();
    let k0 = alice.keys[0].clone();
    let k2 = alice.try_next_receive_address().unwrap();
    let addr0 = k0.addr_hash().unwrap();
    let addr2 = k2.addr_hash().unwrap();
    let bob = [0x99u8; 32];
    let burn = [0xeeu8; 32];

    // Mine 3 distinct coinbases (2 to addr0, 1 to addr2) and mature them.
    chain.mine_one_block(addr0, &mut pow).unwrap(); // height 1
    chain.mine_one_block(addr0, &mut pow).unwrap(); // height 2
    chain.mine_one_block(addr2, &mut pow).unwrap(); // height 3
    chain.mine_one_block(burn, &mut pow).unwrap(); // height 4
    chain.mine_one_block(burn, &mut pow).unwrap(); // height 5

    let op1 = OutPoint {
        height: 1,
        tx_index: 0,
        out_index: 0,
    };
    let op2 = OutPoint {
        height: 2,
        tx_index: 0,
        out_index: 0,
    };
    let op3 = OutPoint {
        height: 3,
        tx_index: 0,
        out_index: 0,
    };

    let all_utxos = chain.utxos_for_addresses(&[addr0, addr2]);
    assert_eq!(all_utxos.len(), 3);
    let u1 = all_utxos.iter().find(|(op, _)| *op == op1).unwrap().clone();
    let u2 = all_utxos.iter().find(|(op, _)| *op == op2).unwrap().clone();
    let u3 = all_utxos.iter().find(|(op, _)| *op == op3).unwrap().clone();

    // 1. Freeze op1 & op2 + attach labels -> persist across save/load.
    assert!(alice.freeze_outpoint(op1));
    assert!(alice.freeze_outpoint(op2));
    assert!(alice.is_frozen(&op1));
    alice.set_label("1:0:0", "  Cold vault UTXO  ");
    alice.set_label(k0.address.clone(), "Primary mining");
    alice.save(&wallet_path).unwrap();

    let mut alice = Wallet::load(&wallet_path, None).unwrap();
    assert!(alice.is_frozen(&op1));
    assert!(alice.is_frozen(&op2));
    assert!(!alice.is_frozen(&op3));
    assert_eq!(alice.get_label("1:0:0"), Some("Cold vault UTXO"));
    assert_eq!(alice.get_label(&k0.address), Some("Primary mining"));
    alice.set_label("1:0:0", "   "); // whitespace clears label
    assert_eq!(alice.get_label("1:0:0"), None);

    // 2. Auto-selection (`build_and_sign_tx_checked` AND `select_coins_for_fee_rate`) skips frozen op1 & op2.
    let (auto_picked, _) = alice
        .select_coins_for_fee_rate(
            &all_utxos,
            ADDR_VERSION_SQISIGN_L1,
            bob,
            Some(50_000_000),
            1,
            None,
        )
        .unwrap();
    assert_eq!(auto_picked.len(), 1);
    assert_eq!(auto_picked[0].0, op3, "only unfrozen op3 may be selected");

    // Requesting > 1 XSL fails because op1 and op2 are frozen.
    let auto_err = alice
        .build_and_sign_tx_checked(
            &all_utxos,
            ADDR_VERSION_SQISIGN_L1,
            bob,
            150_000_000,
            1_000,
            |_| false,
        )
        .unwrap_err();
    assert!(auto_err.to_string().contains("frozen"));

    // Explicit coin control rejects frozen op1 with clear error until unfrozen.
    let cc_frozen_err = alice
        .build_and_sign_tx_coin_control(
            std::slice::from_ref(&u1),
            ADDR_VERSION_SQISIGN_L1,
            bob,
            Some(10_000_000),
            1,
            None,
            |_| false,
        )
        .unwrap_err();
    assert!(cc_frozen_err.to_string().contains("frozen"));

    // Unfreeze op1 and op2.
    assert!(alice.unfreeze_outpoint(&op1));
    assert!(alice.unfreeze_outpoint(&op2));

    // 3. Coin control spends ONLY chosen op3, skipping already-used odd HD index 1 -> routes change to index 3!
    let chg1_hash = alice.derive_key_at(1).unwrap().addr_hash().unwrap();
    let chg3_hash = alice.derive_key_at(3).unwrap().addr_hash().unwrap();
    let (tx_cc, prev_cc) = alice
        .build_and_sign_tx_coin_control(
            std::slice::from_ref(&u3),
            ADDR_VERSION_SQISIGN_L1,
            bob,
            Some(40_000_000),
            2,
            None,
            |h| *h == chg1_hash, // pretend odd index 1 is already used on-chain
        )
        .unwrap();
    assert_eq!(tx_cc.inputs, vec![op3]);
    assert_eq!(tx_cc.to_bytes().len(), prev_cc.exact_bytes);
    assert_eq!(prev_cc.output_count, 2);
    assert_eq!(prev_cc.fee, prev_cc.exact_bytes as u64 * 2);
    assert_eq!(prev_cc.change_absorbed_as_fee, 0);
    let chg_out = tx_cc
        .outputs
        .iter()
        .find(|o| o.addr_hash != bob)
        .expect("must have change output");
    assert_eq!(
        chg_out.addr_hash, chg3_hash,
        "change must skip used odd index 1 and route to unused odd index 3"
    );
    assert_eq!(chg_out.amount, prev_cc.change_amount);
    chain.add_to_mempool(tx_cc).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();
    // op1 and op2 must remain completely untouched in the UTXO set!
    assert!(chain.utxos().contains_key(&op1));
    assert!(chain.utxos().contains_key(&op2));
    assert!(!chain.utxos().contains_key(&op3));

    // 4. Sub-dust change (< 5,000 grains) is absorbed into fee with 1 output and confirms on-chain.
    // Spend op1 (100,000,000 grains) sending 99,995,000 grains at 1 gr/B:
    // remainder after 2-output fee (~341 gr) is 4,659 < 5,000 -> collapses to 1 output, fee = 5,000!
    let (tx_subdust, prev_subdust) = alice
        .build_and_sign_tx_coin_control(
            std::slice::from_ref(&u1),
            ADDR_VERSION_SQISIGN_L1,
            bob,
            Some(BLOCK_REWARD - DUST_FLOOR),
            1,
            None,
            |_| false,
        )
        .unwrap();
    assert_eq!(tx_subdust.to_bytes().len(), prev_subdust.exact_bytes);
    assert_eq!(prev_subdust.output_count, 1);
    assert_eq!(prev_subdust.change_amount, 0);
    assert_eq!(prev_subdust.fee, DUST_FLOOR);
    assert_eq!(
        prev_subdust.change_absorbed_as_fee,
        DUST_FLOOR - prev_subdust.exact_bytes as u64
    );
    assert_eq!(tx_subdust.outputs.len(), 1);
    assert_eq!(tx_subdust.outputs[0].amount, BLOCK_REWARD - DUST_FLOOR);
    chain.add_to_mempool(tx_subdust).unwrap();
    chain.mine_one_block(burn, &mut pow).unwrap();

    // 5. Send Max (`amount: None`) sweeps op2 + chg3 (2 inputs, 2 distinct signers) into 1 output!
    let chg3_utxos = chain.utxos_for_addresses(&[chg3_hash]);
    assert_eq!(chg3_utxos.len(), 1);
    let sweep_inputs = vec![u2.clone(), chg3_utxos[0].clone()];
    let total_sweep_in = u2.1.output.amount + chg3_utxos[0].1.output.amount;

    let preview_max = alice
        .preview_coin_control_tx(&sweep_inputs, ADDR_VERSION_SQISIGN_L1, bob, None, 1, None)
        .unwrap();
    let (tx_max, built_max) = alice
        .build_and_sign_tx_coin_control(
            &sweep_inputs,
            ADDR_VERSION_SQISIGN_L1,
            bob,
            None,
            1,
            None,
            |_| false,
        )
        .unwrap();
    assert_eq!(preview_max, built_max);
    assert_eq!(tx_max.to_bytes().len(), built_max.exact_bytes);
    assert_eq!(built_max.input_count, 2);
    assert_eq!(built_max.output_count, 1);
    assert_eq!(built_max.change_amount, 0);
    assert_eq!(built_max.change_absorbed_as_fee, 0);
    assert_eq!(tx_max.outputs.len(), 1);
    assert_eq!(
        built_max.fee,
        built_max.exact_bytes as u64 * MIN_RELAY_FEE_PER_BYTE
    );
    assert_eq!(built_max.send_amount, total_sweep_in - built_max.fee);
    assert_eq!(tx_max.outputs[0].amount, built_max.send_amount);

    let (_txid, mempool_fee) = chain.add_to_mempool(tx_max).unwrap();
    assert_eq!(mempool_fee, built_max.fee);
    chain.mine_one_block(burn, &mut pow).unwrap();
    assert!(!chain.utxos().contains_key(&op2));
    assert!(chain.utxos_for_addresses(&[chg3_hash]).is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_end_to_end_byoe_dice_wallet_and_coin_control_send_max() {
    let dir = temp_dir("cli_e2e");
    let wallet_a_path = dir.join("byoe_a.json");
    let wallet_b_path = dir.join("byoe_b.json");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();

    // 1. Pure dice BYOE with < 99 rolls fails cleanly.
    let short_rolls = "654321".repeat(16) + "65"; // 98 rolls
    let bad_cli = run_cli(&[
        "wallet",
        "new",
        "--wallet",
        wallet_a_path.to_str().unwrap(),
        "--entropy-dice",
        &short_rolls,
        "--no-mix-os-rng",
    ]);
    assert!(
        !bad_cli.status.success(),
        "pure dice with 98 rolls must fail"
    );
    assert!(!wallet_a_path.exists());

    // 2. Pure dice BYOE with 99 rolls creates deterministic 24-word wallet.
    let pure_rolls = "654321".repeat(16) + "654"; // 99 rolls
    let out_a = run_cli(&[
        "wallet",
        "new",
        "--wallet",
        wallet_a_path.to_str().unwrap(),
        "--entropy-dice",
        &pure_rolls,
        "--no-mix-os-rng",
    ]);
    assert!(
        out_a.status.success(),
        "CLI wallet new --entropy-dice --no-mix-os-rng failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );

    // Repeating with identical rolls (plus whitespace) yields identical index-0 address.
    let pure_rolls_spaced = "654 321\n".repeat(16) + "6 5 4";
    let out_b = run_cli(&[
        "wallet",
        "new",
        "--wallet",
        wallet_b_path.to_str().unwrap(),
        "--entropy-dice",
        &pure_rolls_spaced,
        "--no-mix-os-rng",
    ]);
    assert!(
        out_b.status.success(),
        "second deterministic CLI wallet new failed: stderr={}",
        String::from_utf8_lossy(&out_b.stderr)
    );

    let w_a = Wallet::load(&wallet_a_path, None).unwrap();
    let w_b = Wallet::load(&wallet_b_path, None).unwrap();
    assert_eq!(w_a.keys[0].address, w_b.keys[0].address);
    let expected_ent = entropy_from_dice_rolls(&pure_rolls, false).unwrap();
    let (w_expected, _) = Wallet::create_from_entropy_32(expected_ent).unwrap();
    assert_eq!(w_a.keys[0].address, w_expected.keys[0].address);

    // 3. Spin up an in-process devnet RPC node and fund the BYOE wallet with 2 mature UTXOs.
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let alice_hash: Hash32 = w_a.keys[0].addr_hash().unwrap();
    let bob_hash: Hash32 = [0x55u8; 32];
    let bob_addr = format_address(ADDR_VERSION_SQISIGN_L1, &bob_hash);
    let burn_hash: Hash32 = [0xeeu8; 32];

    chain.mine_one_block(alice_hash, &mut pow).unwrap(); // 1:0:0
    chain.mine_one_block(alice_hash, &mut pow).unwrap(); // 2:0:0
    chain.mine_one_block(burn_hash, &mut pow).unwrap(); // 3
    chain.mine_one_block(burn_hash, &mut pow).unwrap(); // 4

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, rpc_cookie) =
        start_rpc_with_addr(ctx.clone(), "127.0.0.1:0", &data_dir).expect("start local RPC server");

    // 4. Invoke real CLI `scruple send --fee-rate 1 --send-max --coin 1:0:0`!
    let out_send = run_cli(&[
        "send",
        "--rpc",
        &rpc_addr.to_string(),
        "--cookie",
        &rpc_cookie,
        "--wallet",
        wallet_a_path.to_str().unwrap(),
        "--to",
        &bob_addr,
        "--fee-rate",
        "1",
        "--send-max",
        "--coin",
        "1:0:0",
    ]);
    assert!(
        out_send.status.success(),
        "CLI send --fee-rate 1 --send-max --coin 1:0:0 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out_send.stdout),
        String::from_utf8_lossy(&out_send.stderr)
    );
    let send_stdout = String::from_utf8_lossy(&out_send.stdout);
    assert!(
        send_stdout.contains("1 in / 1 out") && send_stdout.contains("1.00 gr/B"),
        "expected 1 in / 1 out at 1.00 gr/B summary, got:\n{send_stdout}"
    );

    // 5. Confirm block on node and verify ONLY coin 1:0:0 was spent, 2:0:0 untouched, exact 1 gr/B fee!
    let op1 = OutPoint {
        height: 1,
        tx_index: 0,
        out_index: 0,
    };
    let op2 = OutPoint {
        height: 2,
        tx_index: 0,
        out_index: 0,
    };
    {
        let mut c = ctx.chain.lock().unwrap();
        assert_eq!(c.mempool_len(), 1);
        let (blk, _, _) = c.mine_one_block(burn_hash, &mut pow).unwrap();
        assert_eq!(blk.transactions.len(), 2);
        let tx = &blk.transactions[1];
        assert_eq!(
            tx.inputs,
            vec![op1],
            "must spend ONLY explicitly selected --coin 1:0:0"
        );
        assert_eq!(
            tx.outputs.len(),
            1,
            "Send Max must produce exactly 1 output (zero change)"
        );
        let exact_bytes = tx.to_bytes().len() as u64;
        assert_eq!(tx.outputs[0].addr_hash, bob_hash);
        assert_eq!(tx.outputs[0].amount, BLOCK_REWARD - exact_bytes);
        assert_eq!(
            blk.transactions[0].outputs[0].amount,
            BLOCK_REWARD + exact_bytes
        );
        assert!(!c.utxos().contains_key(&op1), "1:0:0 must be spent");
        assert!(
            c.utxos().contains_key(&op2),
            "unselected 2:0:0 must remain unspent"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
