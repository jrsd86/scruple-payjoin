//! Bitcoin-Core-inspired mempool, fee/RBF, eviction, reorg, expiry & transaction-policy
//! integration test suite for Scruple.
//!
//! Tests cover:
//! - `mempool_accept.py` (standard/non-standard tx policy, 0-fee consensus vs relay, dust,
//!   genesis coinbase spend, structural/canonical rejections, witness malleability idempotency)
//! - `mempool_spend_coinbase.py` (exact coinbase maturity boundaries & maturity rollback on
//!   shorter-but-heavier reorgs)
//! - `mempool_limit.py` & `txmempool_tests.cpp` (multi-victim fee-rate eviction ordering,
//!   equal-rate rejection, atomic rollback on insufficient evictable bytes or bad sigs,
//!   `mempool_bytes` / `mempool_spent` / `seen_addresses` consistency)
//! - `feature_rbf.py` (Ownership-Proven FSS-RBF: absolute fee vs fee-rate separation,
//!   multi-conflict replacements, multiset output preservation, v2 multisig shrink proofs,
//!   chained RBF bundles, shrink proof replay rejection, RBF + eviction atomicity, dust)
//! - `mempool_reorg.py` & `mempool_resurrect.py` (conflict purging on reorg, policy filtering
//!   of 0-fee/sub-dust disconnected txs, positional OutPoint collision vs identical-parent
//!   survival, reorg resurrection under `max_mempool_bytes`, no unconfirmed chaining)
//! - `mempool_expiry.py` (partial TTL eviction, input unlock without false DSProof, block-driven
//!   expiry pruning)
//! - `mining_basic.py` (fee-per-byte template ordering vs absolute fee, coinbase fee accounting,
//!   RPC `mempool` / `get_tx` consistency)
//! - 0-conf DSProof & FSS-RBF security regressions (forged single-tx DSProof rejection,
//!   `original_txid` & superseded pre-RBF ancestor guards, reorg-safe positional-OutPoint
//!   DSProof pruning, multi-conflict DSProof recording, forged shrink-proof DSProof recording).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scruple::chain::{now_unix_secs, ChainError, ChainState};
use scruple::crypto::{sign_message, Hash32, PK_LEN, SIG_LEN};
use scruple::p2p::NodeContext;
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, DUST_FLOOR, MAX_BLOCK_SIZE, MAX_TX_IO, MAX_TX_SIZE, MIN_RELAY_FEE_PER_BYTE,
};
use scruple::pow::RandomXEngine;
use scruple::rpc::{call_rpc, start_rpc_with_addr};
use scruple::types::{
    rbf_shrink_sighash, Block, DoubleSpendProof, OutPoint, Output, RbfShrinkProof, Transaction,
    TxAuth, TxBump, Utxo, MAX_RBF_SHRINK_PROOFS,
};
use scruple::wallet::{MultisigDescriptor, PartialTx, Wallet};

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_btc_mempool_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sorted_utxos(chain: &ChainState, addr: Hash32) -> Vec<(OutPoint, Utxo)> {
    let mut u = chain.utxos_for_addresses(&[addr]);
    u.sort_by_key(|(op, _)| *op);
    u
}

/// Sign a canonical v1 single-sig transaction with arbitrary inputs & outputs (allows testing
/// exact fees, zero fees, sub-dust outputs, multi-input signature deduplication, etc.).
fn sign_v1_tx(
    wallet: &Wallet,
    inputs: &[(OutPoint, Utxo)],
    mut outputs: Vec<Output>,
) -> Transaction {
    let mut pairs = inputs.to_vec();
    pairs.sort_by_key(|(op, _)| *op);
    outputs.sort();

    let ops: Vec<OutPoint> = pairs.iter().map(|(op, _)| *op).collect();
    let spent: Vec<Utxo> = pairs.iter().map(|(_, u)| u.clone()).collect();

    let mut tx = Transaction {
        coinbase_height: None,
        inputs: ops,
        outputs,
        auth: Vec::new(),
    };
    let sighash = tx.sighash(&spent);

    // Collect unique signing addresses in strict ascending order (v1 addr_version = 1).
    let mut signers: BTreeMap<Hash32, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    for u in &spent {
        let ah = u.output.addr_hash;
        if signers.contains_key(&ah) {
            continue;
        }
        let rec = wallet
            .keys
            .iter()
            .find(|k| k.addr_hash().ok() == Some(ah))
            .expect("wallet owns input key");
        signers.insert(
            ah,
            (
                rec.pubkey_bytes().unwrap().to_vec(),
                rec.secret_key_bytes().unwrap().to_vec(),
            ),
        );
    }

    tx.auth = signers
        .into_values()
        .map(|(pk_v, sk_v)| {
            let pk: [u8; PK_LEN] = pk_v.try_into().unwrap();
            let sig = sign_message(&sk_v, &sighash).unwrap();
            TxAuth::single_sig(pk, sig)
        })
        .collect();
    tx
}

/// Sign a v1 `RbfShrinkProof` authorizing reduction/removal of an output owned by `addr_hash`.
fn sign_v1_shrink_proof(
    wallet: &Wallet,
    addr_hash: Hash32,
    old_txid: Hash32,
    new_txid: Hash32,
) -> RbfShrinkProof {
    let rec = wallet
        .keys
        .iter()
        .find(|k| k.addr_hash().ok() == Some(addr_hash))
        .expect("wallet owns shrink-output key");
    let pk = rec.pubkey_bytes().unwrap();
    let sk = rec.secret_key_bytes().unwrap();
    let digest = rbf_shrink_sighash(&old_txid, &new_txid);
    let sig = sign_message(&sk, &digest).unwrap();
    RbfShrinkProof {
        old_txid,
        auth: TxAuth::single_sig(pk, sig),
    }
}

/// Build a v1 transaction spending `inputs` paying `recipient` `send_amount` and routing change to
/// `change_addr`, iterating to hit an exact `fee` (or exact `fee_rate` when `fee_override` is None).
fn build_exact_fee_tx(
    wallet: &Wallet,
    inputs: &[(OutPoint, Utxo)],
    recipient: Hash32,
    send_amount: u64,
    change_addr: Hash32,
    fee: u64,
) -> Transaction {
    let total_in: u64 = inputs.iter().map(|(_, u)| u.output.amount).sum();
    let change = total_in
        .checked_sub(send_amount)
        .and_then(|v| v.checked_sub(fee))
        .expect("inputs cover send_amount + fee");
    let mut outputs = vec![Output::new_v1(recipient, send_amount)];
    if change > 0 {
        outputs.push(Output::new_v1(change_addr, change));
    }
    sign_v1_tx(wallet, inputs, outputs)
}

/// Build & solve a custom block on top of `chain`'s current tip with custom `txs` and optional
/// explicit `timestamp`.
fn seal_custom_block(
    chain: &ChainState,
    pow: &mut RandomXEngine,
    txs: Vec<Transaction>,
    timestamp_override: Option<u64>,
) -> Block {
    let (tmpl, seed, _h) = chain.build_block_template([0u8; 32]);
    let mut block = Block {
        header: tmpl.header,
        transactions: txs,
    };
    if let Some(ts) = timestamp_override {
        block.header.timestamp = ts;
    }
    block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
    while !pow.verify_header(seed, &block.header).unwrap() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    block
}

/// Assert internal mempool invariants (`mempool_len`, `mempool_bytes` == exact sum of entry sizes).
fn assert_mempool_invariants(chain: &ChainState) {
    let entries = chain.mempool_entries();
    assert_eq!(chain.mempool_len(), entries.len());
    let expected_bytes: usize = entries.iter().map(|e| e.tx.to_bytes().len()).sum();
    assert_eq!(
        chain.mempool_bytes(),
        expected_bytes,
        "mempool_bytes must exactly match sum of serialized entry sizes"
    );
    for e in &entries {
        assert_eq!(e.size, e.tx.to_bytes().len());
        assert!(chain.mempool_contains(&e.tx.txid()));
    }
}

// ---------------------------------------------------------------------------
// 1. mempool_accept.py: Policy vs Consensus, Non-Standard Rejections, Dedup,
//    and Non-SUF-CMA Witness Malleability Idempotency
// ---------------------------------------------------------------------------

#[test]
fn mempool_accept_zero_fee_policy_vs_consensus_and_structural_rejections() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_h0 = alice.keys[0].addr_hash().unwrap();
    let alice_k2 = alice.try_next_receive_address().unwrap();
    let alice_h2 = alice_k2.addr_hash().unwrap();
    let bob_h = [0x22u8; 32];
    let burn_h = [0xeeu8; 32];

    // Mine 3 blocks to alice_h0, 1 to alice_h2, and 2 burn blocks (maturity = 2).
    for _ in 0..3 {
        chain.mine_one_block(alice_h0, &mut pow).unwrap();
    }
    chain.mine_one_block(alice_h2, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();

    let utxos_h0 = sorted_utxos(&chain, alice_h0);
    let utxos_h2 = sorted_utxos(&chain, alice_h2);
    assert_eq!(utxos_h0.len(), 3);
    assert_eq!(utxos_h2.len(), 1);

    // 1. Spending the unspendable genesis burn coinbase (0:0:0) is rejected.
    let gen_op = OutPoint {
        height: 0,
        tx_index: 0,
        out_index: 0,
    };
    let gen_utxo = Utxo {
        txid: chain.get_block_by_height(0).unwrap().transactions[0].txid(),
        output: Output::new_v1(alice_h0, BLOCK_REWARD),
        is_coinbase: true,
    };
    let spend_gen = build_exact_fee_tx(
        &alice,
        &[(gen_op, gen_utxo)],
        bob_h,
        50_000_000,
        alice_h0,
        10_000,
    );
    assert!(matches!(
        chain.add_to_mempool(spend_gen),
        Err(ChainError::InvalidTx(ref m)) if m.contains("missing or already-spent UTXO")
    ));

    // 2. Coinbase tx directly submitted to mempool is rejected.
    let cb_tx = Transaction::new_coinbase(chain.height() + 1, alice_h0, BLOCK_REWARD);
    assert!(matches!(
        chain.add_to_mempool(cb_tx),
        Err(ChainError::InvalidTx(ref m)) if m.contains("unexpected coinbase")
    ));

    // 3. Structural policy rejections: empty inputs, empty outputs, empty auth, >MAX_TX_IO outputs,
    //    unsorted inputs, duplicate inputs, unsorted outputs, unsupported addr_version,
    //    output sum overflow, insufficient input value, oversized tx (> MAX_TX_SIZE).
    let base_tx = build_exact_fee_tx(
        &alice,
        &[utxos_h0[0].clone()],
        bob_h,
        50_000_000,
        alice_h0,
        5_000,
    );

    let mut no_in = base_tx.clone();
    no_in.inputs.clear();
    assert!(matches!(
        chain.add_to_mempool(no_in),
        Err(ChainError::InvalidTx(_))
    ));

    let mut no_out = base_tx.clone();
    no_out.outputs.clear();
    assert!(matches!(
        chain.add_to_mempool(no_out),
        Err(ChainError::InvalidTx(_))
    ));

    let mut no_auth = base_tx.clone();
    no_auth.auth.clear();
    assert!(matches!(
        chain.add_to_mempool(no_auth),
        Err(ChainError::InvalidTx(_))
    ));

    let mut too_many_outs = base_tx.clone();
    too_many_outs.outputs = (0..=MAX_TX_IO)
        .map(|i| {
            let mut h = [0u8; 32];
            h[0..2].copy_from_slice(&(i as u16).to_be_bytes());
            Output::new_v1(h, DUST_FLOOR)
        })
        .collect();
    assert!(matches!(
        chain.add_to_mempool(too_many_outs),
        Err(ChainError::InvalidTx(ref m)) if m.contains("invalid output count")
    ));

    // Unsorted and duplicate inputs.
    let mut dup_in = base_tx.clone();
    dup_in.inputs.push(utxos_h0[0].0);
    assert!(matches!(
        chain.add_to_mempool(dup_in),
        Err(ChainError::InvalidTx(ref m)) if m.contains("strictly sorted")
    ));

    let mut unsorted_in = sign_v1_tx(
        &alice,
        &[utxos_h0[0].clone(), utxos_h0[1].clone()],
        vec![Output::new_v1(bob_h, 199_990_000)],
    );
    unsorted_in.inputs.swap(0, 1);
    assert!(matches!(
        chain.add_to_mempool(unsorted_in),
        Err(ChainError::InvalidTx(ref m)) if m.contains("strictly sorted")
    ));

    // Unsorted outputs.
    let mut unsorted_out = base_tx.clone();
    unsorted_out.outputs.swap(0, 1);
    assert!(matches!(
        chain.add_to_mempool(unsorted_out),
        Err(ChainError::InvalidTx(ref m)) if m.contains("canonically sorted")
    ));

    // Unsupported addr_version (0 and 3).
    for bad_ver in [0u8, 3u8, 255u8] {
        let mut bad_v = base_tx.clone();
        bad_v.outputs = vec![Output::new(bad_ver, bob_h, 99_990_000)];
        assert!(matches!(
            chain.add_to_mempool(bad_v),
            Err(ChainError::InvalidTx(ref m)) if m.contains("unsupported output address version")
        ));
    }

    // Output sum overflow (u64::MAX + DUST_FLOOR).
    let mut overflow_out = base_tx.clone();
    overflow_out.outputs = vec![
        Output::new_v1([0x10; 32], u64::MAX),
        Output::new_v1([0x20; 32], DUST_FLOOR),
    ];
    assert!(matches!(
        chain.add_to_mempool(overflow_out),
        Err(ChainError::InvalidTx(ref m)) if m.contains("output sum overflow")
    ));

    // Insufficient input value (outputs > inputs).
    let mut over_spend = base_tx.clone();
    over_spend.outputs = vec![Output::new_v1(bob_h, BLOCK_REWARD + 1)];
    assert!(matches!(
        chain.add_to_mempool(over_spend),
        Err(ChainError::InvalidTx(ref m)) if m.contains("insufficient input value")
    ));

    // Multi-output tx where only ONE output is sub-dust (DUST_FLOOR - 1) is rejected by mempool
    // dust policy, while a consensus-invalid 0-grain output reports "below consensus minimum"
    // (never masked as benign dust policy, so P2P still scores misbehavior).
    let zero_out_tx = sign_v1_tx(
        &alice,
        &[utxos_h0[0].clone()],
        vec![
            Output::new_v1(bob_h, 0),
            Output::new_v1(alice_h0, BLOCK_REWARD - 10_000),
        ],
    );
    assert!(matches!(
        chain.add_to_mempool(zero_out_tx),
        Err(ChainError::InvalidTx(ref m)) if m.contains("below consensus minimum")
    ));

    let one_subdust = sign_v1_tx(
        &alice,
        &[utxos_h0[0].clone()],
        vec![
            Output::new_v1(bob_h, 50_000_000),
            Output::new_v1([0x33; 32], DUST_FLOOR - 1),
            Output::new_v1(
                alice_h0,
                BLOCK_REWARD - 50_000_000 - (DUST_FLOOR - 1) - 10_000,
            ),
        ],
    );
    assert!(matches!(
        chain.add_to_mempool(one_subdust),
        Err(ChainError::InvalidTx(ref m)) if m.contains("below dust floor")
    ));

    // Oversized tx (> MAX_TX_SIZE = 100,000 B) rejected before signature checks.
    // 400 unique v1 SingleSig auth entries (400 * 260 = 104,000 B > 100,000 B) with 400 inputs.
    let mut big_tx = Transaction {
        coinbase_height: None,
        inputs: (0..400u32)
            .map(|i| OutPoint {
                height: 1,
                tx_index: 0,
                out_index: i,
            })
            .collect(),
        outputs: vec![Output::new_v1(bob_h, DUST_FLOOR)],
        auth: (0..400u32)
            .map(|i| {
                let mut pk = [0u8; PK_LEN];
                pk[0..4].copy_from_slice(&i.to_be_bytes());
                TxAuth::single_sig(pk, [0u8; SIG_LEN])
            })
            .collect(),
    };
    assert!(big_tx.to_bytes().len() > MAX_TX_SIZE);
    assert!(matches!(
        chain.add_to_mempool(big_tx.clone()),
        Err(ChainError::InvalidTx(ref m)) if m.contains("exceeds max")
    ));
    // Also check extra auth (auth.len() > inputs.len()) fails cleanly.
    big_tx.inputs.truncate(1);
    big_tx.auth.truncate(2);
    assert!(matches!(
        chain.add_to_mempool(big_tx),
        Err(ChainError::InvalidTx(ref m)) if m.contains("invalid auth count")
    ));

    // 4. Signature deduplication: spending 3 UTXOs to the SAME address uses only 1 TxAuth!
    let dedup_tx = sign_v1_tx(
        &alice,
        &utxos_h0,
        vec![Output::new_v1(bob_h, 3 * BLOCK_REWARD - 10_000)],
    );
    assert_eq!(dedup_tx.inputs.len(), 3);
    assert_eq!(dedup_tx.auth.len(), 1);
    // Duplicating that single auth entry must be rejected.
    let mut dup_auth_tx = dedup_tx.clone();
    dup_auth_tx.auth.push(dedup_tx.auth[0].clone());
    assert!(matches!(
        chain.add_to_mempool(dup_auth_tx),
        Err(ChainError::InvalidTx(ref m)) if m.contains("strictly sorted")
    ));

    // 5. Zero-fee transaction: REJECTED by mempool policy (`FeeTooLow`), yet ACCEPTED by block consensus!
    let zero_fee_tx = sign_v1_tx(
        &alice,
        &[utxos_h2[0].clone()],
        vec![Output::new_v1(bob_h, BLOCK_REWARD)], // fee == 0!
    );
    assert!(matches!(
        chain.add_to_mempool(zero_fee_tx.clone()),
        Err(ChainError::FeeTooLow { fee: 0, .. })
    ));
    let zero_fee_blk = seal_custom_block(
        &chain,
        &mut pow,
        vec![
            Transaction::new_coinbase(chain.height() + 1, burn_h, BLOCK_REWARD),
            zero_fee_tx.clone(),
        ],
        None,
    );
    let (_, is_tip) = chain
        .add_block(zero_fee_blk, &mut pow)
        .expect("consensus accepts 0-fee tx in a mined block");
    assert!(is_tip);
    assert_eq!(chain.utxos_for_addresses(&[bob_h]).len(), 1);

    // 6. Re-submitting an already-confirmed transaction to mempool is cleanly rejected.
    assert!(matches!(
        chain.add_to_mempool(zero_fee_tx),
        Err(ChainError::InvalidTx(ref m)) if m.contains("missing or already-spent UTXO")
    ));

    // 7. Non-unconfirmed-chaining architectural invariant: attempting to spend a future/unconfirmed
    //    height OutPoint in mempool is rejected.
    let (dedup_id, _) = chain.add_to_mempool(dedup_tx).unwrap();
    let future_op = OutPoint {
        height: chain.height() + 1,
        tx_index: 1,
        out_index: 0,
    };
    let future_utxo = Utxo {
        txid: dedup_id,
        output: Output::new_v1(alice_h0, 10_000_000),
        is_coinbase: false,
    };
    let unconf_child = sign_v1_tx(
        &alice,
        &[(future_op, future_utxo)],
        vec![Output::new_v1(bob_h, 9_990_000)],
    );
    assert!(matches!(
        chain.add_to_mempool(unconf_child),
        Err(ChainError::InvalidTx(ref m)) if m.contains("missing or already-spent UTXO")
    ));
    assert_mempool_invariants(&chain);
}

#[test]
fn mempool_non_suf_cma_valid_alternate_multisig_witness_is_idempotent() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (w1, _) = Wallet::create_new();
    let (w2, _) = Wallet::create_new();
    let (w3, _) = Wallet::create_new();
    let desc = MultisigDescriptor::new(
        2,
        vec![
            w1.keys[0].pubkey_bytes().unwrap(),
            w2.keys[0].pubkey_bytes().unwrap(),
            w3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_h = desc.addr_hash().unwrap();
    let bob_h = [0x44u8; 32];
    let burn_h = [0xeeu8; 32];

    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_h, &mut pow)
        .unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();

    let vault_utxos = sorted_utxos(&chain, vault_h);
    assert_eq!(vault_utxos.len(), 1);

    // Build two valid 2-of-3 transactions with IDENTICAL txid but DIFFERENT valid witnesses:
    // tx_12 signed by {w1, w2}, tx_23 signed by {w2, w3}.
    let mut p12 = PartialTx::propose(
        desc.clone(),
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        bob_h,
        40_000_000,
        50_000,
    )
    .unwrap();
    p12.sign_with_wallet(&w1).unwrap();
    p12.sign_with_wallet(&w2).unwrap();
    let tx_12 = p12.finalize().unwrap();

    let mut p23 = PartialTx::propose(
        desc,
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        bob_h,
        40_000_000,
        50_000,
    )
    .unwrap();
    p23.sign_with_wallet(&w2).unwrap();
    p23.sign_with_wallet(&w3).unwrap();
    let tx_23 = p23.finalize().unwrap();

    assert_eq!(tx_12.txid(), tx_23.txid());
    assert_ne!(tx_12.wtxid(), tx_23.wtxid());

    let (id1, fee1) = chain.add_to_mempool(tx_12.clone()).unwrap();
    let bytes_after_first = chain.mempool_bytes();

    // Re-submitting with alternate valid witness returns Ok idempotently without changing mempool_bytes.
    let (id2, fee2) = chain.add_to_mempool(tx_23.clone()).unwrap();
    assert_eq!((id1, fee1), (id2, fee2));
    assert_eq!(chain.mempool_len(), 1);
    assert_eq!(chain.mempool_bytes(), bytes_after_first);

    // Same via add_rbf_bump with alternate valid witness: returns Ok with empty replaced_txids.
    let (id3, fee3, replaced) = chain
        .add_rbf_bump(TxBump {
            tx: tx_23.clone(),
            shrink_proofs: Vec::new(),
        })
        .unwrap();
    assert_eq!((id3, fee3), (id1, fee1));
    assert!(replaced.is_empty());

    // Mutating a signature byte on the same txid MUST still be rejected in BOTH add_to_mempool and add_rbf_bump!
    let mut bad_tx = tx_23;
    match &mut bad_tx.auth[0] {
        TxAuth::Multisig { sigs, .. } => sigs[0].1[0] ^= 0x01,
        _ => unreachable!(),
    }
    assert!(matches!(
        chain.add_to_mempool(bad_tx.clone()),
        Err(ChainError::InvalidTx(ref m)) if m.contains("SQIsign")
    ));
    assert!(matches!(
        chain.add_rbf_bump(TxBump {
            tx: bad_tx,
            shrink_proofs: Vec::new()
        }),
        Err(ChainError::InvalidTx(ref m)) if m.contains("SQIsign")
    ));
    assert_mempool_invariants(&chain);
}

// ---------------------------------------------------------------------------
// 2. mempool_spend_coinbase.py: Exact Maturity Boundaries & Shorter-Heavier
//    Reorg Maturity Rollback
// ---------------------------------------------------------------------------

#[test]
fn mempool_spend_coinbase_exact_maturity_and_shorter_heavier_reorg_rollback() {
    // Custom devnet-speed params with coinbase_maturity = 4 and past genesis timestamp so we can
    // deterministically manipulate LWMA timestamps to craft a shorter-but-heavier competing fork!
    let mut params = NetworkParams::for_network(Network::Devnet);
    params.coinbase_maturity = 4;
    let base_ts = now_unix_secs() - 30_000;
    params.genesis_timestamp = base_ts;

    let mut pow = RandomXEngine::new();
    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let bob_h = [0x55u8; 32];
    let miner_a = [0xaa; 32];
    let miner_b = [0xbb; 32];

    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);

    // Shared blocks 1..=4 spaced at target_block_time = 300s; Block 4 pays Alice.
    for h in 1..=4u64 {
        let addr = if h == 4 { alice_h } else { miner_a };
        let blk = seal_custom_block(
            &chain_a,
            &mut pow,
            vec![Transaction::new_coinbase(h, addr, BLOCK_REWARD)],
            Some(base_ts + h * 300),
        );
        chain_a.add_block(blk.clone(), &mut pow).unwrap();
        chain_b.add_block(blk, &mut pow).unwrap();
    }
    let ts4 = chain_a.get_header_by_height(4).unwrap().timestamp;
    let cb4_utxo = sorted_utxos(&chain_a, alice_h);
    assert_eq!(cb4_utxo.len(), 1);
    assert_eq!(cb4_utxo[0].0.height, 4);

    let spend_cb4 = build_exact_fee_tx(&alice, &cb4_utxo, bob_h, 50_000_000, alice_h, 5_000);
    let spend_cb4_id = spend_cb4.txid();

    // Fork A mines 3 SLOW blocks (heights 5A, 6A, 7A, dt = 1800s each) so difficulty eases by 2x
    // per block: work(5A) = 16, work(6A) = 8, work(7A) = 4 -> extra work = 28.
    let mut cur_ts_a = ts4;
    for h in 5..=7u64 {
        // Before block 7A is mined (tip = 4, 5, 6 -> next_height = 5, 6, 7 < 4 + 4 = 8),
        // spending Block 4's coinbase MUST be rejected as immature!
        assert!(
            matches!(
                chain_a.add_to_mempool(spend_cb4.clone()),
                Err(ChainError::InvalidTx(ref m)) if m.contains("immature coinbase")
            ),
            "cb4 must be immature when tip height is {}",
            chain_a.height()
        );
        cur_ts_a += 1800;
        let blk = seal_custom_block(
            &chain_a,
            &mut pow,
            vec![Transaction::new_coinbase(h, miner_a, BLOCK_REWARD)],
            Some(cur_ts_a),
        );
        chain_a.add_block(blk, &mut pow).unwrap();
    }
    assert_eq!(chain_a.height(), 7);

    // At height 7, next_height = 8 == 4 + maturity(4) -> spend_cb4 is NOW MATURE and accepted!
    chain_a
        .add_to_mempool(spend_cb4.clone())
        .expect("cb4 must be spendable in mempool at tip=7 (next_height=8)");
    assert_eq!(chain_a.mempool_len(), 1);

    // Fork B mines 2 FAST blocks (heights 5B, 6B, dt = 1s each) so LWMA tightens difficulty 2x:
    // work(5B) = 16, work(6B) = 32 -> extra work = 48 > 28 (heavier than A's 3 blocks despite height 6 < 7!).
    let b5 = seal_custom_block(
        &chain_b,
        &mut pow,
        vec![Transaction::new_coinbase(5, miner_b, BLOCK_REWARD)],
        Some(ts4 + 1),
    );
    chain_b.add_block(b5.clone(), &mut pow).unwrap();
    let b6 = seal_custom_block(
        &chain_b,
        &mut pow,
        vec![Transaction::new_coinbase(6, miner_b, BLOCK_REWARD)],
        Some(ts4 + 2),
    );
    chain_b.add_block(b6.clone(), &mut pow).unwrap();

    assert!(
        chain_b.tip_entry().cum_work > chain_a.tip_entry().cum_work,
        "shorter 6-block fork B must have strictly more cumulative work than 7-block fork A"
    );
    assert_eq!(chain_b.height(), 6);

    // Connect 5B and 6B onto chain_a -> triggers shorter-but-heavier reorg from height 7 DOWN to height 6!
    chain_a.add_block(b5, &mut pow).unwrap();
    let (new_h, became_tip) = chain_a.add_block(b6, &mut pow).unwrap();
    assert_eq!((new_h, became_tip), (6, true));
    assert_eq!(chain_a.height(), 6);

    // Block 4's coinbase UTXO is STILL in the active UTXO set (identical txid & output),
    // YET it became immature again at tip=6 (next_height=7 < 8)!
    // prune_mempool() MUST have evicted spend_cb4 and freed mempool_bytes/mempool_spent!
    assert!(chain_a.get_utxo(&cb4_utxo[0].0).is_some());
    assert!(
        !chain_a.mempool_contains(&spend_cb4_id),
        "now-immature coinbase spend must be evicted from mempool on shorter-heavier reorg"
    );
    assert_eq!(chain_a.mempool_len(), 0);
    assert_eq!(chain_a.mempool_bytes(), 0);

    // Re-submitting spend_cb4 at height 6 must fail as immature.
    assert!(matches!(
        chain_a.add_to_mempool(spend_cb4.clone()),
        Err(ChainError::InvalidTx(ref m)) if m.contains("immature coinbase")
    ));

    // Mining 1 more block (height 7B) restores maturity -> spend_cb4 is accepted again!
    let b7 = seal_custom_block(
        &chain_a,
        &mut pow,
        vec![Transaction::new_coinbase(7, miner_b, BLOCK_REWARD)],
        Some(ts4 + 302),
    );
    chain_a.add_block(b7, &mut pow).unwrap();
    chain_a
        .add_to_mempool(spend_cb4)
        .expect("cb4 must be mature again once tip reaches height 7");
    assert_mempool_invariants(&chain_a);
}

// ---------------------------------------------------------------------------
// 3. mempool_limit.py & txmempool_tests.cpp: Eviction Ordering, Equal-Rate,
//    Multi-Victim, Atomic Failure & seen_addresses Consistency
// ---------------------------------------------------------------------------

#[test]
fn mempool_limit_multi_victim_eviction_atomicity_and_seen_addresses() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let burn_h = [0xeeu8; 32];

    // Mine 8 mature coinbases to Alice.
    for _ in 0..8 {
        chain.mine_one_block(alice_h, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();

    let utxos = sorted_utxos(&chain, alice_h);
    assert_eq!(utxos.len(), 8);

    // Create 3 small 1-in/2-out txs with distinct fee rates:
    // tx0: 2 gr/B, tx1: 4 gr/B, tx2: 20 gr/B (each to a unique unseen recipient address).
    let recip0 = [0xa0u8; 32];
    let recip1 = [0xa1u8; 32];
    let recip2 = [0xa2u8; 32];
    let tx0 = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        recip0,
        10_000_000,
        alice_h,
        800,
    );
    let tx1 = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        recip1,
        10_000_000,
        alice_h,
        1_600,
    );
    let tx2 = build_exact_fee_tx(
        &alice,
        &[utxos[2].clone()],
        recip2,
        10_000_000,
        alice_h,
        8_000,
    );
    let s0 = tx0.to_bytes().len();
    let s1 = tx1.to_bytes().len();
    let s2 = tx2.to_bytes().len();
    assert_eq!(s0, s1);
    assert_eq!(s1, s2);

    let (id0, _) = chain.add_to_mempool(tx0).unwrap();
    let (id1, _) = chain.add_to_mempool(tx1).unwrap();
    let (id2, _) = chain.add_to_mempool(tx2).unwrap();

    // Unconfirmed mempool recipients appear in seen_addresses.
    let seen = chain.seen_addresses(&[recip0, recip1, recip2]);
    assert_eq!(seen.len(), 3);

    // Cap mempool to hold exactly these 3 txs (no spare room).
    let cap = s0 + s1 + s2;
    chain.set_max_mempool_bytes(cap);

    // 1. Exact equal fee-rate as lowest entry (tx0: 800 grains / s0 bytes) MUST NOT evict tx0!
    let tx_eq = build_exact_fee_tx(
        &alice,
        &[utxos[3].clone()],
        [0xa3; 32],
        10_000_000,
        alice_h,
        800,
    );
    assert_eq!(tx_eq.to_bytes().len(), s0);
    assert!(matches!(
        chain.add_to_mempool(tx_eq),
        Err(ChainError::MempoolFull)
    ));
    assert!(chain.mempool_contains(&id0));

    // 2. Single tx larger than max_mempool_bytes is rejected immediately.
    let mut huge_outs: Vec<Output> = (0..35u8)
        .map(|i| Output::new_v1([i + 1; 32], 100_000))
        .collect();
    huge_outs.push(Output::new_v1(
        alice_h,
        BLOCK_REWARD - 35 * 100_000 - 500_000,
    ));
    let tx_too_big = sign_v1_tx(&alice, &[utxos[3].clone()], huge_outs);
    assert!(tx_too_big.to_bytes().len() > cap);
    assert!(matches!(
        chain.add_to_mempool(tx_too_big),
        Err(ChainError::MempoolFull)
    ));
    assert_eq!(chain.mempool_len(), 3);

    // 3. Atomic failure when evicting ALL strictly-lower-feerate entries STILL cannot free enough
    //    space: build a ~650 B tx (requires freeing 2 small txs) with rate 3 gr/B (only beats tx0,
    //    cannot beat tx1 at 4 gr/B or tx2 at 20 gr/B). MUST reject WITHOUT evicting tx0!
    let mut med_outs: Vec<Output> = (0..10u8)
        .map(|i| Output::new_v1([0xb0 + i; 32], 100_000))
        .collect();
    med_outs.push(Output::new_v1(alice_h, BLOCK_REWARD - 10 * 100_000 - 2_200));
    let tx_need2_lowrate = sign_v1_tx(&alice, &[utxos[3].clone()], med_outs);
    let sz_need2 = tx_need2_lowrate.to_bytes().len();
    assert!(sz_need2 > s0 && sz_need2 <= s0 + s1);
    // Verify rate is strictly between tx0 (800/s0) and tx1 (1600/s1).
    assert!((800u128) * (sz_need2 as u128) < (2_200u128) * (s0 as u128));
    assert!((2_200u128) * (s1 as u128) < (1_600u128) * (sz_need2 as u128));
    assert!(matches!(
        chain.add_to_mempool(tx_need2_lowrate),
        Err(ChainError::MempoolFull)
    ));
    assert!(
        chain.mempool_contains(&id0),
        "tx0 must NOT be evicted on atomic failure"
    );
    assert!(chain.mempool_contains(&id1));
    assert!(chain.mempool_contains(&id2));

    // 4. Invalid signature with HUGE fee rate (beats all 3!) MUST NOT evict any honest entry!
    let mut bad_sig_high = build_exact_fee_tx(
        &alice,
        &[utxos[3].clone()],
        [0xa4; 32],
        10_000_000,
        alice_h,
        1_000_000,
    );
    match &mut bad_sig_high.auth[0] {
        TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
        _ => unreachable!(),
    }
    assert!(matches!(
        chain.add_to_mempool(bad_sig_high),
        Err(ChainError::InvalidTx(ref m)) if m.contains("SQIsign")
    ));
    assert_eq!(chain.mempool_len(), 3);
    assert!(chain.mempool_contains(&id0));
    assert!(chain.mempool_contains(&id1));
    assert!(chain.mempool_contains(&id2));

    // 5. Valid multi-victim eviction: a ~650 B tx paying 10 gr/B beats tx0 (2 gr/B) and tx1 (4 gr/B)
    //    but NOT tx2 (20 gr/B). It MUST evict BOTH tx0 and tx1, keep tx2, update mempool_bytes,
    //    release utxos[0] & utxos[1] from mempool_spent, and drop recip0/recip1 from seen_addresses!
    let mut big_high_outs: Vec<Output> = (0..10u8)
        .map(|i| Output::new_v1([0xc0 + i; 32], 100_000))
        .collect();
    big_high_outs.push(Output::new_v1(alice_h, BLOCK_REWARD - 10 * 100_000 - 7_000));
    let tx_multi_evict = sign_v1_tx(&alice, &[utxos[3].clone()], big_high_outs);
    let sz_multi = tx_multi_evict.to_bytes().len();
    assert!(sz_multi > s0 && sz_multi <= s0 + s1);

    let (id_multi, _) = chain.add_to_mempool(tx_multi_evict).unwrap();
    assert!(!chain.mempool_contains(&id0));
    assert!(!chain.mempool_contains(&id1));
    assert!(chain.mempool_contains(&id2));
    assert!(chain.mempool_contains(&id_multi));
    assert_eq!(chain.mempool_bytes(), s2 + sz_multi);
    assert_mempool_invariants(&chain);

    // recip0 and recip1 are no longer in seen_addresses; recip2 still is.
    assert_eq!(
        chain.seen_addresses(&[recip0, recip1, recip2]),
        vec![recip2]
    );

    // utxos[0] and utxos[1] were freed from mempool_spent: can now spend utxos[0] at a higher rate!
    chain.set_max_mempool_bytes(10_000);
    let re_spend0 = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        [0xd0; 32],
        10_000_000,
        alice_h,
        5_000,
    );
    let re_spend1 = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        [0xd1; 32],
        10_000_000,
        alice_h,
        5_000,
    );
    chain.add_to_mempool(re_spend0).unwrap();
    chain.add_to_mempool(re_spend1).unwrap();
    assert_mempool_invariants(&chain);
}

// ---------------------------------------------------------------------------
// 4. feature_rbf.py: Fee-Rate vs Absolute Fee Boundaries, Multi-Conflict RBF,
//    Multiset Output Preservation, v2 Multisig Shrink Proofs, Chained RBF &
//    RBF Eviction/Atomicity
// ---------------------------------------------------------------------------

#[test]
fn feature_rbf_fee_rate_vs_absolute_fee_exact_boundaries() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_h0 = alice.keys[0].addr_hash().unwrap();
    let alice_chg = alice
        .try_next_change_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let merchant_h = [0x61u8; 32];
    let burn_h = [0xeeu8; 32];

    chain.mine_one_block(alice_h0, &mut pow).unwrap();
    chain.mine_one_block(alice_h0, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h0);
    assert_eq!(utxos.len(), 2);

    // Case A: SMALLER replacement (dropping change output) — tests absolute-fee rule
    // `new_fee >= old_fee + new_size * MIN_RELAY_FEE_PER_BYTE` even when fee-rate rule already passes!
    // orig_tx: 2 outputs (~377 B), fee = 10,000 (~26.5 gr/B), change = 10,000 grains (small enough to absorb).
    let old_fee_a = 10_000u64;
    let send_a = BLOCK_REWARD - old_fee_a - 10_000;
    let orig_a = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        merchant_h,
        send_a,
        alice_chg,
        old_fee_a,
    );
    let orig_a_id = orig_a.txid();
    let orig_a_size = orig_a.to_bytes().len();
    chain.add_to_mempool(orig_a.clone()).unwrap();

    // Build a 3-output orig where we drop 1 of 2 alice_chg outputs so new_size < orig_3out_size
    // AND we still have a second change output to dial the exact fee down to the grain!
    let mut chain_a = ChainState::new_in_memory(params);
    for h in 1..=4 {
        chain_a
            .add_block(chain.get_block_by_height(h).unwrap(), &mut pow)
            .unwrap();
    }
    let alice_chg2 = alice
        .try_next_change_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let orig_3out = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![
            Output::new_v1(merchant_h, 50_000_000),
            Output::new_v1(alice_chg, 20_000_000),
            Output::new_v1(alice_chg2, BLOCK_REWARD - 70_000_000 - 10_000),
        ],
    );
    let orig_3out_id = orig_3out.txid();
    let orig_3out_size = orig_3out.to_bytes().len();
    chain_a.add_to_mempool(orig_3out).unwrap();

    // Replacement drops alice_chg2 (2 outputs -> strictly smaller than 3-output orig!).
    let probe_smaller = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![
            Output::new_v1(merchant_h, 50_000_000),
            Output::new_v1(alice_chg, BLOCK_REWARD - 50_000_000 - 10_500),
        ],
    );
    let smaller_size = probe_smaller.to_bytes().len();
    assert!(smaller_size < orig_3out_size);
    let req_abs_fee = 10_000 + (smaller_size as u64) * MIN_RELAY_FEE_PER_BYTE;

    // 1 grain below req_abs_fee (rate already beats old_rate + 1 gr/B because smaller_size < orig_3out_size!):
    let under_abs_fee = req_abs_fee - 1;
    // Verify rate rule ALREADY passes at under_abs_fee:
    assert!(
        (under_abs_fee as u128) * (orig_3out_size as u128)
            >= (10_000u128) * (smaller_size as u128)
                + (MIN_RELAY_FEE_PER_BYTE as u128)
                    * (smaller_size as u128)
                    * (orig_3out_size as u128)
    );
    let tx_under_abs = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![
            Output::new_v1(merchant_h, 50_000_000),
            Output::new_v1(alice_chg, BLOCK_REWARD - 50_000_000 - under_abs_fee),
        ],
    );
    assert_eq!(tx_under_abs.to_bytes().len(), smaller_size);
    let bump_under_abs = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, alice_chg, orig_3out_id, tx_under_abs.txid()),
            sign_v1_shrink_proof(&alice, alice_chg2, orig_3out_id, tx_under_abs.txid()),
        ],
        tx: tx_under_abs,
    };
    assert!(matches!(
        chain_a.add_rbf_bump(bump_under_abs),
        Err(ChainError::FeeTooLow { fee, min_fee, .. }) if fee == under_abs_fee && min_fee == req_abs_fee
    ));

    // Exact req_abs_fee succeeds!
    let tx_exact_abs = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![
            Output::new_v1(merchant_h, 50_000_000),
            Output::new_v1(alice_chg, BLOCK_REWARD - 50_000_000 - req_abs_fee),
        ],
    );
    assert_eq!(tx_exact_abs.to_bytes().len(), smaller_size);
    let bump_exact_abs = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, alice_chg, orig_3out_id, tx_exact_abs.txid()),
            sign_v1_shrink_proof(&alice, alice_chg2, orig_3out_id, tx_exact_abs.txid()),
        ],
        tx: tx_exact_abs.clone(),
    };
    let (new_id, new_fee, replaced) = chain_a.add_rbf_bump(bump_exact_abs).unwrap();
    assert_eq!(new_id, tx_exact_abs.txid());
    assert_eq!(new_fee, req_abs_fee);
    assert_eq!(replaced, vec![orig_3out_id]);
    assert_mempool_invariants(&chain_a);

    // Case B: LARGER replacement (extra input + extra outputs) — tests fee-rate rule
    // `new_fee * old_size >= old_fee * new_size + MIN_RELAY_FEE_PER_BYTE * new_size * old_size`
    // even when absolute fee rule already passes!
    let extra_out_addrs: Vec<Hash32> = (1..=6u8).map(|i| [0x70 + i; 32]).collect();
    let make_larger_2in = |fee: u64| {
        let mut outs = vec![
            Output::new_v1(merchant_h, send_a),
            Output::new_v1(alice_chg, 2 * BLOCK_REWARD - send_a - 6 * DUST_FLOOR - fee),
        ];
        for &a in &extra_out_addrs {
            outs.push(Output::new_v1(a, DUST_FLOOR));
        }
        sign_v1_tx(&alice, &[utxos[0].clone(), utxos[1].clone()], outs)
    };
    let probe_larger = make_larger_2in(20_000);
    let larger_size = probe_larger.to_bytes().len();
    assert!(larger_size > orig_a_size);

    let min_fee_by_rate = ((old_fee_a as u128) * (larger_size as u128)
        + (MIN_RELAY_FEE_PER_BYTE as u128) * (larger_size as u128) * (orig_a_size as u128))
        .div_ceil(orig_a_size as u128) as u64;
    let min_fee_by_abs = old_fee_a + (larger_size as u64) * MIN_RELAY_FEE_PER_BYTE;
    assert!(
        min_fee_by_rate > min_fee_by_abs,
        "larger tx must be rate-constrained rather than abs-constrained"
    );

    // 1 grain below min_fee_by_rate (already beats abs fee by thousands of grains!) MUST FAIL!
    let tx_under_rate = make_larger_2in(min_fee_by_rate - 1);
    assert_eq!(tx_under_rate.to_bytes().len(), larger_size);
    let bump_under_rate = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(
            &alice,
            alice_chg,
            orig_a_id,
            tx_under_rate.txid(),
        )],
        tx: tx_under_rate,
    };
    assert!(matches!(
        chain.add_rbf_bump(bump_under_rate),
        Err(ChainError::InvalidTx(ref m)) if m.contains("RBF bump fee rate too low")
    ));

    // Exact min_fee_by_rate succeeds!
    let tx_exact_rate = make_larger_2in(min_fee_by_rate);
    assert_eq!(tx_exact_rate.to_bytes().len(), larger_size);
    let bump_exact_rate = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(
            &alice,
            alice_chg,
            orig_a_id,
            tx_exact_rate.txid(),
        )],
        tx: tx_exact_rate.clone(),
    };
    let (id_b, fee_b, repl_b) = chain.add_rbf_bump(bump_exact_rate).unwrap();
    assert_eq!(id_b, tx_exact_rate.txid());
    assert_eq!(fee_b, min_fee_by_rate);
    assert_eq!(repl_b, vec![orig_a_id]);
    assert_mempool_invariants(&chain);
}

#[test]
fn feature_rbf_multi_conflict_multiset_preservation_and_released_inputs() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let chg1 = alice
        .try_next_change_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let chg2 = alice
        .try_next_change_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let merchant_h = [0x81u8; 32];
    let burn_h = [0xeeu8; 32];

    for _ in 0..4 {
        chain.mine_one_block(alice_h, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);
    assert_eq!(utxos.len(), 4);

    // T_1 spends [utxos[0], utxos[2]] at low rate (2 gr/B), paying merchant 10_000_000 + chg1.
    // (utxos[2] will NOT be spent by the replacement, verifying released inputs!)
    let t1 = sign_v1_tx(
        &alice,
        &[utxos[0].clone(), utxos[2].clone()],
        vec![
            Output::new_v1(merchant_h, 10_000_000),
            Output::new_v1(chg1, 2 * BLOCK_REWARD - 10_000_000 - 1_000),
        ],
    );
    let t1_id = t1.txid();

    // T_2 spends [utxos[1]] at HIGH rate (~20 gr/B, fee = 8,000), ALSO paying merchant 10_000_000
    // (identical output to T_1's merchant output!) + chg2.
    let t2 = sign_v1_tx(
        &alice,
        &[utxos[1].clone()],
        vec![
            Output::new_v1(merchant_h, 10_000_000),
            Output::new_v1(chg2, BLOCK_REWARD - 10_000_000 - 8_000),
        ],
    );
    let t2_id = t2.txid();
    let t2_size = t2.to_bytes().len();

    chain.add_to_mempool(t1).unwrap();
    chain.add_to_mempool(t2).unwrap();
    assert_eq!(chain.mempool_len(), 2);

    // 1. Multiset attack: replacement spends [utxos[0], utxos[1]] (conflicts with BOTH T_1 and T_2)
    //    at a high fee (50,000), with valid shrink proofs for chg1 & chg2, BUT includes ONLY ONE
    //    (merchant_h, 10_000_000) output instead of TWO! MUST BE REJECTED!
    let collapse_tx = sign_v1_tx(
        &alice,
        &[utxos[0].clone(), utxos[1].clone()],
        vec![
            Output::new_v1(merchant_h, 10_000_000),
            Output::new_v1(chg1, 2 * BLOCK_REWARD - 10_000_000 - 50_000),
        ],
    );
    let collapse_bump = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, chg1, t1_id, collapse_tx.txid()),
            sign_v1_shrink_proof(&alice, chg2, t2_id, collapse_tx.txid()),
        ],
        tx: collapse_tx,
    };
    assert!(matches!(
        chain.add_rbf_bump(collapse_bump),
        Err(ChainError::InvalidTx(ref m)) if m.contains("without valid owner shrink proof")
    ));
    // Clear the DSProof generated by that attack probe so subsequent assertions are clean.
    let _ = chain.take_pending_dsproofs();

    // 2. Fee-rate across multiple conflicts must beat MAX(rate(T_1), rate(T_2)) + 1, not average!
    //    Combined average rate of T_1+T_2 is ~9000/750 = 12 gr/B, while T_2 alone is ~8000/377 = 21.2 gr/B.
    //    Offer 15 gr/B (~6,500 fee? No, beat sum_old_fees=9000 + size -> e.g. 9,500 grains on ~410 B = 23.1 gr/B;
    //    let's add a few change outputs to make size ~550 B so 9,600 grains beats sum_old_fees + size
    //    AND beats average rate (12+1=13 gr/B), yet is ~17.5 gr/B < T_2's ~21.2 gr/B!).
    let mid_rate_tx = sign_v1_tx(
        &alice,
        &[utxos[0].clone(), utxos[1].clone()],
        vec![
            Output::new_v1(merchant_h, 10_000_000),
            Output::new_v1(merchant_h, 10_000_000),
            Output::new_v1(chg1, 50_000_000),
            Output::new_v1(chg2, 50_000_000),
            Output::new_v1([0x91; 32], 10_000_000),
            Output::new_v1([0x92; 32], 10_000_000),
            Output::new_v1([0x93; 32], 2 * BLOCK_REWARD - 140_000_000 - 10_000),
        ],
    );
    let mid_size = mid_rate_tx.to_bytes().len();
    assert!(10_000u64 >= 9_000 + mid_size as u64);
    assert!(
        (10_000u128) * (t2_size as u128)
            < (8_000u128) * (mid_size as u128) + (mid_size as u128) * (t2_size as u128)
    );
    let mid_bump = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, chg1, t1_id, mid_rate_tx.txid()),
            sign_v1_shrink_proof(&alice, chg2, t2_id, mid_rate_tx.txid()),
        ],
        tx: mid_rate_tx,
    };
    assert!(matches!(
        chain.add_rbf_bump(mid_bump),
        Err(ChainError::InvalidTx(ref m)) if m.contains("RBF bump fee rate too low")
    ));

    // 3. Valid multi-conflict replacement preserving BOTH (merchant_h, 10_000_000) outputs,
    //    paying 50,000 grains, with shrink proofs for both T_1(chg1) and T_2(chg2),
    //    and NOT spending utxos[2] (which T_1 had spent!).
    let ok_tx = sign_v1_tx(
        &alice,
        &[utxos[0].clone(), utxos[1].clone()],
        vec![
            Output::new_v1(merchant_h, 10_000_000),
            Output::new_v1(merchant_h, 10_000_000),
            Output::new_v1(chg1, 2 * BLOCK_REWARD - 20_000_000 - 50_000),
        ],
    );
    let ok_id = ok_tx.txid();
    let ok_bump = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, chg1, t1_id, ok_id),
            sign_v1_shrink_proof(&alice, chg2, t2_id, ok_id),
        ],
        tx: ok_tx,
    };
    let (res_id, res_fee, replaced) = chain.add_rbf_bump(ok_bump).unwrap();
    assert_eq!(res_id, ok_id);
    assert_eq!(res_fee, 50_000);
    let replaced_set: HashSet<Hash32> = replaced.into_iter().collect();
    assert_eq!(replaced_set, HashSet::from([t1_id, t2_id]));
    assert!(!chain.mempool_contains(&t1_id));
    assert!(!chain.mempool_contains(&t2_id));
    assert!(chain.mempool_contains(&ok_id));
    assert_mempool_invariants(&chain);

    // utxos[2] (previously locked by T_1) MUST now be unlocked and spendable in mempool!
    let spend_freed = build_exact_fee_tx(
        &alice,
        &[utxos[2].clone()],
        [0x99; 32],
        50_000_000,
        chg1,
        5_000,
    );
    chain
        .add_to_mempool(spend_freed)
        .expect("utxos[2] from replaced T_1 must be released from mempool_spent");
    assert_mempool_invariants(&chain);
}

#[test]
fn feature_rbf_multisig_shrink_proof_chained_bundle_replay_and_dust() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (w1, _) = Wallet::create_new();
    let (w2, _) = Wallet::create_new();
    let (w3, _) = Wallet::create_new();
    let desc = MultisigDescriptor::new(
        2,
        vec![
            w1.keys[0].pubkey_bytes().unwrap(),
            w2.keys[0].pubkey_bytes().unwrap(),
            w3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_h = desc.addr_hash().unwrap();
    let (mut alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let alice_chg = alice
        .try_next_change_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let merchant_h = [0x42u8; 32];
    let burn_h = [0xeeu8; 32];

    for h in 1..=4 {
        let addr = match h {
            1 => alice_h,
            2 => alice_h,
            _ => burn_h,
        };
        let (blk, _, _) = chain_a.mine_one_block(addr, &mut pow).unwrap();
        chain_b.add_block(blk, &mut pow).unwrap();
    }
    let utxos = sorted_utxos(&chain_a, alice_h);

    // 1. v2 Multisig shrink-proof RBF: orig tx sends 40M to merchant and 59.99M change to v2 vault!
    let ms_orig = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![
            Output::new_v1(merchant_h, 40_000_000),
            Output::new_v2(vault_h, BLOCK_REWARD - 40_000_000 - 1_000),
        ],
    );
    let ms_orig_id = ms_orig.txid();
    chain_a.add_to_mempool(ms_orig).unwrap();

    // Replacement shrinks the v2 vault output by 10,000 grains to bump fee to 11,000.
    let ms_bumped = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![
            Output::new_v1(merchant_h, 40_000_000),
            Output::new_v2(vault_h, BLOCK_REWARD - 40_000_000 - 11_000),
        ],
    );
    let ms_bumped_id = ms_bumped.txid();
    let shrink_digest = rbf_shrink_sighash(&ms_orig_id, &ms_bumped_id);

    // Build canonical 2-of-3 TxAuth::Multisig shrink proof signed by cosigners 0 and 2.
    let ordered_wallets = [&w1, &w2, &w3];
    let mut idx_for_pk = Vec::new();
    for pk in &desc.pubkeys {
        let w = ordered_wallets
            .iter()
            .find(|w| &w.keys[0].pubkey_bytes().unwrap() == pk)
            .unwrap();
        idx_for_pk.push(*w);
    }
    let sig0 = sign_message(
        &idx_for_pk[0].keys[0].secret_key_bytes().unwrap(),
        &shrink_digest,
    )
    .unwrap();
    let sig2 = sign_message(
        &idx_for_pk[2].keys[0].secret_key_bytes().unwrap(),
        &shrink_digest,
    )
    .unwrap();

    // 1a. Under-threshold (1-of-3) multisig shrink proof MUST be rejected!
    let bad_ms_proof = RbfShrinkProof {
        old_txid: ms_orig_id,
        auth: TxAuth::multisig(2, desc.pubkeys.clone(), vec![(0, sig0)]),
    };
    assert!(matches!(
        chain_a.add_rbf_bump(TxBump {
            tx: ms_bumped.clone(),
            shrink_proofs: vec![bad_ms_proof],
        }),
        Err(ChainError::InvalidTx(_))
    ));

    // 1b. Valid 2-of-3 multisig shrink proof SUCCEEDS!
    let good_ms_proof = RbfShrinkProof {
        old_txid: ms_orig_id,
        auth: TxAuth::multisig(2, desc.pubkeys.clone(), vec![(0, sig0), (2, sig2)]),
    };
    let (id_ms, fee_ms, repl_ms) = chain_a
        .add_rbf_bump(TxBump {
            tx: ms_bumped.clone(),
            shrink_proofs: vec![good_ms_proof.clone()],
        })
        .expect("valid v2 multisig shrink proof must replace mempool tx");
    assert_eq!(
        (id_ms, fee_ms, repl_ms),
        (ms_bumped_id, 11_000, vec![ms_orig_id])
    );

    // 1c. Replay of good_ms_proof on a DIFFERENT replacement tx (ms_evil) fails SQIsign verification!
    let ms_evil = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![
            Output::new_v1(merchant_h, 40_000_000),
            Output::new_v2(vault_h, BLOCK_REWARD - 40_000_000 - 30_000),
        ],
    );
    let replay_proof = RbfShrinkProof {
        old_txid: ms_bumped_id, // even rewriting old_txid can't forge sig over (ms_bumped_id, ms_evil.txid())
        auth: good_ms_proof.auth,
    };
    assert!(matches!(
        chain_a.add_rbf_bump(TxBump {
            tx: ms_evil,
            shrink_proofs: vec![replay_proof],
        }),
        Err(ChainError::InvalidTx(ref m)) if m.contains("SQIsign")
    ));

    // 2. Chained RBF (T_1 -> T_2 -> T_3) with multi-old_txid shrink proof bundle:
    //    Node A sees T_1 -> T_2 -> T_3; Node B ONLY saw T_1 (missed T_2), then receives T_3!
    //    Because T_3 carries shrink proofs for BOTH T_1 and T_2, BOTH nodes accept T_3!
    let t1 = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        merchant_h,
        40_000_000,
        alice_chg,
        1_000,
    );
    let t1_id = t1.txid();
    chain_a.add_to_mempool(t1.clone()).unwrap();
    chain_b.add_to_mempool(t1).unwrap();

    let t2 = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        merchant_h,
        40_000_000,
        alice_chg,
        5_000,
    );
    let t2_id = t2.txid();
    let bump2 = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(&alice, alice_chg, t1_id, t2_id)],
        tx: t2,
    };
    chain_a.add_rbf_bump(bump2).unwrap();
    assert!(chain_a.mempool_contains(&t2_id));
    assert!(chain_b.mempool_contains(&t1_id)); // Node B missed T_2!

    let t3 = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        merchant_h,
        40_000_000,
        alice_chg,
        15_000,
    );
    let t3_id = t3.txid();
    let bump3_dual = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, alice_chg, t1_id, t3_id),
            sign_v1_shrink_proof(&alice, alice_chg, t2_id, t3_id),
        ],
        tx: t3.clone(),
    };
    let (_, _, repl_a) = chain_a.add_rbf_bump(bump3_dual.clone()).unwrap();
    let (_, _, repl_b) = chain_b.add_rbf_bump(bump3_dual).unwrap();
    assert_eq!(repl_a, vec![t2_id]);
    assert_eq!(repl_b, vec![t1_id]);
    assert!(chain_a.mempool_contains(&t3_id));
    assert!(chain_b.mempool_contains(&t3_id));

    // 3. Exceeding MAX_RBF_SHRINK_PROOFS (5 proofs) rejected in add_rbf_bump and wire decode!
    let dummy_proof = sign_v1_shrink_proof(&alice, alice_chg, t3_id, t3_id);
    let over_proofs_bump = TxBump {
        tx: t3.clone(),
        shrink_proofs: vec![dummy_proof; MAX_RBF_SHRINK_PROOFS + 1],
    };
    assert!(TxBump::from_bytes(&over_proofs_bump.to_bytes()).is_err());
    assert!(matches!(
        chain_a.add_rbf_bump(over_proofs_bump),
        Err(ChainError::InvalidTx(ref m)) if m.contains("too many RBF shrink proofs")
    ));

    // 4. RBF dust policy: shrinking change below DUST_FLOOR (4,999 grains) is rejected even with valid shrink proof!
    let subdust_tx = sign_v1_tx(
        &alice,
        &[utxos[1].clone()],
        vec![
            Output::new_v1(merchant_h, 40_000_000),
            Output::new_v1(alice_chg, DUST_FLOOR - 1),
        ],
    );
    let subdust_bump = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(
            &alice,
            alice_chg,
            t3_id,
            subdust_tx.txid(),
        )],
        tx: subdust_tx,
    };
    assert!(matches!(
        chain_a.add_rbf_bump(subdust_bump),
        Err(ChainError::InvalidTx(ref m)) if m.contains("below dust floor")
    ));
    // Consensus-invalid 0-grain output in RBF bump must report "below consensus minimum", not dust policy!
    let zero_rbf_tx = sign_v1_tx(
        &alice,
        &[utxos[1].clone()],
        vec![
            Output::new_v1(merchant_h, 40_000_000),
            Output::new_v1(alice_chg, 0),
        ],
    );
    let zero_rbf_bump = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(
            &alice,
            alice_chg,
            t3_id,
            zero_rbf_tx.txid(),
        )],
        tx: zero_rbf_tx,
    };
    assert!(matches!(
        chain_a.add_rbf_bump(zero_rbf_bump),
        Err(ChainError::InvalidTx(ref m)) if m.contains("below consensus minimum")
    ));
    assert!(chain_a.mempool_contains(&t3_id));
    assert_mempool_invariants(&chain_a);
}

#[test]
fn feature_rbf_eviction_and_atomic_rollback_on_full_mempool_or_bad_sig() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let alice_chg = alice
        .try_next_change_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let merchant_h = [0x51u8; 32];
    let burn_h = [0xeeu8; 32];

    for _ in 0..4 {
        chain.mine_one_block(alice_h, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);

    // Fill mempool with 3 txs:
    // t_target: 2 gr/B (fee 800)
    // t_mid:    6 gr/B (fee 2,400)
    // t_high:  30 gr/B (fee 12,000)
    let t_target = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        merchant_h,
        40_000_000,
        alice_chg,
        800,
    );
    let t_mid = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        [0x52; 32],
        40_000_000,
        alice_chg,
        2_400,
    );
    let t_high = build_exact_fee_tx(
        &alice,
        &[utxos[2].clone()],
        [0x53; 32],
        40_000_000,
        alice_chg,
        12_000,
    );
    let sz_t = t_target.to_bytes().len();
    let sz_m = t_mid.to_bytes().len();
    let sz_h = t_high.to_bytes().len();
    let target_id = t_target.txid();
    let mid_id = t_mid.txid();
    let high_id = t_high.txid();

    chain.add_to_mempool(t_target).unwrap();
    chain.add_to_mempool(t_mid).unwrap();
    chain.add_to_mempool(t_high).unwrap();

    // Set cap tightly to current mempool size + 20 B so a larger replacement MUST evict a neighbor.
    chain.set_max_mempool_bytes(sz_t + sz_m + sz_h + 20);

    // 1. Replacement larger than t_target (extra outputs, ~510 B) at 4 gr/B (~2,100 fee):
    //    Beats t_target (2 gr/B) by >1 gr/B, but is LOWER than both t_mid (6 gr/B) and t_high (30 gr/B)!
    //    MUST fail with MempoolFull leaving ALL 3 entries untouched!
    let make_big_bump = |fee: u64| {
        let mut outs = vec![
            Output::new_v1(merchant_h, 40_000_000),
            Output::new_v1(alice_chg, BLOCK_REWARD - 40_000_000 - 4 * DUST_FLOOR - fee),
        ];
        for i in 0..4u8 {
            outs.push(Output::new_v1([0xd0 + i; 32], DUST_FLOOR));
        }
        sign_v1_tx(&alice, &[utxos[0].clone()], outs)
    };
    let tx_low_bump = make_big_bump(2_100);
    let bump_low = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(
            &alice,
            alice_chg,
            target_id,
            tx_low_bump.txid(),
        )],
        tx: tx_low_bump,
    };
    assert!(matches!(
        chain.add_rbf_bump(bump_low),
        Err(ChainError::MempoolFull)
    ));
    assert!(chain.mempool_contains(&target_id));
    assert!(chain.mempool_contains(&mid_id));
    assert!(chain.mempool_contains(&high_id));

    // 2. Replacement at 15 gr/B (~8,000 fee) with CORRUPTED spend signature:
    //    Passes eviction planning (would evict t_mid), then fails verify_tx_sigs ->
    //    MUST leave t_target, t_mid, and t_high ALL untouched!
    let mut tx_bad_sig = make_big_bump(8_000);
    let bad_sig_id = tx_bad_sig.txid();
    match &mut tx_bad_sig.auth[0] {
        TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
        _ => unreachable!(),
    }
    let bump_bad_sig = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(
            &alice, alice_chg, target_id, bad_sig_id,
        )],
        tx: tx_bad_sig,
    };
    assert!(matches!(
        chain.add_rbf_bump(bump_bad_sig),
        Err(ChainError::InvalidTx(ref m)) if m.contains("SQIsign")
    ));
    assert_eq!(chain.mempool_len(), 3);
    assert!(chain.mempool_contains(&target_id));
    assert!(chain.mempool_contains(&mid_id));
    assert!(chain.mempool_contains(&high_id));

    // 3. Valid replacement at 15 gr/B (~8,000 fee) evicts t_mid (6 gr/B), replaces t_target, keeps t_high!
    let tx_good_bump = make_big_bump(8_000);
    let good_id = tx_good_bump.txid();
    let bump_good = TxBump {
        shrink_proofs: vec![sign_v1_shrink_proof(&alice, alice_chg, target_id, good_id)],
        tx: tx_good_bump,
    };
    let (res_id, _, replaced) = chain.add_rbf_bump(bump_good).unwrap();
    assert_eq!(res_id, good_id);
    assert_eq!(replaced, vec![target_id]);
    assert!(!chain.mempool_contains(&target_id));
    assert!(!chain.mempool_contains(&mid_id));
    assert!(chain.mempool_contains(&high_id));
    assert!(chain.mempool_contains(&good_id));
    assert_mempool_invariants(&chain);

    // 4. RBF bump with NO local conflict on this node (peer never saw original) admits cleanly.
    chain.set_max_mempool_bytes(10_000);
    let tx_unseen = build_exact_fee_tx(
        &alice,
        &[utxos[3].clone()],
        merchant_h,
        10_000_000,
        alice_chg,
        5_000,
    );
    let unseen_id = tx_unseen.txid();
    let (id_u, fee_u, repl_u) = chain
        .add_rbf_bump(TxBump {
            tx: tx_unseen,
            shrink_proofs: vec![sign_v1_shrink_proof(
                &alice, alice_chg, [0x77; 32], unseen_id,
            )],
        })
        .unwrap();
    assert_eq!((id_u, fee_u), (unseen_id, 5_000));
    assert!(repl_u.is_empty());
    assert!(chain.mempool_contains(&unseen_id));
    assert_mempool_invariants(&chain);
}

// ---------------------------------------------------------------------------
// 5. mempool_reorg.py & mempool_resurrect.py: Reorg Conflict Purging,
//    Policy Filtering on Resurrection, Positional OutPoint Collision vs
//    Identical-Parent Survival, and Reorg Under Mempool Capacity Cap
// ---------------------------------------------------------------------------

#[test]
fn mempool_reorg_conflict_purge_and_policy_filtering_on_resurrection() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let bob_h = [0x61u8; 32];
    let carol_h = [0x62u8; 32];
    let miner_a = [0xaau8; 32];
    let miner_b = [0xbbu8; 32];

    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);

    // 4 mature Alice coinbases + 2 burn blocks = 6 shared blocks.
    for h in 1..=6 {
        let addr = if h <= 4 { alice_h } else { miner_a };
        let (blk, _, _) = chain_a.mine_one_block(addr, &mut pow).unwrap();
        chain_b.add_block(blk, &mut pow).unwrap();
    }
    let utxos = sorted_utxos(&chain_a, alice_h);
    assert_eq!(utxos.len(), 4);

    // On Block 7A (chain_a), mine 4 distinct txs:
    // - tx_conflict_a: spends utxos[0] -> Bob (will conflict with tx_conflict_b in Block 7B!)
    // - tx_std:        spends utxos[1] -> Bob with 5,000 fee (MUST resurrect!)
    // - tx_zero_fee:   spends utxos[2] -> Bob with 0 fee (consensus-valid, MUST NOT resurrect!)
    // - tx_subdust:    spends utxos[3] -> Bob (100 grains) + Alice change (consensus-valid, MUST NOT resurrect!)
    let tx_conflict_a = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        bob_h,
        50_000_000,
        alice_h,
        5_000,
    );
    let tx_std = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        bob_h,
        50_000_000,
        alice_h,
        5_000,
    );
    let tx_zero_fee = sign_v1_tx(
        &alice,
        &[utxos[2].clone()],
        vec![Output::new_v1(bob_h, BLOCK_REWARD)],
    );
    let tx_subdust = sign_v1_tx(
        &alice,
        &[utxos[3].clone()],
        vec![
            Output::new_v1(bob_h, 100), // < DUST_FLOOR = 5,000, >= CONSENSUS_MIN_OUTPUT = 1
            Output::new_v1(alice_h, BLOCK_REWARD - 100 - 5_000),
        ],
    );

    let blk7_a = seal_custom_block(
        &chain_a,
        &mut pow,
        vec![
            Transaction::new_coinbase(7, miner_a, BLOCK_REWARD + 15_000),
            tx_conflict_a.clone(),
            tx_std.clone(),
            tx_zero_fee.clone(),
            tx_subdust.clone(),
        ],
        None,
    );
    chain_a.add_block(blk7_a, &mut pow).unwrap();
    let _ = chain_a.take_confirmed_txids();

    // On chain_b, Block 7B confirms conflicting tx_conflict_b (spending utxos[0] -> Carol),
    // followed by empty Block 8B (making chain_b heavier).
    let tx_conflict_b = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        carol_h,
        50_000_000,
        alice_h,
        8_000,
    );
    let conflict_b_id = tx_conflict_b.txid();
    chain_b.add_to_mempool(tx_conflict_b).unwrap();
    let (b7, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
    let (b8, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

    // Trigger reorg on chain_a!
    chain_a.add_block(b7, &mut pow).unwrap();
    let (new_h, became_tip) = chain_a.add_block(b8, &mut pow).unwrap();
    assert_eq!((new_h, became_tip), (8, true));

    // ONLY tx_std is resurrected!
    assert!(chain_a.mempool_contains(&tx_std.txid()));
    assert!(
        !chain_a.mempool_contains(&tx_conflict_a.txid()),
        "conflicting disconnected tx must be dropped"
    );
    assert!(
        !chain_a.mempool_contains(&tx_zero_fee.txid()),
        "0-fee disconnected tx must be filtered by relay policy"
    );
    assert!(
        !chain_a.mempool_contains(&tx_subdust.txid()),
        "sub-dust disconnected tx must be filtered by relay policy"
    );
    assert_eq!(chain_a.mempool_len(), 1);
    assert_mempool_invariants(&chain_a);

    // Reorg queues expose exact resurrected tx and newly confirmed fork tx.
    let requeued = chain_a.take_reorg_requeued_txs();
    assert_eq!(requeued.len(), 1);
    assert_eq!(requeued[0].txid(), tx_std.txid());
    assert_eq!(chain_a.take_confirmed_txids(), vec![conflict_b_id]);
}

#[test]
fn mempool_reorg_positional_outpoint_collision_vs_identical_parent_survival() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let (bob, _) = Wallet::create_new();
    let (carol, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let bob_h = bob.keys[0].addr_hash().unwrap();
    let carol_h = carol.keys[0].addr_hash().unwrap();
    let dave_h = [0xddu8; 32];
    let burn_h = [0xeeu8; 32];

    let mut base = ChainState::new_in_memory(params);
    base.mine_one_block(alice_h, &mut pow).unwrap(); // 1:0:0 (Alice)
    base.mine_one_block(bob_h, &mut pow).unwrap(); // 2:0:0 (Bob)
    base.mine_one_block(burn_h, &mut pow).unwrap(); // 3
    base.mine_one_block(burn_h, &mut pow).unwrap(); // 4 (1 & 2 both mature)

    let clone_base = |pow: &mut RandomXEngine| {
        let mut c = ChainState::new_in_memory(params);
        for h in 1..=4 {
            c.add_block(base.get_block_by_height(h).unwrap(), pow)
                .unwrap();
        }
        c
    };

    let alice_u = sorted_utxos(&base, alice_h);
    let bob_u = sorted_utxos(&base, bob_h);

    // tx_parent_a: Alice sends 40M to Carol (created at OutPoint 5:1:0 in Block 5A).
    let tx_parent_a = sign_v1_tx(
        &alice,
        &[alice_u[0].clone()],
        vec![Output::new_v1(carol_h, BLOCK_REWARD - 5_000)],
    );
    // tx_parent_other: Bob sends 40M to Carol (DIFFERENT txid, DIFFERENT amount, SAME OutPoint 5:1:0 in Block 5B!).
    let tx_parent_other = sign_v1_tx(
        &bob,
        &[bob_u[0].clone()],
        vec![Output::new_v1(carol_h, BLOCK_REWARD - 10_000)],
    );

    // Case 1 (Positional OutPoint collision):
    // Chain 1 mines tx_parent_a at 5:1:0; Carol queues tx_carol spending 5:1:0 in mempool.
    // Competing fork mines tx_parent_other at exact same 5:1:0 (same Carol address, different txid/amount!).
    // Reorg MUST purge tx_carol because `cur != recorded`!
    let mut chain1 = clone_base(&mut pow);
    chain1.add_to_mempool(tx_parent_a.clone()).unwrap();
    chain1.mine_one_block(burn_h, &mut pow).unwrap(); // Block 5A
    let carol_u = sorted_utxos(&chain1, carol_h);
    assert_eq!(
        carol_u[0].0,
        OutPoint {
            height: 5,
            tx_index: 1,
            out_index: 0
        }
    );
    let tx_carol = sign_v1_tx(
        &carol,
        &[carol_u[0].clone()],
        vec![Output::new_v1(dave_h, carol_u[0].1.output.amount - 5_000)],
    );
    let tx_carol_id = tx_carol.txid();
    chain1.add_to_mempool(tx_carol.clone()).unwrap();
    assert!(chain1.mempool_contains(&tx_carol_id));

    let mut fork_collide = clone_base(&mut pow);
    fork_collide.add_to_mempool(tx_parent_other).unwrap();
    let (fb5, _, _) = fork_collide.mine_one_block([0x11; 32], &mut pow).unwrap();
    let (fb6, _, _) = fork_collide.mine_one_block([0x11; 32], &mut pow).unwrap();

    chain1.add_block(fb5, &mut pow).unwrap();
    chain1.add_block(fb6, &mut pow).unwrap();
    // 5:1:0 still exists for Carol, yet tx_carol MUST be purged (reorg-safe sighash mismatch)!
    assert!(chain1.get_utxo(&carol_u[0].0).is_some());
    assert!(
        !chain1.mempool_contains(&tx_carol_id),
        "tx_carol must be purged when OutPoint 5:1:0 is replaced by a different tx on reorg"
    );
    // And tx_parent_a (disconnected from 5A) IS resurrected into mempool!
    assert!(chain1.mempool_contains(&tx_parent_a.txid()));
    assert_mempool_invariants(&chain1);

    // Case 2 (Identical parent mined at same 5:1:0 on competing fork):
    // tx_carol MUST SURVIVE the reorg in mempool and confirm in Block 7!
    let mut chain2 = clone_base(&mut pow);
    chain2.add_to_mempool(tx_parent_a.clone()).unwrap();
    chain2.mine_one_block(burn_h, &mut pow).unwrap(); // Block 5A
    chain2.add_to_mempool(tx_carol).unwrap();

    let mut fork_same = clone_base(&mut pow);
    fork_same.add_to_mempool(tx_parent_a).unwrap();
    let (sb5, _, _) = fork_same.mine_one_block([0x22; 32], &mut pow).unwrap();
    let (sb6, _, _) = fork_same.mine_one_block([0x22; 32], &mut pow).unwrap();

    chain2.add_block(sb5, &mut pow).unwrap();
    chain2.add_block(sb6, &mut pow).unwrap();
    assert!(
        chain2.mempool_contains(&tx_carol_id),
        "tx_carol must survive reorg when identical parent UTXO exists at exact same 5:1:0"
    );
    let (b7, _, _) = chain2.mine_one_block(burn_h, &mut pow).unwrap();
    assert!(b7.transactions.iter().any(|t| t.txid() == tx_carol_id));
    assert_eq!(chain2.mempool_len(), 0);
}

#[test]
fn mempool_reorg_resurrection_respects_max_mempool_bytes() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let burn_h = [0xeeu8; 32];

    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);
    for h in 1..=5 {
        let addr = if h <= 3 { alice_h } else { burn_h };
        let (blk, _, _) = chain_a.mine_one_block(addr, &mut pow).unwrap();
        chain_b.add_block(blk, &mut pow).unwrap();
    }
    let utxos = sorted_utxos(&chain_a, alice_h);

    // Block 6A confirms tx_low (fee 1,000) and tx_high (fee 50,000).
    let tx_low = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        [0x71; 32],
        50_000_000,
        alice_h,
        1_000,
    );
    let tx_high = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        [0x72; 32],
        50_000_000,
        alice_h,
        50_000,
    );
    let tx_mem = build_exact_fee_tx(
        &alice,
        &[utxos[2].clone()],
        [0x73; 32],
        50_000_000,
        alice_h,
        10_000,
    );
    let sz = tx_mem.to_bytes().len();

    chain_a.add_to_mempool(tx_low.clone()).unwrap();
    chain_a.add_to_mempool(tx_high.clone()).unwrap();
    chain_a.mine_one_block(burn_h, &mut pow).unwrap(); // Block 6A

    // Now chain_a holds tx_mem (fee 10,000) in mempool, capped to fit ONLY 1 tx!
    chain_a.add_to_mempool(tx_mem.clone()).unwrap();
    chain_a.set_max_mempool_bytes(sz + 10);

    // Competing fork 6B + 7B disconnects Block 6A:
    // - tx_low (1,000) MUST NOT displace tx_mem (10,000)
    // - tx_high (50,000) MUST displace tx_mem (10,000) and resurrect!
    let (b6, _, _) = chain_b.mine_one_block([0x33; 32], &mut pow).unwrap();
    let (b7, _, _) = chain_b.mine_one_block([0x33; 32], &mut pow).unwrap();
    chain_a.add_block(b6, &mut pow).unwrap();
    chain_a.add_block(b7, &mut pow).unwrap();

    assert!(chain_a.mempool_contains(&tx_high.txid()));
    assert!(!chain_a.mempool_contains(&tx_low.txid()));
    assert!(!chain_a.mempool_contains(&tx_mem.txid()));
    assert_eq!(chain_a.mempool_len(), 1);
    assert_mempool_invariants(&chain_a);
}

// ---------------------------------------------------------------------------
// 6. mempool_expiry.py: Partial TTL Eviction, Clean Unlock Without DSProof,
//    and Block-Driven Pruning of Expired Entries
// ---------------------------------------------------------------------------

#[test]
fn mempool_expiry_partial_ttl_clean_re_spend_and_block_prune() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let burn_h = [0xeeu8; 32];

    for _ in 0..3 {
        chain.mine_one_block(alice_h, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);

    chain.set_mempool_ttl(Duration::from_millis(200));

    let tx_old = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        [0x81; 32],
        50_000_000,
        alice_h,
        5_000,
    );
    let tx_old_id = tx_old.txid();
    chain.add_to_mempool(tx_old).unwrap();

    thread::sleep(Duration::from_millis(120));

    let tx_fresh = build_exact_fee_tx(
        &alice,
        &[utxos[1].clone()],
        [0x82; 32],
        50_000_000,
        alice_h,
        5_000,
    );
    let tx_fresh_id = tx_fresh.txid();
    chain.add_to_mempool(tx_fresh).unwrap();

    // Sleep 110ms -> tx_old (~230ms >= 200ms) expires, while tx_fresh (~110ms < 200ms) stays!
    thread::sleep(Duration::from_millis(110));
    let removed = chain.prune_expired_mempool();
    assert_eq!(removed, 1);
    assert!(!chain.mempool_contains(&tx_old_id));
    assert!(chain.mempool_contains(&tx_fresh_id));
    assert_mempool_invariants(&chain);

    // utxos[0] is now unlocked: spending it to a DIFFERENT recipient succeeds with ZERO DSProofs!
    let tx_alt = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        [0x83; 32],
        40_000_000,
        alice_h,
        5_000,
    );
    let tx_alt_id = tx_alt.txid();
    chain.add_to_mempool(tx_alt).unwrap();
    assert!(chain.dsproofs().is_empty());
    assert!(!chain.has_dsproof_for_tx(&tx_alt_id));

    // Wait for both remaining txs to age past TTL, then connect an EMPTY block:
    // `prune_mempool()` on block connect MUST also evict expired entries even though the block
    // did not spend their inputs!
    thread::sleep(Duration::from_millis(220));
    let empty_blk = seal_custom_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(
            chain.height() + 1,
            burn_h,
            BLOCK_REWARD,
        )],
        None,
    );
    chain.add_block(empty_blk, &mut pow).unwrap();
    assert_eq!(chain.mempool_len(), 0);
    assert_eq!(chain.mempool_bytes(), 0);
}

// ---------------------------------------------------------------------------
// 7. mining_basic.py & RPC Consistency: Fee-Per-Byte vs Absolute-Fee Template
//    Ordering, Coinbase Fee Accounting & `mempool`/`get_tx` RPC
// ---------------------------------------------------------------------------

#[test]
fn block_template_orders_by_fee_rate_not_absolute_fee_and_rpc_consistency() {
    let dir = temp_dir("template_rpc");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let burn_h = [0xeeu8; 32];

    for _ in 0..3 {
        chain.mine_one_block(alice_h, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);

    // Small tx: ~341 B, fee = 10,000 -> ~29.3 gr/B (LOWER absolute fee, HIGHER fee rate!)
    let tx_small_high_rate = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![Output::new_v1([0x11; 32], BLOCK_REWARD - 10_000)],
    );
    // Large tx: ~1,100 B (20 outputs), fee = 15,000 -> ~13.6 gr/B (HIGHER absolute fee, LOWER fee rate!)
    let mut large_outs: Vec<Output> = (0..20u8)
        .map(|i| Output::new_v1([0x20 + i; 32], 1_000_000))
        .collect();
    large_outs.push(Output::new_v1(alice_h, BLOCK_REWARD - 20_000_000 - 15_000));
    let tx_large_low_rate = sign_v1_tx(&alice, &[utxos[1].clone()], large_outs);

    assert!(tx_large_low_rate.to_bytes().len() > tx_small_high_rate.to_bytes().len() * 2);
    let (id_small, fee_small) = chain.add_to_mempool(tx_small_high_rate.clone()).unwrap();
    let (id_large, fee_large) = chain.add_to_mempool(tx_large_low_rate.clone()).unwrap();
    assert_eq!(fee_small, 10_000);
    assert_eq!(fee_large, 15_000);

    // Block template MUST place tx_small_high_rate BEFORE tx_large_low_rate, with exact coinbase sum!
    let (tmpl, _, next_h) = chain.try_build_block_template(burn_h).unwrap();
    assert_eq!(next_h, chain.height() + 1);
    assert!(tmpl.to_bytes().len() <= MAX_BLOCK_SIZE);
    assert_eq!(tmpl.transactions.len(), 3);
    assert_eq!(tmpl.transactions[1].txid(), id_small);
    assert_eq!(tmpl.transactions[2].txid(), id_large);
    assert_eq!(
        tmpl.transactions[0].outputs[0].amount,
        BLOCK_REWARD + fee_small + fee_large
    );

    // Verify RPC `mempool` & `get_tx` accurately report count, bytes, fees, and transitions.
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();

    let mp = call_rpc(
        &rpc_addr.to_string(),
        "mempool",
        serde_json::json!({}),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(mp["count"], serde_json::json!(2));
    assert_eq!(
        mp["bytes"],
        serde_json::json!(tx_small_high_rate.to_bytes().len() + tx_large_low_rate.to_bytes().len())
    );

    let gtx = call_rpc(
        &rpc_addr.to_string(),
        "get_tx",
        serde_json::json!({ "txid": hex::encode(id_small) }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(gtx["status"], serde_json::json!("mempool"));
    assert_eq!(gtx["fee"], serde_json::json!(fee_small));
    assert_eq!(gtx["double_spend_detected"], serde_json::json!(false));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mempool_eviction_deterministic_tie_breaking_size_then_txid() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let burn_h = [0xeeu8; 32];

    for _ in 0..5 {
        chain.mine_one_block(alice_h, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);

    // 1. Exact same fee-rate (2 gr/B), DIFFERENT sizes: larger tx must be evicted first!
    let tx_small = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![Output::new_v1([0x11; 32], BLOCK_REWARD - 1)], // dummy to measure size
    );
    let small_sz = tx_small.to_bytes().len();
    let tx_small = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![Output::new_v1(
            [0x11; 32],
            BLOCK_REWARD - (small_sz as u64) * 2,
        )],
    );
    assert_eq!(tx_small.to_bytes().len(), small_sz);

    let make_large_at_2 = |u: &(OutPoint, Utxo)| {
        let probe = sign_v1_tx(
            &alice,
            std::slice::from_ref(u),
            vec![
                Output::new_v1([0x21; 32], 10_000_000),
                Output::new_v1([0x22; 32], 10_000_000),
                Output::new_v1([0x23; 32], BLOCK_REWARD - 20_000_000 - 1_000),
            ],
        );
        let sz = probe.to_bytes().len();
        let tx = sign_v1_tx(
            &alice,
            std::slice::from_ref(u),
            vec![
                Output::new_v1([0x21; 32], 10_000_000),
                Output::new_v1([0x22; 32], 10_000_000),
                Output::new_v1([0x23; 32], BLOCK_REWARD - 20_000_000 - (sz as u64) * 2),
            ],
        );
        assert_eq!(tx.to_bytes().len(), sz);
        (tx, sz)
    };
    let (tx_large, large_sz) = make_large_at_2(&utxos[1]);
    assert!(large_sz > small_sz);

    let (id_small, _) = chain.add_to_mempool(tx_small).unwrap();
    let (id_large, _) = chain.add_to_mempool(tx_large).unwrap();
    chain.set_max_mempool_bytes(small_sz + large_sz);

    // Incoming high-fee small tx needs small_sz bytes -> both tx_small and tx_large have exact
    // 2.000 gr/B, so tie-breaker MUST evict tx_large (larger size) and keep tx_small!
    let tx_in1 = sign_v1_tx(
        &alice,
        &[utxos[2].clone()],
        vec![Output::new_v1([0x31; 32], BLOCK_REWARD - 50_000)],
    );
    let (id_in1, _) = chain.add_to_mempool(tx_in1).unwrap();
    assert!(
        !chain.mempool_contains(&id_large),
        "larger tx must be evicted first on equal fee-rate"
    );
    assert!(chain.mempool_contains(&id_small));
    assert!(chain.mempool_contains(&id_in1));

    // 2. Exact same fee-rate (2 gr/B) AND exact same size: lower txid must be evicted first!
    chain.set_max_mempool_bytes(10_000);
    let tx_tie_b = sign_v1_tx(
        &alice,
        &[utxos[3].clone()],
        vec![Output::new_v1(
            [0x41; 32],
            BLOCK_REWARD - (small_sz as u64) * 2,
        )],
    );
    assert_eq!(tx_tie_b.to_bytes().len(), small_sz);
    let (id_tie_b, _) = chain.add_to_mempool(tx_tie_b).unwrap();

    // Now mempool has {tx_small (2 gr/B, small_sz), tx_tie_b (2 gr/B, small_sz), tx_in1 (high)}.
    let current_bytes = chain.mempool_bytes();
    chain.set_max_mempool_bytes(current_bytes);

    let tx_in2 = sign_v1_tx(
        &alice,
        &[utxos[4].clone()],
        vec![Output::new_v1([0x51; 32], BLOCK_REWARD - 50_000)],
    );
    chain.add_to_mempool(tx_in2).unwrap();

    let (expected_evicted, expected_kept) = if id_small < id_tie_b {
        (id_small, id_tie_b)
    } else {
        (id_tie_b, id_small)
    };
    assert!(
        !chain.mempool_contains(&expected_evicted),
        "lower txid must be evicted first on equal fee-rate and equal size"
    );
    assert!(chain.mempool_contains(&expected_kept));
    assert_mempool_invariants(&chain);
}

#[test]
fn mempool_dsproof_clears_on_block_confirm_and_restart_reaccepts_unconfirmed_tx() {
    let dir = temp_dir("dsproof_restart");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let burn_h = [0xeeu8; 32];

    let unconfirmed_tx;
    let unconfirmed_id;
    {
        let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
        chain.mine_one_block(alice_h, &mut pow).unwrap();
        chain.mine_one_block(alice_h, &mut pow).unwrap();
        chain.mine_one_block(burn_h, &mut pow).unwrap();
        chain.mine_one_block(burn_h, &mut pow).unwrap();
        let utxos = sorted_utxos(&chain, alice_h);

        // 1. Trigger a legitimate 0-conf DSProof on utxos[0], then mine a block confirming tx1:
        //    prune_mempool() must clear the resolved DSProof!
        let tx1 = build_exact_fee_tx(
            &alice,
            &[utxos[0].clone()],
            [0x11; 32],
            50_000_000,
            alice_h,
            5_000,
        );
        let tx1_id = tx1.txid();
        let tx1_evil = build_exact_fee_tx(
            &alice,
            &[utxos[0].clone()],
            [0x22; 32],
            50_000_000,
            alice_h,
            5_000,
        );
        chain.add_to_mempool(tx1).unwrap();
        assert!(chain.add_to_mempool(tx1_evil).is_err());
        assert!(chain.has_dsproof_for_tx(&tx1_id));
        assert_eq!(chain.dsproofs().len(), 1);

        chain.mine_one_block(burn_h, &mut pow).unwrap();
        assert!(
            chain.dsproofs().is_empty(),
            "DSProof must be cleared once outpoint is confirmed spent"
        );
        assert!(!chain.has_dsproof_for_tx(&tx1_id));

        // 2. Put a second tx in mempool without mining it, then drop & reopen node from disk.
        unconfirmed_tx = build_exact_fee_tx(
            &alice,
            &[utxos[1].clone()],
            [0x33; 32],
            50_000_000,
            alice_h,
            5_000,
        );
        unconfirmed_id = unconfirmed_tx.txid();
        chain.add_to_mempool(unconfirmed_tx.clone()).unwrap();
        assert_eq!(chain.mempool_len(), 1);
    }

    // Reopen from disk: mempool starts empty (in-memory only), and re-submitting unconfirmed_tx succeeds cleanly!
    {
        let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
        assert_eq!(chain.mempool_len(), 0);
        assert_eq!(chain.mempool_bytes(), 0);
        let (re_id, re_fee) = chain.add_to_mempool(unconfirmed_tx).unwrap();
        assert_eq!((re_id, re_fee), (unconfirmed_id, 5_000));
        assert_mempool_invariants(&chain);
    }

    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// 0-CONF DSPROOF & FSS-RBF SECURITY REGRESSION TESTS
// ===========================================================================

/// Regression for BUG 1 (`src/chain.rs:add_dsproof`):
/// `ChainState::add_dsproof` must ignore (`Ok(false)`, not `Err` so peers aren't banned on
/// propagation races) a forged single-tx `DoubleSpendProof` with a fabricated `original_txid`
/// when the receiving node does not hold a matching conflicting tx in `mempool_spent`.
#[test]
fn bug_add_dsproof_accepts_forged_proof_without_conflict_and_poisons_honest_tx() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let merchant_h = [0x91u8; 32];
    let burn_h = [0xeeu8; 32];

    chain.mine_one_block(alice_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);

    // Alice creates ONE completely honest transaction paying Merchant (no conflicting tx exists!).
    let tx_honest = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        merchant_h,
        40_000_000,
        alice_h,
        5_000,
    );
    let honest_id = tx_honest.txid();

    // An unauthenticated peer wraps tx_honest with a fabricated `original_txid` before tx_honest arrives.
    let forged_proof = DoubleSpendProof {
        outpoint: utxos[0].0,
        original_txid: [0xdeu8; 32],
        conflicting_tx: tx_honest.clone(),
    };

    // Must return Ok(false) (benign ignore, no ban) and must NOT poison tx_honest!
    assert!(!chain.add_dsproof(forged_proof).unwrap());
    chain.add_to_mempool(tx_honest).unwrap();

    assert!(
        !chain.has_dsproof_for_tx(&honest_id),
        "forged single-tx DSProof with fake original_txid must NOT poison honest tx"
    );
    assert!(chain.dsproofs().is_empty());
}

/// Regression for BUG 2 (`src/chain.rs:add_dsproof` & `add_to_mempool`):
/// `add_dsproof` must require `proof.original_txid == mem_txid` AND reject/ignore superseded
/// pre-RBF ancestors (both with bogus `original_txid` and with `original_txid == bumped_id`),
/// and late gossip of `tx_orig` via `add_to_mempool` must not emit a false DSProof against `tx_bumped`.
#[test]
fn bug_add_dsproof_ignores_original_txid_and_poisons_legitimate_rbf_bump() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let alice_chg = alice
        .try_next_change_address()
        .unwrap()
        .addr_hash()
        .unwrap();
    let merchant_h = [0x92u8; 32];
    let burn_h = [0xeeu8; 32];

    chain.mine_one_block(alice_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);

    // Alice sends tx_orig to Merchant, then legitimately bumps its fee via Option A FSS-RBF!
    let tx_orig = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        merchant_h,
        40_000_000,
        alice_chg,
        1_000,
    );
    let orig_id = tx_orig.txid();
    chain.add_to_mempool(tx_orig.clone()).unwrap();

    let tx_bumped = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        merchant_h,
        40_000_000,
        alice_chg,
        5_000,
    );
    let bumped_id = tx_bumped.txid();
    chain
        .add_rbf_bump(TxBump {
            shrink_proofs: vec![sign_v1_shrink_proof(&alice, alice_chg, orig_id, bumped_id)],
            tx: tx_bumped,
        })
        .unwrap();
    assert!(chain.mempool_contains(&bumped_id));
    assert!(!chain.has_dsproof_for_tx(&bumped_id));

    // 1. DSProof with mismatched original_txid must return Ok(false) and not poison bumped_id.
    let bogus_proof = DoubleSpendProof {
        outpoint: utxos[0].0,
        original_txid: [0xbau8; 32],
        conflicting_tx: tx_orig.clone(),
    };
    assert!(!chain.add_dsproof(bogus_proof).unwrap());
    assert!(!chain.has_dsproof_for_tx(&bumped_id));

    // 2. DSProof naming bumped_id as original_txid with superseded pre-RBF tx_orig must also return Ok(false).
    let replay_pre_rbf = DoubleSpendProof {
        outpoint: utxos[0].0,
        original_txid: bumped_id,
        conflicting_tx: tx_orig.clone(),
    };
    assert!(!chain.add_dsproof(replay_pre_rbf).unwrap());
    assert!(!chain.has_dsproof_for_tx(&bumped_id));

    // 3. Late P2P gossip of superseded tx_orig into add_to_mempool must reject without poisoning bumped_id.
    assert!(chain.add_to_mempool(tx_orig).is_err());
    assert!(!chain.has_dsproof_for_tx(&bumped_id));
    assert!(chain.dsproofs().is_empty());
}

/// Regression for BUG 3 (`src/chain.rs:prune_mempool`):
/// `prune_mempool()` must re-verify each stored DSProof's recorded `spent_utxos` (exact UTXO
/// `txid` + `Output` + coinbase maturity) so a stale DSProof does not survive a positional-`OutPoint`
/// reorg and poison an unrelated honest UTXO at the same `(height, tx_index, out_index)`.
#[test]
fn bug_prune_mempool_retains_stale_dsproof_across_positional_outpoint_reorg() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let (bob, _) = Wallet::create_new();
    let (carol, _) = Wallet::create_new();
    let (dave, _) = Wallet::create_new();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let bob_h = bob.keys[0].addr_hash().unwrap();
    let carol_h = carol.keys[0].addr_hash().unwrap();
    let dave_h = dave.keys[0].addr_hash().unwrap();
    let burn_h = [0xeeu8; 32];

    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);
    for h in 1..=4 {
        let addr = match h {
            1 => alice_h,
            2 => bob_h,
            _ => burn_h,
        };
        let (blk, _, _) = chain_a.mine_one_block(addr, &mut pow).unwrap();
        chain_b.add_block(blk, &mut pow).unwrap();
    }
    let alice_u = sorted_utxos(&chain_a, alice_h);
    let bob_u = sorted_utxos(&chain_b, bob_h);

    // Block 5A on chain_a creates Carol's UTXO at OutPoint(5, 1, 0).
    let tx_to_carol = sign_v1_tx(
        &alice,
        &[alice_u[0].clone()],
        vec![Output::new_v1(carol_h, BLOCK_REWARD - 5_000)],
    );
    chain_a.add_to_mempool(tx_to_carol).unwrap();
    chain_a.mine_one_block(burn_h, &mut pow).unwrap(); // Block 5A
    let carol_u = sorted_utxos(&chain_a, carol_h);
    let shared_op = OutPoint {
        height: 5,
        tx_index: 1,
        out_index: 0,
    };
    assert_eq!(carol_u[0].0, shared_op);

    // Carol double-spends 5:1:0 in mempool -> records dsproofs[5:1:0].
    let carol_tx1 = sign_v1_tx(
        &carol,
        &[carol_u[0].clone()],
        vec![Output::new_v1(
            [0x11; 32],
            carol_u[0].1.output.amount - 5_000,
        )],
    );
    let carol_evil = sign_v1_tx(
        &carol,
        &[carol_u[0].clone()],
        vec![Output::new_v1(
            [0x22; 32],
            carol_u[0].1.output.amount - 5_000,
        )],
    );
    chain_a.add_to_mempool(carol_tx1).unwrap();
    assert!(chain_a.add_to_mempool(carol_evil).is_err());
    assert_eq!(chain_a.dsproofs().len(), 1);

    // Competing heavier fork (Blocks 5B + 6B) creates DAVE's unrelated UTXO at exact same 5:1:0!
    let tx_to_dave = sign_v1_tx(
        &bob,
        &[bob_u[0].clone()],
        vec![Output::new_v1(dave_h, BLOCK_REWARD - 5_000)],
    );
    chain_b.add_to_mempool(tx_to_dave).unwrap();
    let (b5, _, _) = chain_b.mine_one_block([0x44; 32], &mut pow).unwrap();
    let (b6, _, _) = chain_b.mine_one_block([0x44; 32], &mut pow).unwrap();

    // Trigger reorg on chain_a!
    chain_a.add_block(b5, &mut pow).unwrap();
    chain_a.add_block(b6, &mut pow).unwrap();

    // Dave spends his brand-new, completely honest UTXO at 5:1:0.
    let dave_u = sorted_utxos(&chain_a, dave_h);
    assert_eq!(dave_u[0].0, shared_op);
    let dave_honest_tx = sign_v1_tx(
        &dave,
        &[dave_u[0].clone()],
        vec![Output::new_v1(
            [0x77; 32],
            dave_u[0].1.output.amount - 5_000,
        )],
    );
    let dave_txid = dave_honest_tx.txid();
    chain_a.add_to_mempool(dave_honest_tx).unwrap();

    assert!(
        chain_a.dsproofs().is_empty() && !chain_a.has_dsproof_for_tx(&dave_txid),
        "stale DSProof from reorged-out UTXO at 5:1:0 must NOT survive reorg or poison Dave's honest tx"
    );
}

/// Regression for BUG 4 (`src/chain.rs:add_to_mempool` & `add_rbf_bump`):
/// Both `add_to_mempool` and `add_rbf_bump` must record DSProofs for ALL conflicting outpoints
/// (not just the first input), preventing decoy-input DSProof evasion against a second victim.
#[test]
fn bug_multi_conflict_double_spend_hides_dsproof_from_second_victim() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain_raw = ChainState::new_in_memory(params);
    let mut chain_rbf = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (attacker, _) = Wallet::create_new();
    let attacker_h = attacker.keys[0].addr_hash().unwrap();
    let merchant_h = [0x99u8; 32];
    let burn_h = [0xeeu8; 32];

    for h in 1..=4 {
        let addr = if h <= 2 { attacker_h } else { burn_h };
        let (blk, _, _) = chain_raw.mine_one_block(addr, &mut pow).unwrap();
        chain_rbf.add_block(blk, &mut pow).unwrap();
    }
    let utxos = sorted_utxos(&chain_raw, attacker_h);
    assert!(utxos[0].0 < utxos[1].0);

    let tx_decoy = sign_v1_tx(
        &attacker,
        &[utxos[0].clone()],
        vec![Output::new_v1(attacker_h, BLOCK_REWARD - 1_000)],
    );
    let tx_merchant = build_exact_fee_tx(
        &attacker,
        &[utxos[1].clone()],
        merchant_h,
        80_000_000,
        attacker_h,
        1_000,
    );
    let decoy_txid = tx_decoy.txid();
    let merchant_txid = tx_merchant.txid();

    // Path A: Raw double-spend via add_to_mempool on chain_raw.
    chain_raw.add_to_mempool(tx_decoy.clone()).unwrap();
    chain_raw.add_to_mempool(tx_merchant.clone()).unwrap();
    let evil_tx = sign_v1_tx(
        &attacker,
        &[utxos[0].clone(), utxos[1].clone()],
        vec![Output::new_v1(attacker_h, 2 * BLOCK_REWARD - 20_000)],
    );
    assert!(chain_raw.add_to_mempool(evil_tx).is_err());
    assert!(chain_raw.has_dsproof_for_tx(&decoy_txid));
    assert!(
        chain_raw.has_dsproof_for_tx(&merchant_txid),
        "add_to_mempool double-spend conflicting with decoy op_a and merchant op_b must alert merchant_txid"
    );

    // Path B: Unauthorized RBF bump via add_rbf_bump on chain_rbf (preserving tx_decoy while stealing tx_merchant!).
    chain_rbf.add_to_mempool(tx_decoy).unwrap();
    chain_rbf.add_to_mempool(tx_merchant).unwrap();
    let evil_bump_tx = sign_v1_tx(
        &attacker,
        &[utxos[0].clone(), utxos[1].clone()],
        vec![
            Output::new_v1(attacker_h, BLOCK_REWARD - 1_000),
            Output::new_v1([0x77; 32], BLOCK_REWARD - 20_000),
        ],
    );
    assert!(chain_rbf
        .add_rbf_bump(TxBump {
            tx: evil_bump_tx,
            shrink_proofs: Vec::new(),
        })
        .is_err());
    assert!(
        chain_rbf.has_dsproof_for_tx(&merchant_txid),
        "add_rbf_bump stealing merchant op_b while preserving decoy op_a must record DSProof for merchant_txid"
    );
}

/// Regression for BUG 5 (`src/chain.rs:add_rbf_bump`):
/// Attaching a forged or structurally-invalid `RbfShrinkProof` using a merchant's known pubkey
/// must NOT suppress 0-conf `DoubleSpendProof` recording when `bump.tx` carries valid spend
/// signatures attempting an unauthorized double-spend.
#[test]
fn bug_rbf_forged_shrink_proof_with_known_pubkey_suppresses_dsproof() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let (merchant, _) = Wallet::create_new();
    let (ms1, _) = Wallet::create_new();
    let (ms2, _) = Wallet::create_new();
    let desc = MultisigDescriptor::new(
        2,
        vec![
            ms1.keys[0].pubkey_bytes().unwrap(),
            ms2.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_h = desc.addr_hash().unwrap();
    let alice_h = alice.keys[0].addr_hash().unwrap();
    let merchant_h = merchant.keys[0].addr_hash().unwrap();
    let merchant_pk = merchant.keys[0].pubkey_bytes().unwrap();
    let burn_h = [0xeeu8; 32];

    chain.mine_one_block(alice_h, &mut pow).unwrap();
    chain.mine_one_block(alice_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    chain.mine_one_block(burn_h, &mut pow).unwrap();
    let utxos = sorted_utxos(&chain, alice_h);

    // 1. Forged v1 SingleSig shrink proof (verify_single_auth failure path).
    let orig_tx = build_exact_fee_tx(
        &alice,
        &[utxos[0].clone()],
        merchant_h,
        50_000_000,
        alice_h,
        1_000,
    );
    let orig_id = orig_tx.txid();
    chain.add_to_mempool(orig_tx).unwrap();

    let evil_tx = sign_v1_tx(
        &alice,
        &[utxos[0].clone()],
        vec![Output::new_v1(alice_h, BLOCK_REWARD - 10_000)],
    );
    let forged_bump = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, alice_h, orig_id, evil_tx.txid()),
            RbfShrinkProof {
                old_txid: orig_id,
                auth: TxAuth::single_sig(merchant_pk, [0u8; SIG_LEN]),
            },
        ],
        tx: evil_tx,
    };
    assert!(chain.add_rbf_bump(forged_bump).is_err());
    assert!(
        chain.has_dsproof_for_tx(&orig_id),
        "validly signed evil RBF tx with forged merchant shrink proof must still record a 0-conf DSProof"
    );

    // 2. Structurally invalid v2 Multisig shrink proof (validate_structure failure path).
    let orig_ms = sign_v1_tx(
        &alice,
        &[utxos[1].clone()],
        vec![
            Output::new_v2(vault_h, 50_000_000),
            Output::new_v1(alice_h, BLOCK_REWARD - 50_000_000 - 1_000),
        ],
    );
    let orig_ms_id = orig_ms.txid();
    chain.add_to_mempool(orig_ms).unwrap();

    let evil_ms = sign_v1_tx(
        &alice,
        &[utxos[1].clone()],
        vec![Output::new_v1(alice_h, BLOCK_REWARD - 10_000)],
    );
    let malformed_ms_bump = TxBump {
        shrink_proofs: vec![
            sign_v1_shrink_proof(&alice, alice_h, orig_ms_id, evil_ms.txid()),
            RbfShrinkProof {
                old_txid: orig_ms_id,
                auth: TxAuth::multisig(2, desc.pubkeys, vec![(0, [0u8; SIG_LEN])]), // 1 sig != threshold 2
            },
        ],
        tx: evil_ms,
    };
    assert!(chain.add_rbf_bump(malformed_ms_bump).is_err());
    assert!(
        chain.has_dsproof_for_tx(&orig_ms_id),
        "validly signed evil RBF tx with structurally invalid multisig shrink proof must still record DSProof"
    );
}
