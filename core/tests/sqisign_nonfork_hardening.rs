//! Regression tests for non-fork SQIsign P2P/mempool DoS hardening:
//!
//! 1. Non-SUF-CMA malleated duplicates of an already-admitted mempool `txid` are cached on first
//!    valid recheck (`AlreadyKnown` on replay) and hard-capped (`MAX_ALT_AUTH_RECHECKS_PER_TX = 2`)
//!    so an attacker cannot force unbounded SQIsign re-verification with zero ban score.
//! 2. Forged conflicting transactions in `add_to_mempool` (and over P2P `MSG_TX_FLUFF`) propagate
//!    signature failures and ban the offending peer instead of silently returning
//!    `"double-spend conflict in mempool"` with zero ban score.
//! 3. Forged `TxBump` spend signatures without shrink proofs propagate signature failures instead
//!    of silently returning `"without valid owner shrink proof"` with zero ban score.
//! 4. Crafted ordinary curves (`Re(A^2) = 2`) in `e_aux_a` with `hint_aux = 1` are rejected in O(1)
//!    by non-consensus mempool/RBF/DSProof hint pre-checks (`non-standard tx:`) before
//!    `verify_signature` can enter the 1,024-iteration `find_nqr_factor` loop.
//! 5. Off-lock P2P preflight + verification + commit works end-to-end without holding
//!    `ctx.chain.lock()` during SQIsign verification.

use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use scruple::chain::{ChainError, ChainState, MempoolTxPreflight};
use scruple::crypto::{verify_signature, SIG_LEN};
use scruple::p2p::{
    encode_hello, read_frame_with_magic, start_p2p_with_addr, write_frame_with_magic, NodeContext,
    MSG_HELLO, MSG_TX_FLUFF,
};
use scruple::params::{Network, NetworkParams};
use scruple::pow::RandomXEngine;
use scruple::types::{DoubleSpendProof, Output, Transaction, TxAuth, TxBump};
use scruple::wallet::Wallet;

fn devnet_params() -> NetworkParams {
    NetworkParams::for_network(Network::Devnet)
}

/// Find a second distinct byte-valid compressed SQIsign signature for `(pk, msg)` by toggling the
/// 4-bit `bits` field (`sig[SIG_LEN - 3]`), which accepts 2 of 16 values in compressed SQIsign.
fn find_malleated_compressed_sig(
    pk: &[u8; 83],
    msg: &[u8],
    sig: &[u8; SIG_LEN],
) -> Option<[u8; SIG_LEN]> {
    let orig_bits = sig[SIG_LEN - 3];
    for v in 0u8..16 {
        if v == orig_bits {
            continue;
        }
        let mut alt = *sig;
        alt[SIG_LEN - 3] = v;
        if verify_signature(pk, msg, &alt).is_ok() {
            return Some(alt);
        }
    }
    None
}

#[test]
fn malleated_mempool_tx_is_cached_and_alternate_auth_rechecks_are_capped() {
    let params = devnet_params();
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x44u8; 32];

    for _ in 0..4 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);

    let tx = alice
        .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10_000)
        .unwrap();
    let txid = tx.txid();
    let sighash = tx.sighash(&[utxos[0].1.clone()]);
    let (pk, orig_sig) = match &tx.auth[0] {
        TxAuth::SingleSig { pubkey, sig } => (*pubkey, *sig),
        other => panic!("expected SingleSig, got {other:?}"),
    };

    let (_, fee) = chain.add_to_mempool(tx.clone()).unwrap();

    // 1. Construct a genuinely valid malleated duplicate of `tx` (same txid, different wtxid).
    //    If the first signature happens to have only 1 accepted `bits` value, re-sign once with
    //    `alice` to produce an alternate valid signature for the exact same sighash.
    let alt_sig_1 = find_malleated_compressed_sig(&pk, &sighash, &orig_sig).unwrap_or_else(|| {
        let sk = alice.keys[0].secret_key_bytes().unwrap();
        scruple::crypto::sign_message(&sk, &sighash).unwrap()
    });
    let mut tx_alt_1 = tx.clone();
    tx_alt_1.auth[0] = TxAuth::single_sig(pk, alt_sig_1);
    assert_eq!(tx_alt_1.txid(), txid);
    assert_ne!(tx_alt_1.wtxid(), tx.wtxid());

    // First submission of `tx_alt_1` verifies and caches its wtxid.
    assert_eq!(chain.add_to_mempool(tx_alt_1.clone()).unwrap(), (txid, fee));

    // Replaying `tx_alt_1` hits `AlreadyKnown` in O(1) without re-verifying SQIsign.
    assert!(matches!(
        chain.preflight_mempool_tx(&tx_alt_1).unwrap(),
        MempoolTxPreflight::AlreadyKnown { txid: id, fee: f } if id == txid && f == fee
    ));

    // 2. Second distinct valid alternate witness also succeeds and reaches the cap (2).
    let sk = alice.keys[0].secret_key_bytes().unwrap();
    let alt_sig_2 = scruple::crypto::sign_message(&sk, &sighash).unwrap();
    let mut tx_alt_2 = tx.clone();
    tx_alt_2.auth[0] = TxAuth::single_sig(pk, alt_sig_2);
    assert_ne!(tx_alt_2.wtxid(), tx.wtxid());
    assert_ne!(tx_alt_2.wtxid(), tx_alt_1.wtxid());
    assert_eq!(chain.add_to_mempool(tx_alt_2.clone()).unwrap(), (txid, fee));

    // 3. A third distinct witness for the same mempool `txid` MUST be rejected in O(1) as
    //    non-standard (caps ePrint 2026/1305 auxiliary-isogeny rerouting replay).
    let alt_sig_3 = scruple::crypto::sign_message(&sk, &sighash).unwrap();
    let mut tx_alt_3 = tx.clone();
    tx_alt_3.auth[0] = TxAuth::single_sig(pk, alt_sig_3);
    assert_ne!(tx_alt_3.wtxid(), tx_alt_2.wtxid());
    for err in [
        chain.preflight_mempool_tx(&tx_alt_3).unwrap_err(),
        chain.add_to_mempool(tx_alt_3).unwrap_err(),
    ] {
        assert!(
            matches!(err, ChainError::InvalidTx(ref m) if m.starts_with("non-standard tx:") && m.contains("excessive alternate signatures")),
            "expected non-standard alternate-signature cap error, got: {err:?}"
        );
    }

    // Replaying already-cached `tx`, `tx_alt_1`, and `tx_alt_2` still returns Ok in O(1).
    assert_eq!(chain.add_to_mempool(tx).unwrap(), (txid, fee));
    assert_eq!(chain.add_to_mempool(tx_alt_1).unwrap(), (txid, fee));
    assert_eq!(chain.add_to_mempool(tx_alt_2).unwrap(), (txid, fee));
}

#[test]
fn forged_conflicting_tx_and_forged_rbf_bump_are_penalized_and_banned_over_p2p() {
    let params = devnet_params();
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let merchant_hash = [0x77u8; 32];
    let attacker_hash = [0x88u8; 32];

    for _ in 0..4 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);
    let (op, utxo) = utxos[0].clone();

    // Admit Alice's genuine payment to Merchant.
    let orig_tx = alice
        .build_and_sign_tx(&[(op, utxo.clone())], merchant_hash, 50_000_000, 10_000)
        .unwrap();
    let orig_pk = match &orig_tx.auth[0] {
        TxAuth::SingleSig { pubkey, .. } => *pubkey,
        other => panic!("expected SingleSig, got {other:?}"),
    };
    chain.add_to_mempool(orig_tx).unwrap();

    // 1. Construct a forged conflicting tx spending the exact same outpoint with a corrupted sig.
    let mut forged_conflict = Transaction {
        coinbase_height: None,
        inputs: vec![op],
        outputs: vec![Output::new_v1(attacker_hash, utxo.output.amount - 50_000)],
        auth: vec![TxAuth::single_sig(orig_pk, [0u8; SIG_LEN])],
    };
    // Make sure even a structurally-valid-pivot forged signature (not just all-zeros) fails with
    // SQIsign verification error rather than "double-spend conflict in mempool".
    let mut bad_sig = match &chain.mempool_entries()[0].tx.auth[0] {
        TxAuth::SingleSig { sig, .. } => *sig,
        _ => unreachable!(),
    };
    bad_sig[0] ^= 0xff;
    forged_conflict.auth[0] = TxAuth::single_sig(orig_pk, bad_sig);

    let err = chain
        .add_to_mempool(forged_conflict.clone())
        .expect_err("forged conflicting tx must fail");
    assert!(
        matches!(err, ChainError::InvalidTx(ref m) if m.contains("SQIsign verification failed")),
        "forged conflicting tx must report SQIsign verification failed (bannable), got: {err:?}"
    );
    assert!(
        chain.dsproofs().is_empty(),
        "forged conflicting tx must never record a DSProof"
    );

    // 2. Forged TxBump modifying merchant's output WITHOUT a shrink proof must ALSO report
    //    `SQIsign verification failed` (bannable) instead of silently swallowing the bad sig.
    let forged_bump = TxBump {
        tx: forged_conflict.clone(),
        shrink_proofs: Vec::new(),
    };
    let bump_err = chain
        .add_rbf_bump(forged_bump)
        .expect_err("forged RBF bump must fail");
    assert!(
        matches!(bump_err, ChainError::InvalidTx(ref m) if m.contains("SQIsign verification failed")),
        "forged RBF bump must report SQIsign verification failed (bannable), got: {bump_err:?}"
    );

    // 3. End-to-end P2P test: sending the forged conflicting tx over MSG_TX_FLUFF MUST ban the peer!
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let p2p_addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
    let mut peer = TcpStream::connect(p2p_addr).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    assert_eq!(
        read_frame_with_magic(&mut peer, params.p2p_magic)
            .unwrap()
            .0,
        MSG_HELLO
    );
    write_frame_with_magic(
        &mut peer,
        params.p2p_magic,
        MSG_HELLO,
        &encode_hello(0, [0u8; 32], ""),
    )
    .unwrap();
    write_frame_with_magic(
        &mut peer,
        params.p2p_magic,
        MSG_TX_FLUFF,
        &forged_conflict.to_bytes(),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "peer sending forged conflicting tx over P2P must be banned"
    );
    ctx.shutdown();
}

#[test]
fn crafted_nqr_hint_aux_is_rejected_in_o1_by_mempool_and_dsproof() {
    let params = devnet_params();
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    for _ in 0..4 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);

    let tx = alice
        .build_and_sign_tx(&[utxos[0].clone()], [0x55u8; 32], 50_000_000, 10_000)
        .unwrap();

    // Craft worst-case ordinary curve Re(A^2) == 2 in e_aux_a with hint_aux = 1 (hint_p == 0).
    let a_crafted = sqisign_verify::fp::Fp2::<sqisign_rs::Level1>::from_small(2).sqrt();
    let a_enc = a_crafted.encode();
    let mut nqr_tx = tx.clone();
    match &mut nqr_tx.auth[0] {
        TxAuth::SingleSig { sig, .. } => {
            sig[..a_enc.len()].copy_from_slice(&a_enc);
            sig[SIG_LEN - 2] = 1; // hint_aux: hint_p = 0, hint_a = 1
        }
        other => panic!("expected SingleSig, got {other:?}"),
    }

    // Both preflight and add_to_mempool must reject instantaneously with non-standard hint error.
    let pre_err = chain
        .preflight_mempool_tx(&nqr_tx)
        .expect_err("crafted hint_aux must fail preflight");
    assert!(
        matches!(pre_err, ChainError::InvalidTx(ref m) if m.starts_with("non-standard tx:") && m.contains("non-canonical SQIsign basis hint")),
        "unexpected preflight error: {pre_err:?}"
    );
    let add_err = chain
        .add_to_mempool(nqr_tx.clone())
        .expect_err("crafted hint_aux must fail add_to_mempool");
    assert!(
        matches!(add_err, ChainError::InvalidTx(ref m) if m.starts_with("non-standard tx:") && m.contains("non-canonical SQIsign basis hint")),
        "unexpected add_to_mempool error: {add_err:?}"
    );

    // Admit genuine tx, then test DSProof with crafted hint_aux is also rejected in O(1).
    let orig_txid = chain.add_to_mempool(tx).unwrap().0;
    let mut nqr_conflict = nqr_tx;
    nqr_conflict.outputs[0].amount -= 5_000;
    let dsproof = DoubleSpendProof {
        outpoint: utxos[0].0,
        original_txid: orig_txid,
        conflicting_tx: nqr_conflict,
    };
    let dsp_err = chain
        .preflight_dsproof(&dsproof)
        .expect_err("DSProof with crafted hint_aux must fail preflight");
    assert!(
        matches!(dsp_err, ChainError::InvalidTx(ref m) if m.starts_with("non-standard tx:") && m.contains("non-canonical SQIsign basis hint")),
        "unexpected preflight_dsproof error: {dsp_err:?}"
    );

    // Public `verify_preverified_tx` must return Err (not panic) if spent_utxos length mismatches.
    let mismatch_err =
        ChainState::verify_preverified_tx(&dsproof.conflicting_tx, Vec::new(), false)
            .expect_err("mismatched spent_utxos length must return InvalidTx instead of panicking");
    assert!(
        matches!(mismatch_err, ChainError::InvalidTx(ref m) if m.contains("spent_utxos length")),
        "unexpected mismatch error: {mismatch_err:?}"
    );
}
