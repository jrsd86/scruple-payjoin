use scruple::chain::{ChainError, ChainState};
use scruple::params::{Network, NetworkParams, DUST_FLOOR, GRAINS_PER_SCRUPLE};
use scruple::pow::RandomXEngine;
use scruple::types::Output;
use scruple::wallet::Wallet;

#[test]
fn full_randomx_and_sqisign_lifecycle() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let mut alice = Wallet::default();
    let alice_addr = alice.new_address();
    let mut bob = Wallet::default();
    let bob_addr = bob.new_address();

    // Mine 3 blocks so block 1's coinbase (maturity = 2 on devnet) is spendable at height 4.
    for expected_h in 1..=3 {
        let (_block, h, _hashes) = chain
            .mine_one_block(alice_addr.addr_hash().unwrap(), &mut pow)
            .expect("mine RandomX block");
        assert_eq!(h, expected_h);
    }

    // Collect mature UTXOs for Alice.
    let next_h = chain.height() + 1;
    let mature: Vec<_> = chain
        .utxos()
        .iter()
        .filter(|(op, u)| !u.is_coinbase || next_h >= op.height + params.coinbase_maturity)
        .map(|(op, u)| (*op, u.clone()))
        .collect();
    assert!(!mature.is_empty());

    // Build & sign a real SQIsign Round-3 transfer (0.4 XSL to Bob, 0.001 XSL fee, rest to fresh change).
    let tx = alice
        .build_and_sign_tx(&mature, bob_addr.addr_hash().unwrap(), 40_000_000, 100_000)
        .expect("build & sign SQIsign tx");
    let raw_size = tx.to_bytes().len();
    // 1-in, 2-out with 83 B pk + 176 B compressed SQIsign sig + compact OutPoint should be ~345 bytes!
    assert!(
        raw_size < 370,
        "expected ultra-compact SQIsign tx (<370 B), got {raw_size} B"
    );

    // Non-malleability check: mutating signature bytes must NOT alter txid!
    let mut mutated = tx.clone();
    match &mut mutated.auth[0] {
        scruple::types::TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
        other => panic!("expected SingleSig auth, got {other:?}"),
    }
    assert_eq!(tx.txid(), mutated.txid());
    assert_ne!(tx.wtxid(), mutated.wtxid());
    assert!(matches!(
        chain.add_to_mempool(mutated),
        Err(ChainError::InvalidTx(_))
    ));

    // Reject dust output (< 0.00005 XSL / 5,000 grains).
    let mut dust_tx = tx.clone();
    dust_tx.outputs.push(Output::new_v1(
        bob_addr.addr_hash().unwrap(),
        DUST_FLOOR - 1,
    ));
    dust_tx.outputs.sort();
    assert!(matches!(
        chain.add_to_mempool(dust_tx),
        Err(ChainError::InvalidTx(_))
    ));

    // Submit valid tx to mempool.
    let (txid, fee) = chain.add_to_mempool(tx.clone()).expect("valid mempool tx");
    assert_eq!(fee, 100_000);
    assert_eq!(chain.mempool_len(), 1);

    // Mine block 4 containing Alice -> Bob transaction.
    let (block4, h4, _hashes) = chain
        .mine_one_block(alice_addr.addr_hash().unwrap(), &mut pow)
        .expect("mine block 4");
    assert_eq!(h4, 4);
    assert_eq!(block4.transactions.len(), 2);
    assert_eq!(block4.transactions[1].txid(), txid);
    // Coinbase gets 1 XSL + 0.001 XSL fee!
    assert_eq!(
        block4.transactions[0].outputs[0].amount,
        GRAINS_PER_SCRUPLE + 100_000
    );
    assert_eq!(chain.mempool_len(), 0);

    // Verify Bob now holds exactly 0.4 XSL (40,000,000 grains) in the UTXO set.
    let bob_hash = bob_addr.addr_hash().unwrap();
    let bob_balance: u64 = chain
        .utxos()
        .values()
        .filter(|u| u.output.addr_hash == bob_hash)
        .map(|u| u.output.amount)
        .sum();
    assert_eq!(bob_balance, 40_000_000);
}
