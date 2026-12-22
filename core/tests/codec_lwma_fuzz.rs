use std::io::Cursor;

use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use scruple::chain::{genesis_block, ChainState};
use scruple::codec::{CodecError, Decoder, Encoder};
use scruple::p2p::{decode_get_headers, decode_headers, decode_hello, decode_peers, read_frame};
use scruple::params::{Network, NetworkParams};
use scruple::pow::{bits_to_target, next_target_bits, target_to_bits, RandomXEngine, U256};
use scruple::types::{Block, BlockHeader, OutPoint, Output, Transaction, TxAuth};
use scruple::wallet::Wallet;

#[test]
fn codec_varint_non_canonical_overflow_and_roundtrip() {
    // Boundary values round-trip cleanly.
    let boundaries = [
        0u64,
        1,
        127,
        128,
        129,
        16_383,
        16_384,
        (1 << 21) - 1,
        1 << 21,
        u32::MAX as u64,
        (u32::MAX as u64) + 1,
        (1u64 << 63) - 1,
        1u64 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &v in &boundaries {
        let mut enc = Encoder::new();
        enc.write_varint(v);
        let bytes = enc.into_bytes();
        assert!(bytes.len() <= 10);
        let mut dec = Decoder::new(&bytes);
        assert_eq!(dec.read_varint().unwrap(), v);
        dec.ensure_eof().unwrap();
    }

    // Non-canonical overlong encodings MUST be rejected.
    let non_canonical: &[&[u8]] = &[
        &[0x80, 0x00],
        &[0x81, 0x00],
        &[0xff, 0x00],
        &[0x80, 0x80, 0x00],
        &[0x80, 0x80, 0x80, 0x00],
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
    ];
    for case in non_canonical {
        let mut dec = Decoder::new(case);
        assert!(
            matches!(dec.read_varint(), Err(CodecError::NonCanonicalVarint)),
            "expected NonCanonicalVarint for {case:02x?}"
        );
    }

    // Overflowing varints (> 64 bits) MUST be rejected.
    let overflows: &[&[u8]] = &[
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
        &[
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ],
        &[0xff; 16],
    ];
    for case in overflows {
        let mut dec = Decoder::new(case);
        assert!(
            matches!(dec.read_varint(), Err(CodecError::VarintOverflow)),
            "expected VarintOverflow for {case:02x?}"
        );
    }

    // Truncated varints MUST return UnexpectedEof.
    for len in 0..9 {
        let buf = vec![0x80u8; len];
        let mut dec = Decoder::new(&buf);
        assert!(matches!(dec.read_varint(), Err(CodecError::UnexpectedEof)));
    }
}

#[test]
fn codec_exhaustive_truncation_and_trailing_bytes_rejection() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    for _ in 0..3 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let utxos = chain.utxos_for_addresses(&[alice_hash]);
    let tx = alice
        .build_and_sign_tx(&utxos, [0x42; 32], 40_000_000, 100_000)
        .unwrap();
    chain.add_to_mempool(tx.clone()).unwrap();
    let (blk, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();

    // Exhaustively test every truncated prefix of a real SQIsign Transaction and full Block.
    let tx_bytes = tx.to_bytes();
    assert_eq!(Transaction::from_bytes(&tx_bytes).unwrap(), tx);
    for cut in 0..tx_bytes.len() {
        assert!(
            Transaction::from_bytes(&tx_bytes[..cut]).is_err(),
            "truncated tx at {cut}/{} unexpectedly decoded",
            tx_bytes.len()
        );
    }
    let mut tx_trailing = tx_bytes.clone();
    tx_trailing.push(0x00);
    assert!(matches!(
        Transaction::from_bytes(&tx_trailing),
        Err(CodecError::TrailingBytes(1))
    ));

    let blk_bytes = blk.to_bytes();
    assert_eq!(Block::from_bytes(&blk_bytes).unwrap(), blk);
    for cut in 0..blk_bytes.len() {
        assert!(
            Block::from_bytes(&blk_bytes[..cut]).is_err(),
            "truncated block at {cut}/{} unexpectedly decoded",
            blk_bytes.len()
        );
    }
    let mut blk_trailing = blk_bytes.clone();
    blk_trailing.extend_from_slice(&[0xde, 0xad]);
    assert!(matches!(
        Block::from_bytes(&blk_trailing),
        Err(CodecError::TrailingBytes(2))
    ));
}

#[test]
fn codec_and_p2p_decoders_never_panic_on_fuzz_corpus() {
    let mut rng = ChaCha20Rng::from_seed([0x5c; 32]);
    let gen_bytes = genesis_block(&NetworkParams::for_network(Network::Devnet)).to_bytes();

    // 1. Targeted adversarial payloads (huge claimed lengths, invalid flags, max varints).
    let adversarial: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        vec![1],
        vec![2],
        vec![0xff; 64],
        vec![0x80; 64],
        // Normal tx claiming huge input count (varint 10_000_000)
        vec![0x00, 0x80, 0xad, 0xe2, 0x04],
        // Block header (85 B) followed by huge tx_count varint
        {
            let mut v = vec![0u8; 85];
            v.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]);
            v
        },
        // P2P frame claiming u32::MAX payload length
        {
            let mut v = b"XSL1".to_vec();
            v.push(5);
            v.extend_from_slice(&u32::MAX.to_le_bytes());
            v
        },
    ];

    let exercise_all = |data: &[u8]| {
        let mut d1 = Decoder::new(data);
        let _ = d1.read_varint();
        let mut d2 = Decoder::new(data);
        let _ = d2.read_varint_usize(1_024);
        let mut d3 = Decoder::new(data);
        let _ = OutPoint::decode(&mut d3);
        let mut d4 = Decoder::new(data);
        let _ = Output::decode(&mut d4);
        let mut d5 = Decoder::new(data);
        let _ = TxAuth::decode(&mut d5);
        let mut d6 = Decoder::new(data);
        let _ = BlockHeader::decode(&mut d6);
        let _ = Transaction::from_bytes(data);
        let _ = Block::from_bytes(data);
        let mut cur = Cursor::new(data);
        let _ = read_frame(&mut cur);
        let _ = decode_hello(data);
        let _ = decode_get_headers(data);
        let _ = decode_headers(data);
        let _ = decode_peers(data);
    };

    for payload in &adversarial {
        exercise_all(payload);
    }

    // 2. 2,000 deterministic pseudo-random byte blobs of varying lengths (0..=512 bytes).
    for i in 0..2_000usize {
        let len = (rng.next_u32() as usize) % 513;
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        // Half the time mutate a real genesis block to explore deeper parser branches.
        if i % 2 == 0 && !gen_bytes.is_empty() {
            let mut mutated = gen_bytes.clone();
            let flips = 1 + (rng.next_u32() as usize % 8);
            for _ in 0..flips {
                let idx = (rng.next_u32() as usize) % mutated.len();
                mutated[idx] ^= (rng.next_u32() as u8) | 1;
            }
            exercise_all(&mutated);
        }
        exercise_all(&buf);
    }
}

#[test]
fn lwma_difficulty_clamping_and_monotonicity_properties() {
    for net in [Network::Mainnet, Network::Devnet] {
        let params = NetworkParams::for_network(net);
        let max_target = bits_to_target(params.max_target_bits).unwrap();

        // Fewer than 2 headers always returns initial_target_bits.
        assert_eq!(next_target_bits(&params, &[]), params.initial_target_bits);
        let single = BlockHeader {
            version: 1,
            prev_hash: [0; 32],
            merkle_root: [0; 32],
            timestamp: params.genesis_timestamp,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        assert_eq!(
            next_target_bits(&params, &[single]),
            params.initial_target_bits
        );

        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let test_bits = [
            0x0101_0000u32, // maximum possible difficulty (target = 1)
            0x1d00_ffff,
            0x1e0f_ffff,
            params.initial_target_bits,
            params.max_target_bits,
        ];

        for &base_bits in &test_bits {
            let base_target = bits_to_target(base_bits).unwrap().min(max_target);
            let min_bound = bits_to_target(target_to_bits(
                base_target.div_u64(2).max(U256::ONE).min(max_target),
            ))
            .unwrap();
            let max_bound = bits_to_target(target_to_bits(
                base_target
                    .saturating_mul_u64(2)
                    .min(max_target)
                    .max(min_bound),
            ))
            .unwrap();

            // Sweep window lengths 2..=80 and extreme timestamp scenarios:
            // 0 = 1s bursts, 1 = 100,000s stalls, 2 = all identical ts, 3 = sawtooth backwards ts,
            // 4 = u64::MAX near-overflow gaps, 5 = random jitter.
            for scenario in 0..6 {
                for &win_len in &[2usize, 5, 15, 61, 80] {
                    let mut headers = Vec::with_capacity(win_len);
                    let mut ts = 1_800_000_000u64;
                    for i in 0..win_len {
                        ts = match scenario {
                            0 => ts.saturating_add(1),
                            1 => ts.saturating_add(100_000),
                            2 => 1_800_000_000,
                            3 => {
                                if i % 2 == 0 {
                                    1_800_005_000
                                } else {
                                    1_800_000_000
                                }
                            }
                            4 => {
                                if i % 2 == 0 {
                                    100
                                } else {
                                    u64::MAX - 10
                                }
                            }
                            _ => ts.saturating_add((rng.next_u32() as u64) % 4_000),
                        };
                        headers.push(BlockHeader {
                            version: 1,
                            prev_hash: [0; 32],
                            merkle_root: [0; 32],
                            timestamp: ts,
                            target_bits: base_bits,
                            nonce: i as u64,
                        });
                    }

                    let out_bits = next_target_bits(&params, &headers);
                    let out_target = bits_to_target(out_bits)
                        .expect("LWMA must always output valid compact target_bits");
                    assert!(out_target >= U256::ONE);
                    assert!(
                        out_target <= max_target,
                        "LWMA exceeded max_target on {net:?} scenario={scenario}"
                    );
                    assert!(
                        out_target >= min_bound && out_target <= max_bound,
                        "LWMA violated 2x single-step clamp on {net:?} bits=0x{base_bits:08x} scenario={scenario}"
                    );
                }
            }
        }

        // Monotonicity property: faster solve times MUST yield <= target (harder or equal)
        // than slower solve times on an identical base difficulty.
        let mid_bits = 0x1e0f_ffff;
        let make_chain = |dt: u64| -> Vec<BlockHeader> {
            (0..30)
                .map(|i| BlockHeader {
                    version: 1,
                    prev_hash: [0; 32],
                    merkle_root: [0; 32],
                    timestamp: 1_800_000_000 + i * dt,
                    target_bits: mid_bits,
                    nonce: 0,
                })
                .collect()
        };
        let t_fast = bits_to_target(next_target_bits(&params, &make_chain(60))).unwrap();
        let t_nom = bits_to_target(next_target_bits(&params, &make_chain(300))).unwrap();
        let t_slow = bits_to_target(next_target_bits(&params, &make_chain(900))).unwrap();
        assert!(t_fast < t_nom, "faster blocks must tighten target");
        assert!(t_nom < t_slow, "slower blocks must relax target");
    }
}
