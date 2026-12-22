use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::crypto::format_address;
use scruple::p2p::{
    encode_headers, encode_hello, read_frame_with_magic, start_p2p_with_addr,
    write_frame_with_magic, DandelionConfig, NodeContext, MAX_FRAME_LEN, MSG_HEADERS, MSG_HELLO,
    MSG_PING, MSG_PONG, MSG_TX_FLUFF,
};
use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, BLOCK_VERSION};
use scruple::pow::{genesis_randomx_seed, RandomXEngine, RandomXMiner, RandomXMode};
use scruple::rpc::{
    call_rpc, read_rpc_cookie, start_rpc_with_addr, ChainInfo, MAX_RPC_BODY_LEN,
    RPC_COOKIE_FILENAME,
};
use scruple::types::{Block, BlockHeader};
use scruple::wallet::Wallet;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("scruple_it_{tag}_{}_{}", std::process::id(), nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    cond()
}

#[test]
fn multi_node_tcp_headers_first_sync_and_live_propagation() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let (bob, _) = Wallet::create_new();
    let bob_hash = bob.keys[0].addr_hash().unwrap();

    // Node A mines 3 blocks, adds a real SQIsign tx to mempool, and mines block 4.
    let mut chain_a = ChainState::new_in_memory(params);
    for _ in 0..3 {
        chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let alice_utxos = chain_a.utxos_for_addresses(&[alice_hash]);
    let tx = alice
        .build_and_sign_tx(&alice_utxos, bob_hash, 40_000_000, 100_000)
        .unwrap();
    chain_a.add_to_mempool(tx).unwrap();
    chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
    assert_eq!(chain_a.height(), 4);
    let tip4 = chain_a.tip_hash();

    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
    let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

    // Node B bootstraps from Node A via initial seed -> headers-first sync to height 4.
    let ctx_b = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![addr_a.to_string()],
    );
    let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

    assert!(
        wait_until(Duration::from_secs(20), || {
            ctx_b.chain.lock().unwrap().height() == 4
        }),
        "Node B failed to sync to height 4"
    );
    assert_eq!(ctx_b.chain.lock().unwrap().tip_hash(), tip4);
    let bob_utxos_b = ctx_b.chain.lock().unwrap().utxos_for_addresses(&[bob_hash]);
    assert_eq!(bob_utxos_b.len(), 1);
    assert_eq!(bob_utxos_b[0].1.output.amount, 40_000_000);

    // Node C connects to Node B dynamically via `add_peer` -> syncs to height 4.
    let ctx_c = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let _addr_c = start_p2p_with_addr(Arc::clone(&ctx_c)).unwrap();
    ctx_c.add_peer(&addr_b.to_string()).unwrap();

    assert!(
        wait_until(Duration::from_secs(20), || {
            ctx_c.chain.lock().unwrap().height() == 4
        }),
        "Node C failed to sync to height 4"
    );
    assert_eq!(ctx_c.chain.lock().unwrap().tip_hash(), tip4);

    // Node A mines block 5 and broadcasts -> propagates live across persistent sessions to B and C!
    let (blk5, h5, _) = ctx_a
        .chain
        .lock()
        .unwrap()
        .mine_one_block(alice_hash, &mut pow)
        .unwrap();
    assert_eq!(h5, 5);
    let tip5 = blk5.header.block_hash();
    ctx_a.broadcast_block(&blk5);

    assert!(
        wait_until(Duration::from_secs(15), || {
            ctx_b.chain.lock().unwrap().tip_hash() == tip5
                && ctx_c.chain.lock().unwrap().tip_hash() == tip5
        }),
        "Block 5 did not propagate to B and C"
    );

    ctx_c.shutdown();
    ctx_b.shutdown();
    ctx_a.shutdown();
}

#[test]
fn peer_ban_scoring_on_invalid_pow_malformed_frames_and_bad_sqisign() {
    let params = NetworkParams::for_network(Network::Devnet);
    let local_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // Case 1: Invalid PoW header bans peer IP and drops subsequent connections.
    {
        let chain = ChainState::new_in_memory(params);
        let gen_hash = chain.tip_hash();
        let gen_ts = chain.get_header_by_height(0).unwrap().timestamp;
        let expected_bits = chain.next_target_bits();
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, gen_hash, ""),
        )
        .unwrap();

        // Find a header with valid target_bits that DEFINITELY fails RandomX PoW.
        let mut pow = RandomXEngine::new();
        let seed = genesis_randomx_seed(&params);
        let mut bad_hdr = BlockHeader {
            version: BLOCK_VERSION,
            prev_hash: gen_hash,
            merkle_root: [0x55; 32],
            timestamp: gen_ts + 300,
            target_bits: expected_bits,
            nonce: 0,
        };
        while pow.verify_header(seed, &bad_hdr).unwrap() {
            bad_hdr.nonce += 1;
        }
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HEADERS,
            &encode_headers(&[bad_hdr]),
        )
        .unwrap();

        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(local_ip)));
        assert_eq!(ctx.ban_count(), 1);

        // Subsequent TCP connection from the banned IP must be immediately closed without HELLO.
        let mut stream2 = TcpStream::connect(addr).unwrap();
        stream2
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(read_frame_with_magic(&mut stream2, params.p2p_magic).is_err());

        ctx.shutdown();
    }

    // Case 2: Oversized P2P frame length header (> MAX_FRAME_LEN) bans immediately without OOM.
    {
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );

        let mut oversized_hdr = [0u8; 9];
        oversized_hdr[0..4].copy_from_slice(&params.p2p_magic);
        oversized_hdr[4] = MSG_PING;
        oversized_hdr[5..9].copy_from_slice(&((MAX_FRAME_LEN as u32) + 1).to_le_bytes());
        stream.write_all(&oversized_hdr).unwrap();
        stream.flush().unwrap();

        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(local_ip)));
        ctx.shutdown();
    }

    // Case 3: Bad SQIsign signature in MSG_TX_FLUFF bans peer, while benign missing-UTXO tx does NOT.
    {
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (mut alice, _) = Wallet::create_new();
        let alice_hash = alice.keys[0].addr_hash().unwrap();
        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let utxos = chain.utxos_for_addresses(&[alice_hash]);
        let valid_tx = alice
            .build_and_sign_tx(&utxos, [0x77; 32], 40_000_000, 100_000)
            .unwrap();

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(3, [0u8; 32], ""),
        )
        .unwrap();

        // First send a benign missing-UTXO tx -> must NOT ban or add misbehavior score.
        let mut missing_utxo_tx = valid_tx.clone();
        missing_utxo_tx.inputs[0].height = 999;
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_TX_FLUFF,
            &missing_utxo_tx.to_bytes(),
        )
        .unwrap();
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_PING,
            &42u64.to_le_bytes(),
        )
        .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_PONG
        );
        assert_eq!(ctx.misbehavior_score(local_ip), 0);
        assert!(!ctx.is_banned(local_ip));

        // Now corrupt the compressed SQIsign signature bytes on the valid UTXO -> MUST ban!
        let mut bad_sig_tx = valid_tx;
        match &mut bad_sig_tx.auth[0] {
            scruple::types::TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
            other => panic!("expected SingleSig auth, got {other:?}"),
        }
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_TX_FLUFF,
            &bad_sig_tx.to_bytes(),
        )
        .unwrap();

        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(local_ip)));
        ctx.shutdown();
    }
}

#[test]
fn live_tcp_dandelion_stem_and_embargo_fluff_propagation() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    // Shared 3-block chain so all nodes can validate Alice's transaction.
    let mut chain_origin = ChainState::new_in_memory(params);
    let mut chain_peer_a = ChainState::new_in_memory(params);
    let mut chain_peer_b = ChainState::new_in_memory(params);
    for _ in 0..3 {
        let (blk, _, _) = chain_origin.mine_one_block(alice_hash, &mut pow).unwrap();
        chain_peer_a.add_block(blk.clone(), &mut pow).unwrap();
        chain_peer_b.add_block(blk, &mut pow).unwrap();
    }

    let utxos = chain_origin.utxos_for_addresses(&[alice_hash]);
    let tx = alice
        .build_and_sign_tx(&utxos, [0x99; 32], 40_000_000, 100_000)
        .unwrap();
    let txid = tx.txid();

    // Configure Peer A and Peer B as stem black-holes (stem_probability = 1.0, very long embargo)
    // so they won't fluff back to Origin — forcing Origin's embargo timer to fire and fluff!
    let ctx_a = NodeContext::new(chain_peer_a, "127.0.0.1:0".into(), vec![]);
    ctx_a.set_dandelion_config(DandelionConfig {
        epoch_duration: Duration::from_secs(600),
        embargo_duration: Duration::from_secs(60),
        stem_probability: 1.0,
    });
    let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

    let ctx_b = NodeContext::new(chain_peer_b, "127.0.0.1:0".into(), vec![]);
    ctx_b.set_dandelion_config(DandelionConfig {
        epoch_duration: Duration::from_secs(600),
        embargo_duration: Duration::from_secs(60),
        stem_probability: 1.0,
    });
    let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

    // Origin connects to both Peer A and Peer B, with a short 250ms embargo timer.
    let ctx_origin = NodeContext::new(
        chain_origin,
        "127.0.0.1:0".into(),
        vec![addr_a.to_string(), addr_b.to_string()],
    );
    ctx_origin.set_dandelion_config(DandelionConfig {
        epoch_duration: Duration::from_secs(600),
        embargo_duration: Duration::from_millis(250),
        stem_probability: 1.0,
    });
    let _addr_o = start_p2p_with_addr(Arc::clone(&ctx_origin)).unwrap();

    assert!(
        wait_until(Duration::from_secs(5), || {
            ctx_origin.connected_peer_count() == 2
        }),
        "Origin did not connect to both peers"
    );

    // Originate tx in Dandelion++ stem phase.
    ctx_origin
        .chain
        .lock()
        .unwrap()
        .add_to_mempool(tx.clone())
        .unwrap();
    ctx_origin.relay_tx(&tx, true);

    // Initially it enters stem_pool (not yet fluffed) and reaches ONLY the single stem peer.
    assert_eq!(ctx_origin.dandelion_stem_pool_len(), 1);
    assert!(!ctx_origin.dandelion_is_fluffed(&txid));

    // After embargo (250ms) + maintenance loop tick (200ms), Origin automatically fluff-broadcasts
    // so BOTH Peer A and Peer B have the transaction in their mempools!
    assert!(
        wait_until(Duration::from_secs(4), || {
            ctx_origin.dandelion_is_fluffed(&txid)
                && ctx_a.chain.lock().unwrap().mempool_contains(&txid)
                && ctx_b.chain.lock().unwrap().mempool_contains(&txid)
        }),
        "Dandelion++ embargo did not fluff tx to all peers"
    );
    assert_eq!(ctx_origin.dandelion_stem_pool_len(), 0);

    ctx_origin.shutdown();
    ctx_b.shutdown();
    ctx_a.shutdown();
}

#[test]
fn rpc_cookie_authentication_and_full_endpoint_suite() {
    let dir = temp_dir("rpc_suite");
    let params = NetworkParams::for_network(Network::Devnet);
    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // Verify `.cookie` file contents and 0600 permissions.
    assert_eq!(cookie.len(), 64);
    assert_eq!(read_rpc_cookie(&dir).unwrap(), cookie);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(RPC_COOKIE_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 1. Missing and wrong cookies rejected with unauthorized.
    let err_missing = call_rpc(&addr_str, "info", serde_json::json!({}), None).unwrap_err();
    assert!(err_missing.contains("unauthorized"));
    let err_wrong = call_rpc(
        &addr_str,
        "info",
        serde_json::json!({}),
        Some(&"ff".repeat(32)),
    )
    .unwrap_err();
    assert!(err_wrong.contains("unauthorized"));

    // 2. Non-POST method rejected with 405; oversized body rejected with 413.
    {
        let mut s = TcpStream::connect(rpc_addr).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 405"));
    }
    {
        let mut s = TcpStream::connect(rpc_addr).unwrap();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nX-Scruple-Cookie: {cookie}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_RPC_BODY_LEN + 1
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 413"));
    }

    // 3. Valid cookie unlocks full RPC surface: mine (2 threads), info, utxos, get_block,
    //    get_block_template, submit_block, submit_tx, mempool, peers, ban_list.
    let (mut alice, _) = Wallet::create_new();
    let alice_addr = alice.keys[0].address.clone();
    let alice_hash_hex = alice.keys[0].addr_hash_hex.clone();
    let (bob, _) = Wallet::create_new();
    let bob_hash = bob.keys[0].addr_hash().unwrap();

    let mined = call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": alice_addr, "blocks": 3, "threads": 2, "full_mem": false }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(mined["mined"].as_array().unwrap().len(), 3);

    let info: ChainInfo = serde_json::from_value(
        call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
    )
    .unwrap();
    assert_eq!(info.height, 3);
    assert_eq!(info.utxo_count, 3);

    // Fetch Alice's UTXOs via RPC and submit a real SQIsign tx via `submit_tx`.
    let utxos_val = call_rpc(
        &addr_str,
        "utxos",
        serde_json::json!({ "addr_hashes": [alice_hash_hex] }),
        Some(&cookie),
    )
    .unwrap();
    let rpc_utxos: Vec<scruple::rpc::SpendableUtxo> = serde_json::from_value(utxos_val).unwrap();
    let mature: Vec<_> = rpc_utxos
        .into_iter()
        .filter(|u| u.mature)
        .map(|u| (u.outpoint, u.utxo))
        .collect();
    assert!(!mature.is_empty());

    let tx = alice
        .build_and_sign_tx(&mature, bob_hash, 40_000_000, 100_000)
        .unwrap();
    let sub_tx = call_rpc(
        &addr_str,
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(tx.to_bytes()) }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(sub_tx["txid"], hex::encode(tx.txid()));

    let mp = call_rpc(&addr_str, "mempool", serde_json::json!({}), Some(&cookie)).unwrap();
    assert_eq!(mp["count"], 1);

    // Mine block 4 externally via `get_block_template` + `RandomXMiner` (2 threads) + `submit_block`!
    let tpl = call_rpc(
        &addr_str,
        "get_block_template",
        serde_json::json!({ "address": format_address(ADDR_VERSION_SQISIGN_L1, &bob_hash) }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(tpl["height"], 4);
    assert_eq!(tpl["tx_count"], 2); // coinbase + Alice's mempool tx!

    let seed: [u8; 32] = hex::decode(tpl["seed_hash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut block =
        Block::from_bytes(&hex::decode(tpl["block_hex"].as_str().unwrap()).unwrap()).unwrap();
    let mut miner = RandomXMiner::new(RandomXMode::Light);
    let cancel = Arc::new(AtomicBool::new(false));
    let counter = Arc::new(AtomicU64::new(0));
    let (solved_hdr, _) = miner
        .mine_header(seed, block.header.clone(), 2, cancel, Arc::clone(&counter))
        .unwrap()
        .unwrap();
    assert!(counter.load(Ordering::Relaxed) >= 1);
    block.header = solved_hdr;

    let sub_blk = call_rpc(
        &addr_str,
        "submit_block",
        serde_json::json!({ "block_hex": hex::encode(block.to_bytes()) }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(sub_blk["height"], 4);
    assert_eq!(sub_blk["became_tip"], true);

    let blk4 = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 4 }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(blk4["tx_count"], 2);

    let bans = call_rpc(&addr_str, "ban_list", serde_json::json!({}), Some(&cookie)).unwrap();
    assert!(bans.as_array().unwrap().is_empty());

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multithreaded_randomx_mining_and_cancellation() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);

    // Multi-threaded mining via `ChainState::mine_one_block_mt` with 4 threads.
    let cancel = Arc::new(AtomicBool::new(false));
    let counter = Arc::new(AtomicU64::new(0));
    let (blk, h) = chain
        .mine_one_block_mt(
            [0x12; 32],
            4,
            false,
            Arc::clone(&cancel),
            Arc::clone(&counter),
        )
        .unwrap()
        .expect("4-thread light mining should find devnet block");
    assert_eq!(h, 1);
    assert!(counter.load(Ordering::Relaxed) >= 1);

    // Independent Light verifier agrees on PoW validity.
    let mut verifier = RandomXEngine::new();
    let seed = genesis_randomx_seed(&params);
    assert!(verifier.verify_header(seed, &blk.header).unwrap());

    // Pre-cancelled mine returns Ok(None) immediately without mutating chain height.
    cancel.store(true, Ordering::SeqCst);
    let none = chain
        .mine_one_block_mt([0x12; 32], 4, false, cancel, counter)
        .unwrap();
    assert!(none.is_none());
    assert_eq!(chain.height(), 1);
}
