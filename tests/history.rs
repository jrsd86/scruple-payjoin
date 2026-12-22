// Alternative spends of disposable devnet coins. No live wallet or network.
use scruple::{
    chain::ChainState,
    params::{Network, NetworkParams},
    pow::RandomXEngine,
    types::Transaction,
    wallet::Wallet,
};
use scruple_payjoin::{lookup, Offer, Receiver, Sender, SignedOffer, MAX_FEE};

fn amounts(tx: &Transaction) -> Vec<u64> {
    let mut values: Vec<_> = tx.outputs.iter().map(|o| o.amount).collect();
    values.sort_unstable();
    values
}

#[test]
fn funding_order_and_wallet_selection() -> Result<(), Box<dyn std::error::Error>> {
    let mut c = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let mut pow = RandomXEngine::new();
    let (mut a, mut b, mut f, mut g) = (
        Wallet::default(),
        Wallet::default(),
        Wallet::default(),
        Wallet::default(),
    );
    let large = a.new_address();
    let small = a.new_address();
    let other_large = b.new_address();
    let other_small = b.new_address();
    let first = f.new_address().addr_hash()?;
    let second = g.new_address().addr_hash()?;
    for addr in [
        large.addr_hash()?,
        other_large.addr_hash()?,
        first,
        second,
        [99; 32],
    ] {
        c.mine_one_block(addr, &mut pow)?;
    }
    for (w, addr, key) in [(&mut f, first, &small), (&mut g, second, &other_small)] {
        let tx = w.build_and_sign_tx(
            &c.utxos_for_addresses(&[addr]),
            key.addr_hash()?,
            28_000_000,
            MAX_FEE,
        )?;
        c.add_to_mempool(tx)?;
    }
    c.mine_one_block([100; 32], &mut pow)?;
    let coins = c.utxos_for_addresses(&[large.addr_hash()?, small.addr_hash()?]);
    assert_eq!(coins.len(), 2);
    for (from, to, p) in [
        (&small, &other_large, 7_000_000),
        (&large, &other_small, 7_000_000),
        (&large, &other_small, 71_999_000),
        (&large, &other_small, 71_999_001),
        (&large, &other_small, 80_000_000),
    ] {
        let sender = lookup(&c, c.utxos_for_addresses(&[from.addr_hash()?])[0].0)?;
        let receiver = lookup(&c, c.utxos_for_addresses(&[to.addr_hash()?])[0].0)?;
        let x = sender.utxo.output.amount;
        let y = receiver.utxo.output.amount;
        assert_eq!(x + y, 128_000_000);
        assert_ne!(sender.utxo.is_coinbase, receiver.utxo.is_coinbase);
        let offer = Offer {
            fee: 0,
            sender,
            amount: p,
            destination: b.new_address().addr_hash()?,
            change: a.new_address().addr_hash()?,
            session: rand::random(),
        }
        .priced(&receiver)?;
        let proof = SignedOffer::new(offer.clone(), c.tip_hash(), from)?;
        let reply = Receiver::new(offer.clone(), receiver).respond(&c, &b, &proof)?;
        let pj = Sender::new(offer.clone()).finish(&c, &a, reply)?;
        let (picked, preview) =
            a.select_coins_for_fee_rate(&coins, 1, offer.destination, Some(y + p), 1, None)?;
        let mut spend = |pool: &[_]| {
            a.build_and_sign_tx_coin_control(
                pool,
                1,
                offer.destination,
                Some(y + p),
                1,
                None,
                |_| false,
            )
        };
        let (ordinary, auto) = spend(&picked)?;
        let (manual, plan) = spend(&coins)?;
        assert_eq!(preview.fee, auto.fee);
        assert_eq!(offer.fee, plan.fee);
        assert_eq!(amounts(&pj), amounts(&manual));
        assert_eq!(pj.auth.len(), manual.auth.len());
        assert_eq!(pj.to_bytes().len(), manual.to_bytes().len());
        let matches = amounts(&ordinary) == amounts(&pj);
        assert_eq!(matches, ordinary.inputs.len() == 2);
        for (label, tx) in [("joint", &pj), ("auto", &ordinary), ("manual", &manual)] {
            c.preflight_mempool_tx(tx)?;
            let mut ins: Vec<u64> = tx
                .inputs
                .iter()
                .map(|i| c.get_utxo(i).unwrap().output.amount)
                .collect();
            ins.sort_unstable();
            let outs = amounts(tx);
            let fee = ins.iter().sum::<u64>() - outs.iter().sum::<u64>();
            let features = serde_json::json!({"inputs":ins,"outputs":outs,"fee":fee,
                "bytes":tx.to_bytes().len(),"signers":tx.auth.len()});
            println!("OBS {label} {features}");
        }
    }
    Ok(())
}
