// Compare alternative, unbroadcast spends on one disposable devnet snapshot.
use scruple::{
    chain::ChainState,
    params::{Network, NetworkParams},
    pow::RandomXEngine,
    types::{OutPoint, Transaction},
    wallet::Wallet,
};
use scruple_payjoin::{lookup, Offer, Receiver, Sender, SignedOffer};

const UNIT: u64 = 100_000_000;

fn values(tx: &Transaction) -> Vec<u64> {
    let mut v: Vec<_> = tx.outputs.iter().map(|x| x.amount).collect();
    v.sort_unstable();
    v
}

#[test]
fn alternative_spends_on_the_same_devnet_snapshot() {
    let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let mut pow = RandomXEngine::new();
    let (mut alice, mut bob) = (Wallet::default(), Wallet::default());
    let key = alice.new_address();
    for addr in [
        key.addr_hash().unwrap(),
        bob.new_address().addr_hash().unwrap(),
        alice.new_address().addr_hash().unwrap(),
        [41; 32],
    ] {
        chain.mine_one_block(addr, &mut pow).unwrap();
    }
    let coin = |height| {
        lookup(
            &chain,
            OutPoint {
                height,
                tx_index: 0,
                out_index: 0,
            },
        )
        .unwrap()
    };
    let (a, b, extra) = (coin(1), coin(2), coin(3));
    let spendable = [
        (a.outpoint, a.utxo.clone()),
        (extra.outpoint, extra.utxo.clone()),
    ];
    for amount in [5_000, 10_000_000, 49_999_500, 99_983_014, 99_994_000] {
        let offer = Offer {
            fee: 0,
            session: rand::random(),
            sender: a.clone(),
            amount,
            destination: bob.new_address().addr_hash().unwrap(),
            change: alice.new_address().addr_hash().unwrap(),
        }
        .priced(&b)
        .unwrap();
        let signed = SignedOffer::new(offer.clone(), chain.tip_hash(), &key).unwrap();
        let reply = Receiver::new(offer.clone(), b.clone())
            .respond(&chain, &bob, &signed)
            .unwrap();
        assert_eq!(reply.draft.signatures.len(), 1);
        let pj = Sender::new(offer.clone())
            .finish(&chain, &alice, reply)
            .unwrap();
        let mut build = |coins: &[_], value| {
            alice
                .build_and_sign_tx_coin_control(
                    coins,
                    1,
                    offer.destination,
                    Some(value),
                    1,
                    None,
                    |_| false,
                )
                .unwrap()
        };
        let (simple, simple_plan) = build(&spendable[..1], amount);
        let (control, control_plan) = build(&spendable, UNIT + amount);
        assert_eq!(offer.fee, control_plan.fee);
        let extra = u64::from(amount == 99_983_014);
        assert_eq!(offer.fee, pj.to_bytes().len() as u64 + extra);
        for tx in [&pj, &simple, &control] {
            chain.preflight_mempool_tx(tx).unwrap();
        }
        assert_eq!(simple.inputs.len(), 1);
        assert_eq!(pj.inputs.len(), 2);
        assert_eq!(control.inputs.len(), 2);
        assert_eq!(values(&pj), values(&control));
        assert_eq!(pj.auth.len(), control.auth.len());
        assert_eq!(pj.to_bytes().len(), control.to_bytes().len());
        let v = values(&pj);
        assert_eq!(v[1] - UNIT, amount);
        assert_eq!(v[0], UNIT - offer.fee - amount);
        assert_eq!(values(&simple).iter().sum::<u64>(), UNIT - simple_plan.fee);
        println!(
            "payment={amount} ordinary={:?} collaborative={v:?} two_input_control={:?} bytes={}",
            values(&simple),
            values(&control),
            pj.to_bytes().len()
        );
    }
}
