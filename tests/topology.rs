// Four independent local chains with the same observable funding positions.
use scruple::{
    chain::ChainState,
    params::{Network, NetworkParams},
    pow::RandomXEngine,
    types::OutPoint,
    wallet::Wallet,
};
use scruple_payjoin::{lookup, Offer, Receiver, Sender, SignedOffer};

#[test]
fn same_positions_different_owners() -> Result<(), Box<dyn std::error::Error>> {
    let mut pow = RandomXEngine::new();
    let op = |height| OutPoint {
        height,
        tx_index: 0,
        out_index: 0,
    };
    for role in [
        "sender_first",
        "sender_second",
        "one_owner",
        "fresh_control",
    ] {
        let mut c = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let (mut a, mut b) = (Wallet::default(), Wallet::default());
        let payer = a.new_address();
        let other = if role == "one_owner" {
            a.new_address()
        } else {
            b.new_address()
        };
        let mut addresses = [payer.addr_hash()?, other.addr_hash()?];
        if role == "sender_second" {
            addresses.swap(0, 1);
        }
        let third = if role == "fresh_control" {
            a.new_address().addr_hash()?
        } else {
            payer.addr_hash()?
        };
        for addr in [addresses[0], addresses[1], third] {
            c.mine_one_block(addr, &mut pow)?;
        }
        let destination = b.new_address().addr_hash()?;
        let tx = if role == "one_owner" {
            // Like the CLI, pass only spendable coins into wallet selection.
            let mature: Vec<_> = c
                .utxos_for_addresses(&addresses)
                .into_iter()
                .filter(|(outpoint, _)| lookup(&c, *outpoint).is_ok())
                .collect();
            assert_eq!(mature.len(), 2);
            assert!(lookup(&c, op(3)).is_err());
            let (picked, preview) =
                a.select_coins_for_fee_rate(&mature, 1, destination, Some(110_000_000), 1, None)?;
            let (standard, plan) = a.build_and_sign_tx_coin_control(
                &picked,
                1,
                destination,
                Some(110_000_000),
                1,
                None,
                |_| false,
            )?;
            c.preflight_mempool_tx(&standard)?;
            assert_eq!(preview.fee, plan.fee);
            assert_eq!(standard.to_bytes().len() as u64, plan.fee);
            assert_eq!(plan.fee, 604);
            assert_eq!(plan.change_amount, 89_999_396);
            println!(
                "rate_control fee={} change={} bytes={}",
                plan.fee,
                plan.change_amount,
                standard.to_bytes().len()
            );
            standard
        } else {
            let h = if role == "sender_second" { 2 } else { 1 };
            let offer = Offer {
                fee: 0,
                session: rand::random(),
                sender: lookup(&c, op(h))?,
                change: a.new_address().addr_hash()?,
                destination,
                amount: 10_000_000,
            }
            .priced(&lookup(&c, op(3 - h))?)?;
            let signed = SignedOffer::new(offer.clone(), c.tip_hash(), &payer)?;
            let reply =
                Receiver::new(offer.clone(), lookup(&c, op(3 - h))?).respond(&c, &b, &signed)?;
            Sender::new(offer).finish(&c, &a, reply)?
        };
        assert_eq!(tx.inputs, vec![op(1), op(2)]);
        assert_eq!(tx.auth.len(), 2);
        let mut outs: Vec<_> = tx.outputs.iter().map(|o| o.amount).collect();
        outs.sort_unstable();
        assert_eq!(outs, [89_999_396, 110_000_000]);
        assert_eq!(tx.to_bytes().len(), 604);
        c.add_to_mempool(tx.clone())?;
        c.mine_one_block([43; 32], &mut pow)?;
        assert_eq!(
            c.get_block_by_height(4).unwrap().transactions.get(1),
            Some(&tx)
        );
        // Height 3 reuses the payer address except in the fresh control. Contrast spending
        // change alone with combining it with that earlier coin.
        let change = tx
            .outputs
            .iter()
            .find(|o| o.addr_hash != destination)
            .unwrap();
        let mut pool = c.utxos_for_addresses(&[change.addr_hash]);
        assert_eq!(pool.len(), 1);
        let fresh = b.new_address().addr_hash()?;
        let (isolated, _) =
            a.build_and_sign_tx_coin_control(&pool, 1, fresh, Some(1_000_000), 1, None, |_| false)?;
        c.preflight_mempool_tx(&isolated)?;
        assert_eq!(isolated.inputs.len(), 1);
        let old = lookup(&c, op(3))?;
        let link = addresses
            .iter()
            .position(|v| *v == old.utxo.output.addr_hash)
            .map(|i| i + 1);
        assert_eq!(
            link,
            match role {
                "fresh_control" => None,
                "sender_second" => Some(2),
                _ => Some(1),
            }
        );
        pool.push((op(3), old.utxo));
        let (joined, _) =
            a.build_and_sign_tx_coin_control(&pool, 1, fresh, Some(1_000_000), 1, None, |_| false)?;
        assert_eq!(joined.inputs.len(), 2);
        assert!(joined.inputs.contains(&op(3)) && joined.inputs.contains(&pool[0].0));
        c.add_to_mempool(joined.clone())?;
        c.mine_one_block([44; 32], &mut pow)?;
        assert_eq!(
            c.get_block_by_height(5).unwrap().transactions.get(1),
            Some(&joined)
        );
        println!(
            "child isolated_inputs=1 confirmed_inputs=2 linked_height={:?}",
            link
        );
        println!("role={role} heights=1,2 confirmation=4 outputs={outs:?} signatures=2 bytes=604");
    }
    Ok(())
}
