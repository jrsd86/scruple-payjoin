//! Interactive devnet experiment. One session per disposable wallet pair.
mod proof;
pub use proof::SignedOffer;
use scruple::{
    chain::ChainState,
    crypto::{address_hash_from_pubkey, verify_signature},
    params::{Network, DUST_FLOOR},
    types::{OutPoint, Output, Transaction},
    wallet::{PartialInput, PartialTx, Wallet},
};
use serde::{Deserialize, Serialize};
pub type Result<T> = std::result::Result<T, String>;
type Address = [u8; 32];
pub const MAX_FEE: u64 = 1000;
pub const RATE: u64 = scruple::params::MIN_RELAY_FEE_PER_BYTE;
fn ensure(ok: bool, msg: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(msg.into())
    }
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub session: [u8; 32],
    pub sender: PartialInput,
    pub change: Address,
    pub destination: Address,
    pub amount: u64,
    pub fee: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub session: [u8; 32],
    pub draft: PartialTx,
}

pub fn lookup(c: &ChainState, op: OutPoint) -> Result<PartialInput> {
    ensure(c.params.network == Network::Devnet, "devnet only")?;
    let utxo = c.get_utxo(&op).ok_or("spent or missing")?;
    ensure(utxo.output.addr_version == 1, "single key only")?;
    ensure(
        !utxo.is_coinbase
            || c.height().saturating_add(1) >= op.height.saturating_add(c.params.coinbase_maturity),
        "immature",
    )?;
    ensure(
        !c.mempool_txs().iter().any(|t| t.inputs.contains(&op)),
        "pending",
    )?;
    Ok(PartialInput { outpoint: op, utxo })
}
fn body(c: &ChainState, o: &Offer, r: &PartialInput) -> Result<PartialTx> {
    ensure(
        lookup(c, o.sender.outpoint)? == o.sender && lookup(c, r.outpoint)? == *r,
        "stale prevout",
    )?;
    let (fee, draft) = priced_body(o, r)?;
    ensure(o.fee == fee, "unexpected fee")?;
    Ok(draft)
}

impl Offer {
    /// Price the two-input profile before creating the possession proof.
    /// Both signing paths recheck the prevouts and recompute the fee locally.
    pub fn priced(mut self, receiver: &PartialInput) -> Result<Self> {
        self.fee = priced_body(&self, receiver)?.0;
        Ok(self)
    }
}
fn priced_body(o: &Offer, r: &PartialInput) -> Result<(u64, PartialTx)> {
    let mut addrs = vec![
        o.sender.utxo.output.addr_hash,
        r.utxo.output.addr_hash,
        o.change,
        o.destination,
    ];
    addrs.sort();
    addrs.dedup();
    ensure(
        addrs.len() == 4 && o.sender.outpoint != r.outpoint,
        "address or input reuse",
    )?;
    ensure(o.amount >= DUST_FLOOR, "payment too small")?;
    let a = o.sender.utxo.output.amount;
    let b = r.utxo.output.amount;
    a.checked_add(b).ok_or("input overflow")?;
    // The unsigned transaction already encodes a one-byte authorization count.
    // Two distinct single-key authorizations keep that count one byte wide.
    let mut fee = 0;
    let mut previous = None;
    for _ in 0..4 {
        let change = a
            .checked_sub(o.amount)
            .and_then(|v| v.checked_sub(fee))
            .ok_or("insufficient")?;
        ensure(change >= DUST_FLOOR, "dust change")?;
        let mut outputs = vec![
            Output::new_v1(o.change, change),
            Output::new_v1(o.destination, b.checked_add(o.amount).ok_or("overflow")?),
        ];
        outputs.sort();
        let mut spent_inputs = vec![o.sender.clone(), r.clone()];
        spent_inputs.sort_by_key(|i| i.outpoint);
        let draft = PartialTx {
            spent_inputs,
            outputs,
            multisig_descriptors: vec![],
            signatures: vec![],
        };
        let bytes = draft.unsigned_tx().to_bytes().len() + 2 * scruple::types::MIN_TX_AUTH_BYTES;
        let required = (bytes as u64).checked_mul(RATE).ok_or("fee overflow")?;
        ensure(required <= MAX_FEE, "fee cap")?;
        if required == fee {
            return Ok((fee, draft));
        }
        // At a LEB128 width boundary, a one-grain reduction can increase
        // the serialized length by one. Match the pinned wallet's valid
        // two-output candidate only after observing that exact two-cycle.
        if let Some((prior_fee, prior_draft)) = previous.take() {
            if required == prior_fee && fee.checked_add(1) == Some(required) {
                return Ok((prior_fee, prior_draft));
            }
        }
        previous = Some((fee, draft));
        fee = required;
    }
    Err("unstable fee".into())
}
fn ownership(
    w: &Wallet,
    own: Address,
    other: Address,
    receive: Address,
    foreign: Address,
) -> Result<()> {
    let keys = w.address_hashes().map_err(err)?;
    ensure(
        keys.contains(&own)
            && keys.contains(&receive)
            && !keys.contains(&other)
            && !keys.contains(&foreign),
        "wallet ownership",
    )
}
/// The receiver pins the invoice, sender input and session locally before accepting.
pub struct Receiver {
    expected: Offer,
    coin: PartialInput,
}
impl Receiver {
    pub fn new(expected: Offer, coin: PartialInput) -> Self {
        Self { expected, coin }
    }
    pub fn respond(self, c: &ChainState, w: &Wallet, signed: &SignedOffer) -> Result<Reply> {
        ensure(c.params.network == Network::Devnet, "devnet only")?;
        let offer = &signed.offer;
        ensure(*offer == self.expected, "unexpected offer")?;
        signed.verify(c.tip_hash())?;
        let mut draft = body(c, offer, &self.coin)?;
        ownership(
            w,
            self.coin.utxo.output.addr_hash,
            offer.sender.utxo.output.addr_hash,
            offer.destination,
            offer.change,
        )?;
        ensure(
            draft.sign_with_wallet(w).map_err(err)? == 1,
            "receiver signature count",
        )?;
        Ok(Reply {
            session: offer.session,
            draft,
        })
    }
}
/// Consumed on the first attempt. Verify the other signature before signing locally.
pub struct Sender(Offer);
impl Sender {
    pub fn new(offer: Offer) -> Self {
        Self(offer)
    }
    pub fn finish(self, c: &ChainState, w: &Wallet, reply: Reply) -> Result<Transaction> {
        let o = &self.0;
        let mut p = reply.draft;
        ensure(
            reply.session == o.session && p.spent_inputs.len() == 2 && p.signatures.len() == 1,
            "session or counts",
        )?;
        let r = p
            .spent_inputs
            .iter()
            .find(|i| i.outpoint != o.sender.outpoint)
            .ok_or("missing receiver")?;
        let expected = body(c, o, r)?;
        let quoted_bytes =
            expected.unsigned_tx().to_bytes().len() + 2 * scruple::types::MIN_TX_AUTH_BYTES;
        let addr = r.utxo.output.addr_hash;
        ownership(
            w,
            o.sender.utxo.output.addr_hash,
            addr,
            o.change,
            o.destination,
        )?;
        ensure(
            p.outputs == expected.outputs
                && p.spent_inputs == expected.spent_inputs
                && p.multisig_descriptors.is_empty(),
            "unexpected proposal",
        )?;
        let s = &p.signatures[0];
        let mut pk = [0; 83];
        let mut sig = [0; 176];
        hex::decode_to_slice(&s.pubkey_hex, &mut pk).map_err(err)?;
        hex::decode_to_slice(&s.sig_hex, &mut sig).map_err(err)?;
        ensure(
            s.addr_hash_hex == hex::encode(addr) && address_hash_from_pubkey(&pk) == addr,
            "wrong signer",
        )?;
        verify_signature(&pk, &expected.sighash().map_err(err)?, &sig).map_err(err)?;
        ensure(
            p.sign_with_wallet(w).map_err(err)? == 1,
            "sender signature count",
        )?;
        let tx = p.finalize().map_err(err)?;
        ensure(
            ChainState::validate_tx(&c.params, &tx, &c.utxos(), c.height() + 1).map_err(err)?
                == o.fee
                && tx.to_bytes().len() == quoted_bytes
                && (quoted_bytes as u64)
                    .checked_mul(RATE)
                    .is_some_and(|min| o.fee >= min && o.fee - min <= 1),
            "bad fee",
        )?;
        c.preflight_mempool_tx(&tx).map_err(err)?;
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::{params::NetworkParams, pow::RandomXEngine};
    #[test]
    fn reject_external_networks() {
        for n in [Network::Mainnet, Network::Testnet] {
            let c = ChainState::new_in_memory(NetworkParams::for_network(n));
            assert_eq!(
                lookup(
                    &c,
                    OutPoint {
                        height: 1,
                        tx_index: 0,
                        out_index: 0
                    }
                )
                .unwrap_err(),
                "devnet only"
            );
        }
    }
    #[test]
    fn two_party_policy_and_fork() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut c = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (mut a, mut b) = (Wallet::default(), Wallet::default());
        let key = a.new_address();
        let ah = key.addr_hash().unwrap();
        let bh = b.new_address().addr_hash().unwrap();
        let op = |height| OutPoint {
            height,
            tx_index: 0,
            out_index: 0,
        };
        c.mine_one_block(bh, &mut pow).unwrap();
        assert_eq!(lookup(&c, op(1)).unwrap_err(), "immature");
        c.mine_one_block(ah, &mut pow).unwrap();
        c.mine_one_block([42; 32], &mut pow).unwrap();
        let coin = lookup(&c, op(1)).unwrap();
        let o = Offer {
            fee: 0,
            session: rand::random(),
            sender: lookup(&c, op(2)).unwrap(),
            amount: 50000,
            change: a.new_address().addr_hash().unwrap(),
            destination: b.new_address().addr_hash().unwrap(),
        }
        .priced(&coin)
        .unwrap();
        let respond = |expected: &Offer, actual: &Offer| {
            let signed = SignedOffer::new(actual.clone(), c.tip_hash(), &key).unwrap();
            Receiver::new(expected.clone(), coin.clone()).respond(&c, &b, &signed)
        };
        for fee in [0, o.fee - 1, o.fee + 1, MAX_FEE, u64::MAX] {
            let mut changed = o.clone();
            changed.fee = fee;
            assert!(respond(&changed, &changed).is_err());
        }
        let mut boundary = o.clone();
        for (remainder, expected_fee) in [(16985, 602), (16986, 603), (16987, 603)] {
            boundary.amount = 100_000_000 - remainder;
            assert_eq!(boundary.clone().priced(&coin).unwrap().fee, expected_fee);
        }
        boundary.amount = 99_994_398;
        assert_eq!(boundary.clone().priced(&coin).unwrap().fee, 602);
        boundary.amount += 1;
        assert!(boundary.priced(&coin).is_err());
        let stale = SignedOffer::new(o.clone(), [0; 32], &key).unwrap();
        let receiver = || Receiver::new(o.clone(), coin.clone());
        assert!(receiver().respond(&c, &b, &stale).is_err());
        let valid = SignedOffer::new(o.clone(), c.tip_hash(), &key).unwrap();
        let mut wire = serde_json::to_value(&valid).unwrap();
        wire["sig"] = serde_json::json!("");
        let empty = serde_json::from_value(wire).unwrap();
        assert!(receiver().respond(&c, &b, &empty).is_err());
        assert!(serde_json::from_value::<SignedOffer>(serde_json::to_value(&o).unwrap()).is_err());
        let mut altered = valid;
        altered.offer.amount += 1;
        assert!(Receiver::new(altered.offer.clone(), coin.clone())
            .respond(&c, &b, &altered)
            .is_err());
        let mut wrong = o.clone();
        wrong.amount += 1;
        assert!(respond(&o, &wrong).is_err());
        for amount in [0, 4999, 99_998_999, u64::MAX] {
            let mut bad = o.clone();
            bad.amount = amount;
            assert!(respond(&bad, &bad).is_err());
        }
        let mut bad = o.clone();
        bad.destination = ah;
        assert!(respond(&bad, &bad).is_err());
        let good = respond(&o, &o).unwrap();
        let finish = |p| Sender::new(o.clone()).finish(&c, &a, p);
        assert!(Sender::new(o.clone()).finish(&c, &b, good.clone()).is_err());
        for i in 0..13 {
            let mut bad = good.clone();
            let p = &mut bad.draft;
            match i {
                0 => bad.session[0] ^= 1,
                1 => p.outputs[0].amount -= 1,
                2 => p.outputs[1].addr_hash[0] ^= 1,
                3 => p.spent_inputs.swap(0, 1),
                4 => p.spent_inputs[1] = p.spent_inputs[0].clone(),
                5 => p.spent_inputs[0].utxo.txid[0] ^= 1,
                6 => p.signatures.clear(),
                7 => p.signatures[0].sig_hex = "00".repeat(176),
                8 => p.signatures[0].addr_hash_hex = hex::encode(ah),
                9 => p.outputs.push(p.outputs[0].clone()),
                10 => p.spent_inputs[0].utxo.output.amount += 1,
                11 => p.signatures.push(p.signatures[0].clone()),
                _ => p.spent_inputs.pop().map(|_| ()).unwrap(),
            }
            assert!(finish(bad).is_err(), "accepted bad case {i}");
        }
        // A fresh valid receiver signature still cannot authorize a larger debit.
        let mut altered = good.clone();
        altered
            .draft
            .outputs
            .iter_mut()
            .find(|x| x.addr_hash == o.change)
            .unwrap()
            .amount -= 500;
        altered.draft.signatures.clear();
        assert_eq!(altered.draft.sign_with_wallet(&b).unwrap(), 1);
        assert_eq!(finish(altered).unwrap_err(), "unexpected proposal");
        let tx = finish(good.clone()).unwrap();
        let conflict = a
            .build_and_sign_tx(
                &[(op(2), o.sender.utxo.clone())],
                o.destination,
                60000,
                MAX_FEE,
            )
            .unwrap();
        c.add_to_mempool(conflict).unwrap();
        assert_eq!(
            Sender::new(o.clone())
                .finish(&c, &a, good.clone())
                .unwrap_err(),
            "pending"
        );
        assert!(c.add_to_mempool(tx.clone()).is_err());
        let mut fork = ChainState::new_in_memory(params);
        for _ in 0..4 {
            let (block, _, _) = fork.mine_one_block([43; 32], &mut pow).unwrap();
            c.add_block(block, &mut pow).unwrap();
        }
        assert_eq!(c.tip_hash(), fork.tip_hash());
        assert!(Sender::new(o.clone()).finish(&c, &a, good.clone()).is_err());
        assert!(c.add_to_mempool(tx).is_err());
    }
}
