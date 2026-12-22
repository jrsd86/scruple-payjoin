//! Possession proof for a disposable sender key in the devnet demo.
use super::{ensure, err, Offer, Result, RATE};
type Hash = [u8; 32];
use scruple::{
    crypto::{address_hash_from_pubkey, blake3_domain, sign_message, verify_signature},
    wallet::KeyRecord,
};

use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOffer {
    pub offer: Offer,
    pk: String,
    sig: String,
}
fn digest(o: &Offer, tip: Hash) -> Hash {
    let p = &o.sender;
    let u = &p.utxo;
    let mut data = Vec::new();
    for h in [
        tip,
        o.session,
        o.change,
        o.destination,
        u.txid,
        u.output.addr_hash,
    ] {
        data.extend(h);
    }
    data.extend(p.outpoint.height.to_le_bytes());
    data.extend(p.outpoint.tx_index.to_le_bytes());
    data.extend(p.outpoint.out_index.to_le_bytes());
    data.extend([u.output.addr_version, u.is_coinbase as u8]);
    for v in [u.output.amount, o.amount, o.fee, RATE] {
        data.extend(v.to_le_bytes());
    }
    blake3_domain(b"scruple-payjoin-devnet-offer-v3", &data)
}
impl SignedOffer {
    pub fn new(o: Offer, tip: Hash, k: &KeyRecord) -> Result<Self> {
        ensure(
            k.addr_hash().map_err(err)? == o.sender.utxo.output.addr_hash,
            "sender key mismatch",
        )?;
        let secret = zeroize::Zeroizing::new(k.secret_key_bytes().map_err(err)?);
        let sig = sign_message(&secret, &digest(&o, tip)).map_err(err)?;
        Ok(Self {
            offer: o,
            pk: hex::encode(k.pubkey_bytes().map_err(err)?),
            sig: hex::encode(sig),
        })
    }
    pub(crate) fn verify(&self, tip: Hash) -> Result<()> {
        let mut pk = [0; 83];
        let mut sig = [0; 176];
        hex::decode_to_slice(&self.pk, &mut pk).map_err(err)?;
        hex::decode_to_slice(&self.sig, &mut sig).map_err(err)?;
        ensure(
            address_hash_from_pubkey(&pk) == self.offer.sender.utxo.output.addr_hash,
            "wrong proof key",
        )?;
        verify_signature(&pk, &digest(&self.offer, tip), &sig).map_err(err)?;
        Ok(())
    }
}
#[test]
fn proof_binds_tip_session_and_terms() {
    use scruple::{
        types::{OutPoint, Output, Utxo},
        wallet::{PartialInput, Wallet},
    };
    let k = Wallet::default().new_address();
    let o = Offer {
        fee: 604,
        session: [1; 32],
        change: [2; 32],
        destination: [3; 32],
        amount: 40000,
        sender: PartialInput {
            outpoint: OutPoint {
                height: 1,
                tx_index: 0,
                out_index: 0,
            },
            utxo: Utxo {
                output: Output::new_v1(k.addr_hash().unwrap(), 100000000),
                txid: [4; 32],
                is_coinbase: true,
            },
        },
    };
    let mut p = SignedOffer::new(o.clone(), [5; 32], &k).unwrap();
    p.verify([5; 32]).unwrap();
    assert!(p.verify([6; 32]).is_err());
    for n in 0..7 {
        p.offer = o.clone();
        match n {
            0 => p.offer.session[0] ^= 1,
            1 => p.offer.amount += 1,
            2 => p.offer.change[1] ^= 1,
            3 => p.offer.destination[1] ^= 1,
            4 => p.offer.sender.outpoint.height += 1,
            5 => p.offer.fee += 1,
            _ => p.offer.sender.utxo.txid[0] ^= 1,
        }
        assert!(p.verify([5; 32]).is_err());
    }
}
