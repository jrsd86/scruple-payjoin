use serde::{Deserialize, Serialize};

use crate::codec::{CodecError, CodecResult, Decoder, Encoder};
use crate::crypto::{
    address_hash_from_pubkey, blake3_domain, merkle_root, multisig_address_hash, Hash32, PK_LEN,
    SIG_LEN,
};
use crate::params::{
    ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, MAX_MULTISIG_KEYS, MAX_TX_IO,
};

/// Compact UTXO pointer: `(block_height, tx_index, out_index)` instead of 36-byte `(txid, vout)`.
/// Encodes to ~3-5 bytes on-chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
}

impl OutPoint {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_varint(self.height);
        enc.write_varint(self.tx_index as u64);
        enc.write_varint(self.out_index as u64);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let height = dec.read_varint()?;
        let tx_index = dec.read_varint_usize(u32::MAX as usize)? as u32;
        let out_index = dec.read_varint_usize(u32::MAX as usize)? as u32;
        Ok(Self {
            height,
            tx_index,
            out_index,
        })
    }
}

/// Fixed-format transaction output: no Script VM, no OP_RETURN, 1-byte versioned address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Output {
    pub addr_version: u8,
    pub addr_hash: Hash32,
    pub amount: u64,
}

impl Output {
    pub fn new(addr_version: u8, addr_hash: Hash32, amount: u64) -> Self {
        Self {
            addr_version,
            addr_hash,
            amount,
        }
    }

    pub fn new_v1(addr_hash: Hash32, amount: u64) -> Self {
        Self::new(ADDR_VERSION_SQISIGN_L1, addr_hash, amount)
    }

    pub fn new_v2(addr_hash: Hash32, amount: u64) -> Self {
        Self::new(ADDR_VERSION_MULTISIG_SQISIGN_L1, addr_hash, amount)
    }

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.addr_version);
        enc.write_bytes(&self.addr_hash);
        enc.write_varint(self.amount);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let addr_version = dec.read_u8()?;
        let addr_hash = dec.read_array::<32>()?;
        let amount = dec.read_varint()?;
        Ok(Self {
            addr_version,
            addr_hash,
            amount,
        })
    }
}

/// Minimum serialized size of any canonical `TxAuth` entry (`SingleSig`: 1 B tag + 83 B pk + 176 B sig = 260 B).
pub const MIN_TX_AUTH_BYTES: usize = 1 + PK_LEN + SIG_LEN;

/// Tagged, deduplicated authorization entry: one entry per unique `(addr_version, addr_hash)` spent.
///
/// `SingleSig` is kept inline rather than boxed because it is the common case for transactions
/// and avoids an extra heap allocation per authorization entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum TxAuth {
    /// Version 1 single-key SQIsign Level 1 authorization (wire tag `1`, fixed 260 B).
    SingleSig {
        pubkey: [u8; PK_LEN],
        sig: [u8; SIG_LEN],
    },
    /// Version 2 native M-of-N SQIsign Level 1 multisig authorization (wire tag `2`).
    Multisig {
        threshold: u8,
        pubkeys: Vec<[u8; PK_LEN]>,
        sigs: Vec<(u8, [u8; SIG_LEN])>,
    },
}

impl TxAuth {
    pub fn single_sig(pubkey: [u8; PK_LEN], sig: [u8; SIG_LEN]) -> Self {
        Self::SingleSig { pubkey, sig }
    }

    pub fn multisig(
        threshold: u8,
        pubkeys: Vec<[u8; PK_LEN]>,
        sigs: Vec<(u8, [u8; SIG_LEN])>,
    ) -> Self {
        Self::Multisig {
            threshold,
            pubkeys,
            sigs,
        }
    }

    pub fn addr_version(&self) -> u8 {
        match self {
            Self::SingleSig { .. } => ADDR_VERSION_SQISIGN_L1,
            Self::Multisig { .. } => ADDR_VERSION_MULTISIG_SQISIGN_L1,
        }
    }

    /// Derive the 32-byte address commitment hash for this authorization entry.
    pub fn addr_hash(&self) -> Hash32 {
        match self {
            Self::SingleSig { pubkey, .. } => address_hash_from_pubkey(pubkey),
            Self::Multisig {
                threshold, pubkeys, ..
            } => {
                if let Ok(h) = multisig_address_hash(*threshold, pubkeys) {
                    h
                } else {
                    // Non-panicking fallback for unvalidated in-memory structs; consensus always
                    // validates via `validate_structure()` before trusting `addr_hash()`.
                    let mut data = Vec::with_capacity(2 + pubkeys.len() * PK_LEN);
                    data.push(*threshold);
                    data.push(u8::try_from(pubkeys.len()).unwrap_or(u8::MAX));
                    for pk in pubkeys {
                        data.extend_from_slice(pk);
                    }
                    blake3_domain(b"scruple-addr-v2", &data)
                }
            }
        }
    }

    /// Validate all structural & canonical-ordering invariants on this `TxAuth` entry.
    pub fn validate_structure(&self) -> Result<(), String> {
        match self {
            Self::SingleSig { .. } => Ok(()),
            Self::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                if pubkeys.is_empty() || pubkeys.len() > MAX_MULTISIG_KEYS {
                    return Err(format!(
                        "multisig key count {} out of range 1..={MAX_MULTISIG_KEYS}",
                        pubkeys.len()
                    ));
                }
                if *threshold == 0 || (*threshold as usize) > pubkeys.len() {
                    return Err(format!(
                        "multisig threshold {threshold} out of range 1..={}",
                        pubkeys.len()
                    ));
                }
                for w in pubkeys.windows(2) {
                    if w[0] >= w[1] {
                        return Err(
                            "multisig pubkeys must be strictly sorted ascending without duplicates"
                                .into(),
                        );
                    }
                }
                if sigs.len() != *threshold as usize {
                    return Err(format!(
                        "multisig signature count {} != threshold {threshold}",
                        sigs.len()
                    ));
                }
                let n = pubkeys.len() as u8;
                for (i, (signer_idx, _)) in sigs.iter().enumerate() {
                    if *signer_idx >= n {
                        return Err(format!(
                            "multisig signer index {signer_idx} >= key count {n}"
                        ));
                    }
                    if i > 0 && sigs[i - 1].0 >= *signer_idx {
                        return Err(
                            "multisig signer indices must be strictly sorted ascending without duplicates"
                                .into(),
                        );
                    }
                }
                Ok(())
            }
        }
    }

    /// Exact serialized wire length of this `TxAuth` entry in bytes.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::SingleSig { .. } => MIN_TX_AUTH_BYTES,
            Self::Multisig { pubkeys, sigs, .. } => {
                1 + 1 + 1 + pubkeys.len() * PK_LEN + 1 + sigs.len() * (1 + SIG_LEN)
            }
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        match self {
            Self::SingleSig { pubkey, sig } => {
                enc.write_u8(ADDR_VERSION_SQISIGN_L1);
                enc.write_bytes(pubkey);
                enc.write_bytes(sig);
            }
            Self::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                enc.write_u8(ADDR_VERSION_MULTISIG_SQISIGN_L1);
                enc.write_u8(*threshold);
                enc.write_u8(u8::try_from(pubkeys.len()).unwrap_or(u8::MAX));
                for pk in pubkeys {
                    enc.write_bytes(pk);
                }
                enc.write_u8(u8::try_from(sigs.len()).unwrap_or(u8::MAX));
                for (signer_idx, sig) in sigs {
                    enc.write_u8(*signer_idx);
                    enc.write_bytes(sig);
                }
            }
        }
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let tag = dec.read_u8()?;
        match tag {
            ADDR_VERSION_SQISIGN_L1 => {
                let pubkey = dec.read_array::<PK_LEN>()?;
                let sig = dec.read_array::<SIG_LEN>()?;
                Ok(Self::SingleSig { pubkey, sig })
            }
            ADDR_VERSION_MULTISIG_SQISIGN_L1 => {
                let threshold = dec.read_u8()?;
                let n = dec.read_u8()?;
                if threshold == 0 {
                    return Err(CodecError::OutOfBounds(
                        "multisig threshold cannot be 0".into(),
                    ));
                }
                if n == 0 || (n as usize) > MAX_MULTISIG_KEYS {
                    return Err(CodecError::OutOfBounds(format!(
                        "multisig key count {n} out of range 1..={MAX_MULTISIG_KEYS}"
                    )));
                }
                if threshold > n {
                    return Err(CodecError::OutOfBounds(format!(
                        "multisig threshold {threshold} exceeds key count {n}"
                    )));
                }
                // Check remaining bytes before allocating pubkey or signature vectors.
                let min_needed = (n as usize) * PK_LEN + 1 + (threshold as usize) * (1 + SIG_LEN);
                if dec.remaining() < min_needed {
                    return Err(CodecError::UnexpectedEof);
                }
                let mut pubkeys = Vec::with_capacity(n as usize);
                for i in 0..(n as usize) {
                    let pk = dec.read_array::<PK_LEN>()?;
                    if i > 0 && pubkeys[i - 1] >= pk {
                        return Err(CodecError::OutOfBounds(
                            "multisig pubkeys must be strictly sorted ascending".into(),
                        ));
                    }
                    pubkeys.push(pk);
                }
                let m = dec.read_u8()?;
                if m != threshold {
                    return Err(CodecError::OutOfBounds(format!(
                        "multisig signature count {m} != threshold {threshold}"
                    )));
                }
                if dec.remaining() < (m as usize) * (1 + SIG_LEN) {
                    return Err(CodecError::UnexpectedEof);
                }
                let mut sigs: Vec<(u8, [u8; SIG_LEN])> = Vec::with_capacity(m as usize);
                for i in 0..(m as usize) {
                    let signer_idx = dec.read_u8()?;
                    if signer_idx >= n {
                        return Err(CodecError::OutOfBounds(format!(
                            "multisig signer index {signer_idx} >= key count {n}"
                        )));
                    }
                    if i > 0 && sigs[i - 1].0 >= signer_idx {
                        return Err(CodecError::OutOfBounds(
                            "multisig signer indices must be strictly sorted ascending".into(),
                        ));
                    }
                    let sig = dec.read_array::<SIG_LEN>()?;
                    sigs.push((signer_idx, sig));
                }
                Ok(Self::Multisig {
                    threshold,
                    pubkeys,
                    sigs,
                })
            }
            _ => Err(CodecError::OutOfBounds(format!(
                "unsupported TxAuth tag {tag}"
            ))),
        }
    }
}

/// Minimal, non-malleable, canonically-sorted UTXO transaction.
///
/// - If `coinbase_height.is_some()`: coinbase transaction (`inputs` & `auth` must be empty).
/// - Otherwise: normal spend transaction. `inputs`, `outputs`, and `auth` MUST be canonically sorted.
/// - `txid()` hashes ONLY the unsigned body (immune to SQIsign's non-SUF-CMA malleability).
/// - `wtxid()` hashes the full transaction including `auth` (committed in the block Merkle root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub coinbase_height: Option<u64>,
    pub inputs: Vec<OutPoint>,
    pub outputs: Vec<Output>,
    pub auth: Vec<TxAuth>,
}

/// Information about a referenced UTXO bound into the sighash (0 extra bytes on-chain,
/// guarantees 100% reorg safety for compact OutPoint pointers and exact fee commitment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub txid: Hash32,
    pub output: Output,
    pub is_coinbase: bool,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.coinbase_height.is_some()
    }

    pub fn new_coinbase(height: u64, reward_addr: Hash32, amount: u64) -> Self {
        Self::new_coinbase_to(height, ADDR_VERSION_SQISIGN_L1, reward_addr, amount)
    }

    pub fn new_coinbase_to(
        height: u64,
        reward_version: u8,
        reward_addr: Hash32,
        amount: u64,
    ) -> Self {
        Self {
            coinbase_height: Some(height),
            inputs: Vec::new(),
            outputs: vec![Output::new(reward_version, reward_addr, amount)],
            auth: Vec::new(),
        }
    }

    /// Encode the unsigned transaction body (used for non-malleable `txid`).
    pub fn encode_body(&self, enc: &mut Encoder) {
        match self.coinbase_height {
            Some(h) => {
                enc.write_u8(1); // coinbase flag
                enc.write_varint(h);
            }
            None => {
                enc.write_u8(0); // normal tx flag
                enc.write_varint(self.inputs.len() as u64);
                for inp in &self.inputs {
                    inp.encode(enc);
                }
            }
        }
        enc.write_varint(self.outputs.len() as u64);
        for out in &self.outputs {
            out.encode(enc);
        }
    }

    /// Full canonical binary encoding (counts 1:1 toward the 1 MB block cap).
    pub fn encode(&self, enc: &mut Encoder) {
        self.encode_body(enc);
        if !self.is_coinbase() {
            enc.write_varint(self.auth.len() as u64);
            for a in &self.auth {
                a.encode(enc);
            }
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(320);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let flag = dec.read_u8()?;
        let (coinbase_height, inputs) = match flag {
            1 => {
                let h = dec.read_varint()?;
                (Some(h), Vec::new())
            }
            0 => {
                let in_len = dec.read_varint_usize(MAX_TX_IO)?;
                let mut inputs = Vec::with_capacity(in_len.min(dec.remaining() / 3));
                for _ in 0..in_len {
                    inputs.push(OutPoint::decode(dec)?);
                }
                (None, inputs)
            }
            _ => {
                return Err(CodecError::OutOfBounds(format!(
                    "invalid tx type flag {flag}"
                )))
            }
        };

        let out_len = dec.read_varint_usize(MAX_TX_IO)?;
        let mut outputs = Vec::with_capacity(out_len.min(dec.remaining() / 34));
        for _ in 0..out_len {
            outputs.push(Output::decode(dec)?);
        }

        let auth = if coinbase_height.is_some() {
            Vec::new()
        } else {
            let auth_len = dec.read_varint_usize(MAX_TX_IO)?;
            let mut auth = Vec::with_capacity(auth_len.min(dec.remaining() / MIN_TX_AUTH_BYTES));
            for _ in 0..auth_len {
                auth.push(TxAuth::decode(dec)?);
            }
            auth
        };

        Ok(Self {
            coinbase_height,
            inputs,
            outputs,
            auth,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let tx = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(tx)
    }

    /// Non-malleable transaction ID (excludes signatures).
    pub fn txid(&self) -> Hash32 {
        let mut enc = Encoder::with_capacity(128);
        self.encode_body(&mut enc);
        blake3_domain(b"scruple-txid-v1", enc.as_slice())
    }

    /// Full transaction hash including signatures (committed in block header).
    pub fn wtxid(&self) -> Hash32 {
        let bytes = self.to_bytes();
        blake3_domain(b"scruple-wtxid-v1", &bytes)
    }

    /// Reorg-safe signature hash: binds `txid` AND the exact `(txid, amount, addr)` of every
    /// spent UTXO into the signed message at 0 extra bytes on-chain.
    pub fn sighash(&self, spent_utxos: &[Utxo]) -> Hash32 {
        assert_eq!(self.inputs.len(), spent_utxos.len());
        let mut enc = Encoder::with_capacity(64 + spent_utxos.len() * 48);
        enc.write_bytes(&self.txid());
        for u in spent_utxos {
            enc.write_bytes(&u.txid);
            u.output.encode(&mut enc);
        }
        blake3_domain(b"scruple-sighash-v1", enc.as_slice())
    }
}

/// Maximum number of output-ownership shrink proofs allowed in a single off-chain `TxBump`.
pub const MAX_RBF_SHRINK_PROOFS: usize = 4;

/// Domain-separated sighash for an off-chain Ownership-Proven FSS-RBF output shrink proof:
/// proves that the private key(s) controlling an output in `old_txid` explicitly authorize
/// reducing or removing that output in replacement transaction `new_txid`.
pub fn rbf_shrink_sighash(old_txid: &Hash32, new_txid: &Hash32) -> Hash32 {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(old_txid);
    data[32..].copy_from_slice(new_txid);
    blake3_domain(b"scruple-rbf-shrink-v1", &data)
}

/// Off-chain P2P/RPC authorization proving ownership of a reduced/removed output in `old_txid`
/// when replacing it with a higher-fee transaction `new_tx` (never stored on-chain in blocks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbfShrinkProof {
    pub old_txid: Hash32,
    pub auth: TxAuth,
}

impl RbfShrinkProof {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.old_txid);
        self.auth.encode(enc);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let old_txid = dec.read_array::<32>()?;
        let auth = TxAuth::decode(dec)?;
        Ok(Self { old_txid, auth })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(32 + self.auth.encoded_len());
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let proof = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(proof)
    }
}

/// Off-chain P2P/RPC fee-bump bundle carrying the canonical replacement transaction plus any
/// output-ownership shrink proofs required for Ownership-Proven FSS-RBF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxBump {
    pub tx: Transaction,
    pub shrink_proofs: Vec<RbfShrinkProof>,
}

impl TxBump {
    pub fn encode(&self, enc: &mut Encoder) {
        self.tx.encode(enc);
        enc.write_varint(self.shrink_proofs.len() as u64);
        for p in &self.shrink_proofs {
            p.encode(enc);
        }
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let tx = Transaction::decode(dec)?;
        let count = dec.read_varint_usize(MAX_RBF_SHRINK_PROOFS)?;
        let mut shrink_proofs =
            Vec::with_capacity(count.min(dec.remaining() / (32 + MIN_TX_AUTH_BYTES)));
        for _ in 0..count {
            shrink_proofs.push(RbfShrinkProof::decode(dec)?);
        }
        Ok(Self { tx, shrink_proofs })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(512);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let bump = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(bump)
    }
}

/// Compact off-chain 0-conf fraud alert proving that a valid, cryptographically signed
/// transaction attempted an unauthorized double-spend of `outpoint` against `original_txid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoubleSpendProof {
    pub outpoint: OutPoint,
    pub original_txid: Hash32,
    pub conflicting_tx: Transaction,
}

impl DoubleSpendProof {
    pub fn encode(&self, enc: &mut Encoder) {
        self.outpoint.encode(enc);
        enc.write_bytes(&self.original_txid);
        self.conflicting_tx.encode(enc);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let outpoint = OutPoint::decode(dec)?;
        let original_txid = dec.read_array::<32>()?;
        let conflicting_tx = Transaction::decode(dec)?;
        Ok(Self {
            outpoint,
            original_txid,
            conflicting_tx,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(512);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let proof = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(proof)
    }
}

/// Fixed 85-byte block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u8,
    pub prev_hash: Hash32,
    pub merkle_root: Hash32,
    pub timestamp: u64,
    pub target_bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    pub const BYTE_LEN: usize = 1 + 32 + 32 + 8 + 4 + 8; // 85 bytes
    pub const NONCE_OFFSET: usize = 1 + 32 + 32 + 8 + 4; // 77 bytes

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.version);
        enc.write_bytes(&self.prev_hash);
        enc.write_bytes(&self.merkle_root);
        enc.write_u64_le(self.timestamp);
        enc.write_u32_le(self.target_bits);
        enc.write_u64_le(self.nonce);
    }

    pub fn to_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        out[0] = self.version;
        out[1..33].copy_from_slice(&self.prev_hash);
        out[33..65].copy_from_slice(&self.merkle_root);
        out[65..73].copy_from_slice(&self.timestamp.to_le_bytes());
        out[73..77].copy_from_slice(&self.target_bits.to_le_bytes());
        out[Self::NONCE_OFFSET..Self::BYTE_LEN].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        Ok(Self {
            version: dec.read_u8()?,
            prev_hash: dec.read_array::<32>()?,
            merkle_root: dec.read_array::<32>()?,
            timestamp: dec.read_u64_le()?,
            target_bits: dec.read_u32_le()?,
            nonce: dec.read_u64_le()?,
        })
    }

    /// Fast canonical header identifier (BLAKE3 over the 85-byte header).
    /// Note: PoW verification uses RandomX(header.to_bytes()), while block IDs use BLAKE3.
    pub fn block_hash(&self) -> Hash32 {
        blake3_domain(b"scruple-header-v1", &self.to_bytes())
    }
}

/// Full block: 85-byte header + transaction list (strictly <= 1 MB total serialized).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Commitment over both non-malleable txids and full wtxids.
    pub fn compute_merkle_root(txs: &[Transaction]) -> Hash32 {
        let txids: Vec<Hash32> = txs.iter().map(Transaction::txid).collect();
        let wtxids: Vec<Hash32> = txs.iter().map(Transaction::wtxid).collect();
        let tx_root = merkle_root(&txids);
        let wt_root = merkle_root(&wtxids);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&tx_root);
        combined[32..].copy_from_slice(&wt_root);
        blake3_domain(b"scruple-block-root-v1", &combined)
    }

    pub fn encode(&self, enc: &mut Encoder) {
        self.header.encode(enc);
        enc.write_varint(self.transactions.len() as u64);
        for tx in &self.transactions {
            tx.encode(enc);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(512);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let header = BlockHeader::decode(dec)?;
        let tx_count = dec.read_varint_usize(10_000)?;
        let mut transactions = Vec::with_capacity(tx_count.min(dec.remaining() / 3));
        for _ in 0..tx_count {
            transactions.push(Transaction::decode(dec)?);
        }
        Ok(Self {
            header,
            transactions,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let block = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_counts_reject_cleanly_without_large_prealloc() {
        // Normal tx claiming 1024 inputs with no input bytes left.
        let mut enc = Encoder::new();
        enc.write_u8(0);
        enc.write_varint(MAX_TX_IO as u64);
        assert!(matches!(
            Transaction::from_bytes(enc.as_slice()),
            Err(CodecError::UnexpectedEof)
        ));

        // Block header (85 zero bytes) + tx_count = 10_000 with no tx bytes left.
        let mut benc = Encoder::new();
        benc.write_bytes(&[0u8; BlockHeader::BYTE_LEN]);
        benc.write_varint(10_000);
        assert!(matches!(
            Block::from_bytes(benc.as_slice()),
            Err(CodecError::UnexpectedEof)
        ));
    }

    #[test]
    fn tx_auth_tagged_wire_roundtrip_and_strict_canonical_decode() {
        // 1. SingleSig wire tag = 1, exact 260 bytes.
        let ss = TxAuth::single_sig([0x11u8; PK_LEN], [0x22u8; SIG_LEN]);
        let mut enc = Encoder::new();
        ss.encode(&mut enc);
        assert_eq!(enc.as_slice().len(), 260);
        assert_eq!(enc.as_slice()[0], ADDR_VERSION_SQISIGN_L1);
        assert_eq!(ss.encoded_len(), 260);
        assert_eq!(ss.addr_version(), ADDR_VERSION_SQISIGN_L1);
        let mut dec = Decoder::new(enc.as_slice());
        assert_eq!(TxAuth::decode(&mut dec).unwrap(), ss);
        dec.ensure_eof().unwrap();

        // 2. Multisig (2-of-3) wire tag = 2, exact 4 + 3*83 + 2*177 = 607 bytes.
        let pks = vec![[0x10u8; PK_LEN], [0x20u8; PK_LEN], [0x30u8; PK_LEN]];
        let sigs = vec![(0u8, [0xAAu8; SIG_LEN]), (2u8, [0xBBu8; SIG_LEN])];
        let ms = TxAuth::multisig(2, pks.clone(), sigs.clone());
        let mut menc = Encoder::new();
        ms.encode(&mut menc);
        assert_eq!(menc.as_slice().len(), 4 + 3 * PK_LEN + 2 * (1 + SIG_LEN));
        assert_eq!(menc.as_slice().len(), ms.encoded_len());
        assert_eq!(menc.as_slice()[0], ADDR_VERSION_MULTISIG_SQISIGN_L1);
        assert_eq!(ms.addr_version(), ADDR_VERSION_MULTISIG_SQISIGN_L1);
        assert_eq!(ms.addr_hash(), multisig_address_hash(2, &pks).unwrap());
        ms.validate_structure().unwrap();
        let mut mdec = Decoder::new(menc.as_slice());
        assert_eq!(TxAuth::decode(&mut mdec).unwrap(), ms);
        mdec.ensure_eof().unwrap();

        // 3. Unknown tag rejected.
        let bad_tag = [3u8; 260];
        assert!(matches!(
            TxAuth::decode(&mut Decoder::new(&bad_tag)),
            Err(CodecError::OutOfBounds(_))
        ));
        let zero_tag = [0u8; 260];
        assert!(matches!(
            TxAuth::decode(&mut Decoder::new(&zero_tag)),
            Err(CodecError::OutOfBounds(_))
        ));

        // 4. threshold == 0, n == 0, n > MAX_MULTISIG_KEYS, threshold > n rejected.
        for bad_hdr in [
            [2u8, 0, 2],
            [2u8, 1, 0],
            [2u8, 1, (MAX_MULTISIG_KEYS as u8) + 1],
            [2u8, 3, 2],
        ] {
            assert!(matches!(
                TxAuth::decode(&mut Decoder::new(&bad_hdr)),
                Err(CodecError::OutOfBounds(_))
            ));
        }

        // 5. Truncated multisig rejected before allocation with UnexpectedEof.
        let trunc = [2u8, 2, 3, 0x11, 0x22];
        assert!(matches!(
            TxAuth::decode(&mut Decoder::new(&trunc)),
            Err(CodecError::UnexpectedEof)
        ));

        // 6. m != threshold rejected.
        let mut bad_m = Encoder::new();
        bad_m.write_u8(2);
        bad_m.write_u8(2); // threshold
        bad_m.write_u8(2); // n
        bad_m.write_bytes(&[0x10u8; PK_LEN]);
        bad_m.write_bytes(&[0x20u8; PK_LEN]);
        bad_m.write_u8(1); // m = 1 != threshold = 2
        bad_m.write_u8(0);
        bad_m.write_bytes(&[0xAAu8; SIG_LEN]);
        bad_m.write_u8(1);
        bad_m.write_bytes(&[0xBBu8; SIG_LEN]);
        assert!(matches!(
            TxAuth::decode(&mut Decoder::new(bad_m.as_slice())),
            Err(CodecError::OutOfBounds(_))
        ));

        // 7. Unsorted & duplicate pubkeys rejected.
        for pair in [
            ([0x20u8; PK_LEN], [0x10u8; PK_LEN]),
            ([0x20u8; PK_LEN], [0x20u8; PK_LEN]),
        ] {
            let mut e = Encoder::new();
            e.write_u8(2);
            e.write_u8(1);
            e.write_u8(2);
            e.write_bytes(&pair.0);
            e.write_bytes(&pair.1);
            e.write_u8(1);
            e.write_u8(0);
            e.write_bytes(&[0xAAu8; SIG_LEN]);
            assert!(matches!(
                TxAuth::decode(&mut Decoder::new(e.as_slice())),
                Err(CodecError::OutOfBounds(_))
            ));
        }

        // 8. Unsorted, duplicate, or out-of-range signer_idx rejected.
        for bad_indices in [[1u8, 0u8], [0u8, 0u8], [0u8, 2u8]] {
            let mut e = Encoder::new();
            e.write_u8(2);
            e.write_u8(2);
            e.write_u8(2);
            e.write_bytes(&[0x10u8; PK_LEN]);
            e.write_bytes(&[0x20u8; PK_LEN]);
            e.write_u8(2);
            e.write_u8(bad_indices[0]);
            e.write_bytes(&[0xAAu8; SIG_LEN]);
            e.write_u8(bad_indices[1]);
            e.write_bytes(&[0xBBu8; SIG_LEN]);
            assert!(matches!(
                TxAuth::decode(&mut Decoder::new(e.as_slice())),
                Err(CodecError::OutOfBounds(_))
            ));
        }
    }

    #[test]
    fn block_header_stack_to_bytes_and_nonce_offset_match_encoder() {
        let mut hdr = BlockHeader {
            version: 1,
            prev_hash: [0x11; 32],
            merkle_root: [0x22; 32],
            timestamp: 1_796_256_123,
            target_bits: 0x1d24_367a,
            nonce: 0,
        };
        let mut buf = hdr.to_bytes();
        for nonce in [0u64, 1, (1u64 << 40) + 42, u64::MAX] {
            hdr.nonce = nonce;
            let mut enc = Encoder::with_capacity(BlockHeader::BYTE_LEN);
            hdr.encode(&mut enc);
            assert_eq!(hdr.to_bytes().as_slice(), enc.as_slice());

            buf[BlockHeader::NONCE_OFFSET..BlockHeader::BYTE_LEN]
                .copy_from_slice(&nonce.to_le_bytes());
            assert_eq!(buf, hdr.to_bytes());
        }
    }
}
