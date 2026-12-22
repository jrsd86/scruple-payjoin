mod http;

use scruple::{
    chain::ChainState,
    p2p::NodeContext,
    params::{Network, NetworkParams},
    pow::RandomXEngine,
    rpc::{call_rpc, start_rpc_with_addr},
    wallet::Wallet,
};
use scruple_payjoin::*;
use serde_json::json;
use std::{fs, os::unix::fs::DirBuilderExt, sync::Arc};
type AnyResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;
struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join(".cookie"));
        let _ = fs::remove_dir(&self.0);
    }
}
use scruple::types::{Block, OutPoint, Transaction};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{Duration, Instant},
};

const OFFER_BUDGET: Duration = Duration::from_secs(45);
const OK: &str = "HTTP/1.0 200 OK";
type Hash = [u8; 32];
fn require(ok: bool, msg: &str) -> AnyResult<()> {
    if !ok {
        return Err(msg.to_owned().into());
    }
    Ok(())
}
struct Node {
    ctx: Arc<NodeContext>,
    addr: String,
    cookie: String,
    _tmp: Scratch,
}
impl Node {
    fn new(role: &str) -> AnyResult<Self> {
        let c = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let path = std::env::temp_dir().join(format!("pj-{:032x}", rand::random::<u128>()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let temp = Scratch(path);
        let ctx = NodeContext::new(c, "127.0.0.1:0".into(), vec![]);
        let (rpc, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &temp.0)?;
        let addr = rpc.to_string();
        let info = call_rpc(&addr, "info", json!({}), Some(&cookie))?;
        require(
            info["network"] == "devnet" && info["height"] == 0 && info["connected_peers"] == 0,
            "invalid network",
        )?;
        eprintln!("{role} • PID {} • devnet • RPC {addr}", std::process::id());
        Ok(Self {
            ctx,
            addr,
            cookie,
            _tmp: temp,
        })
    }
    fn chain(&self) -> AnyResult<std::sync::MutexGuard<'_, ChainState>> {
        self.ctx.chain.lock().map_err(|_| "chain lock".into())
    }
    fn submit(&self, tx: &Transaction) -> AnyResult<()> {
        let result = call_rpc(
            &self.addr,
            "submit_tx",
            json!({"tx_hex":hex::encode(tx.to_bytes())}),
            Some(&self.cookie),
        )?;
        require(
            result["txid"] == hex::encode(tx.txid()) && self.chain()?.mempool_contains(&tx.txid()),
            "mempool submission failed",
        )
    }
    fn check(&self, tx: &Transaction, o: &Offer, recipient_input: u64) -> AnyResult<Hash> {
        let mut c = self.chain()?;
        require(
            c.height() == 4
                && c.get_block_by_height(4).ok_or("block")?.transactions.get(1) == Some(tx)
                && c.mempool_len() == 0
                && tx.inputs.iter().all(|i| c.get_utxo(i).is_none()),
            "unexpected block",
        )?;
        require(
            c.add_to_mempool(tx.clone()).is_err(),
            "confirmed transaction accepted again",
        )?;
        check_outputs(&c, tx, o, recipient_input, 4, 1)?;
        Ok(c.tip_hash())
    }
}
// Verify the specific created coins, independent of unrelated address balances.
fn check_outputs(
    c: &ChainState,
    tx: &Transaction,
    o: &Offer,
    recipient_input: u64,
    height: u64,
    tx_index: u32,
) -> AnyResult<()> {
    require(c.params.network == Network::Devnet, "devnet only")?;
    let change = o
        .sender
        .utxo
        .output
        .amount
        .checked_sub(o.amount)
        .and_then(|v| v.checked_sub(o.fee))
        .ok_or("insufficient input")?;
    let received = recipient_input
        .checked_add(o.amount)
        .ok_or("amount overflow")?;
    require(
        tx.outputs.len() == 2 && o.destination != o.change,
        "output shape",
    )?;
    for (addr, amount) in [(o.change, change), (o.destination, received)] {
        let index = tx
            .outputs
            .iter()
            .position(|out| out.addr_hash == addr)
            .ok_or("missing output")?;
        let coin = c
            .get_utxo(&OutPoint {
                height,
                tx_index,
                out_index: index as u32,
            })
            .ok_or("missing confirmed coin")?;
        require(
            !coin.is_coinbase
                && coin.txid == tx.txid()
                && coin.output == tx.outputs[index]
                && coin.output.amount == amount,
            "confirmed output mismatch",
        )?;
    }
    Ok(())
}
fn op(height: u64) -> OutPoint {
    OutPoint {
        height,
        tx_index: 0,
        out_index: 0,
    }
}
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Endpoint {
    port: u16,
    session: Hash,
    destination: Hash,
}
impl Endpoint {
    fn path(&self, step: &str) -> String {
        format!(
            "POST /devnet/pj3/{}/{step} HTTP/1.0",
            hex::encode(self.session)
        )
    }
    fn invite(&self) -> String {
        format!(
            "{}-{}-{}",
            self.port,
            hex::encode(self.session),
            hex::encode(self.destination)
        )
    }
    fn parse(s: &str) -> AnyResult<Self> {
        let mut parts = s.split('-');
        let port = parts.next().ok_or("port")?.parse::<u16>()?;
        let mut session = [0; 32];
        let mut destination = [0; 32];
        hex::decode_to_slice(parts.next().ok_or("session")?, &mut session)?;
        hex::decode_to_slice(parts.next().ok_or("destination")?, &mut destination)?;
        require(parts.next().is_none() && port > 0, "bad invitation")?;
        Ok(Self {
            port,
            session,
            destination,
        })
    }
    fn call<T: DeserializeOwned>(&self, step: &str, msg: impl Serialize) -> AnyResult<T> {
        let budget = if step == "offer" {
            OFFER_BUDGET
        } else {
            Duration::from_secs(90)
        };
        self.call_until(step, msg, Instant::now() + budget)
    }
    fn call_until<T: DeserializeOwned>(
        &self,
        step: &str,
        msg: impl Serialize,
        end: Instant,
    ) -> AnyResult<T> {
        eprintln!("Alice • {step}");
        let mut s = TcpStream::connect_timeout(
            &(std::net::Ipv4Addr::LOCALHOST, self.port).into(),
            end.checked_duration_since(Instant::now())
                .ok_or("expired exchange")?,
        )
        .map_err(|e| format!("Alice {step} connect: {e}"))?;
        http::send_until(&mut s, &self.path(step), &msg, end)
            .map_err(|e| format!("Alice {step} send: {e}"))?;
        let response =
            http::read_until(&mut s, OK, end).map_err(|e| format!("Alice {step} response: {e}"))?;
        require(Instant::now() < end, "late response")?;
        Ok(response)
    }
    fn receive<T: DeserializeOwned>(
        &self,
        l: &TcpListener,
        step: &str,
        end: Instant,
    ) -> AnyResult<(TcpStream, T)> {
        loop {
            require(Instant::now() < end, "expired session")?;
            match l.accept() {
                Ok((mut s, _)) => {
                    let msg = http::read_until(
                        &mut s,
                        &self.path(step),
                        end.min(Instant::now() + Duration::from_secs(8)),
                    )
                    .map_err(|e| format!("Bob {step} read: {e}"))?;
                    return Ok((s, msg));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15))
                }
                Err(e) => return Err(format!("Bob {step} accept: {e}").into()),
            }
        }
    }
}
fn import(node: &Node, pow: &mut RandomXEngine, raw: &str, height: u64) -> AnyResult<()> {
    let block = Block::from_bytes(&hex::decode(raw)?)?;
    require(
        node.chain()?.add_block(block, pow)? == (height, true),
        "block rejected",
    )
}
fn bob(amount: u64, auto: bool) -> AnyResult<()> {
    receive_payment(
        amount,
        |e| {
            if auto {
                Ok(Some(Peer(
                    Command::new(std::env::current_exe()?)
                        .args(["send", &amount.to_string(), &e.invite()])
                        .spawn()?,
                )))
            } else {
                eprintln!(
                    "Run in another terminal in this directory\nbash run-demo.sh send {amount} {}",
                    e.invite()
                );
                Ok(None)
            }
        },
        |s, hash| http::send(s, OK, &hash).map_err(|e| format!("Bob confirm send: {e}").into()),
    )
}

fn receive_payment(
    amount: u64,
    ready: impl FnOnce(&Endpoint) -> AnyResult<Option<Peer>>,
    acknowledge: impl FnOnce(&mut TcpStream, Hash) -> AnyResult<()>,
) -> AnyResult<()> {
    let node = Node::new("Bob")?;
    let mut w = Wallet::default();
    let funding = w.new_address().addr_hash()?;
    let destination = w.new_address().addr_hash()?;
    let l = TcpListener::bind("127.0.0.1:0")?;
    l.set_nonblocking(true)?;
    let e = Endpoint {
        port: l.local_addr()?.port(),
        session: rand::random(),
        destination,
    };

    let mut peer = ready(&e)?;
    let end = Instant::now() + Duration::from_secs(180);
    let (mut s, n): (TcpStream, u64) = e.receive(&l, "invoice", end)?;
    require(n == amount, "invoice mismatch")?;
    http::send(&mut s, OK, &funding).map_err(|e| format!("Bob invoice send: {e}"))?;
    drop(s);
    let mut pow = RandomXEngine::new();
    let (mut s, blocks): (TcpStream, [String; 3]) = e.receive(&l, "fund", end)?;
    for (i, raw) in blocks.iter().enumerate() {
        import(&node, &mut pow, raw, i as u64 + 1)?;
    }
    let tip = node.chain()?.tip_hash();
    http::send(&mut s, OK, &tip).map_err(|e| format!("Bob fund send: {e}"))?;
    drop(s);
    let deadline = end.min(Instant::now() + OFFER_BUDGET);
    let (mut s, signed): (TcpStream, SignedOffer) = e.receive(&l, "offer", deadline)?;
    let offer = signed.offer.clone();
    let c = node.chain()?;
    let coin = lookup(&c, op(2))?;
    let expected = Offer {
        fee: 0,
        session: e.session,
        destination,
        change: offer.change,
        amount,
        sender: lookup(&c, op(1))?,
    }
    .priced(&coin)?;
    require(offer == expected && c.tip_hash() == tip, "offer mismatch")?;
    let recipient_input = coin.utxo.output.amount;
    let receiver = Receiver::new(expected, coin);
    require(Instant::now() < deadline, "expired")?;
    let draft = receiver.respond(&c, &w, &signed)?;
    let id = draft.draft.unsigned_tx().txid();
    drop(c);
    require(Instant::now() < deadline, "expired")?;
    http::send_until(&mut s, OK, &draft, deadline).map_err(|e| format!("Bob offer send: {e}"))?;
    drop(s);
    let (mut s, raw): (TcpStream, String) = e.receive(&l, "final", end)?;
    let tx = Transaction::from_bytes(&hex::decode(raw)?)?;
    require(tx.txid() == id, "unexpected transaction")?;
    node.submit(&tx)?;
    http::send(&mut s, OK, &id).map_err(|e| format!("Bob final send: {e}"))?;
    drop(s);
    let (mut s, raw): (TcpStream, String) = e.receive(&l, "confirm", end)?;
    import(&node, &mut pow, &raw, 4)?;
    let hash = node.check(&tx, &offer, recipient_input)?;
    acknowledge(&mut s, hash)?;
    drop(s);
    eprintln!("Bob • payment confirmed at height 4");
    if let Some(ref mut p) = peer {
        require(p.0.wait()?.success(), "Alice failed")?;
    }
    Ok(())
}
fn alice(amount: u64, e: Endpoint) -> AnyResult<()> {
    let node = Node::new("Alice")?;
    let mut w = Wallet::default();
    let k = w.new_address();
    let change = w.new_address().addr_hash()?;
    let bh: Hash = e.call("invoice", amount)?;
    let mut pow = RandomXEngine::new();
    let mut blocks = vec![];
    eprintln!("Alice • RandomX Light • devnet");
    for addr in [
        k.addr_hash()?,
        bh,
        Wallet::default().new_address().addr_hash()?,
    ] {
        let (b, _, _) = node.chain()?.mine_one_block(addr, &mut pow)?;
        blocks.push(hex::encode(b.to_bytes()));
    }
    let tip: Hash = e.call("fund", blocks)?;
    let c = node.chain()?;
    require(tip == c.tip_hash(), "tip mismatch")?;
    let offer = Offer {
        fee: 0,
        session: e.session,
        sender: lookup(&c, op(1))?,
        destination: e.destination,
        amount,
        change,
    }
    .priced(&lookup(&c, op(2))?)?;
    drop(c);
    let signed = SignedOffer::new(offer.clone(), tip, &k)?;
    let reply: Reply = e.call("offer", signed)?;
    let c = node.chain()?;
    require(tip == c.tip_hash(), "stale tip")?;
    let recipient_input = lookup(&c, op(2))?.utxo.output.amount;
    require(
        reply.draft.spent_inputs.iter().any(|i| i.outpoint == op(2)),
        "unexpected funding coin",
    )?;
    let tx = Sender::new(offer.clone()).finish(&c, &w, reply)?;
    drop(c);
    settle(&node, &e, &mut pow, &tx, &offer, recipient_input).map_err(|err| {
        format!(
            "Settlement status unknown for {}. Do not retry automatically. {err}",
            hex::encode(tx.txid())
        )
        .into()
    })
}
fn settle(
    node: &Node,
    e: &Endpoint,
    pow: &mut RandomXEngine,
    tx: &Transaction,
    offer: &Offer,
    recipient_input: u64,
) -> AnyResult<()> {
    node.submit(tx)?;
    let id: Hash = e.call("final", hex::encode(tx.to_bytes()))?;
    require(id == tx.txid(), "transaction mismatch")?;
    eprintln!("Alice • both mempools accepted the transaction");
    let (block, _, _) = node
        .chain()?
        .mine_one_block(Wallet::default().new_address().addr_hash()?, pow)?;
    let confirmed: Hash = e.call("confirm", hex::encode(block.to_bytes()))?;
    require(
        node.check(tx, offer, recipient_input)? == confirmed,
        "tip mismatch",
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"network":"devnet","nodes":2,"transport":"HTTP loopback","txid":hex::encode(id),"block_hash":hex::encode(confirmed),"confirmed_height":4,"bytes":tx.to_bytes().len(),"net_received":offer.amount,"fee_grains":offer.fee,"signers":tx.auth.len(),"replay_rejected":true})
        )?
    );
    Ok(())
}
fn main() -> AnyResult<()> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    let n = a
        .get(1)
        .map(|s| s.parse::<u64>())
        .transpose()?
        .unwrap_or(10_000_000);
    require((5000..=99_994_000).contains(&n), "5000..99994000 grains")?;
    match a.first().map(String::as_str) {
        Some("demo") if a.len() <= 2 => bob(n, true),
        Some("receive") if a.len() <= 2 => bob(n, false),
        Some("send") if a.len() == 3 => alice(n, Endpoint::parse(&a[2])?),
        _ => Err("demo [grains] | receive [grains] | send grains invitation".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_confirmation_does_not_report_success_or_retry() {
        let mut sender = None;
        let mut confirmed = false;
        receive_payment(
            50_000,
            |endpoint| {
                let e = Endpoint::parse(&endpoint.invite())?;
                sender = Some(std::thread::spawn(move || {
                    alice(50_000, e).unwrap_err().to_string()
                }));
                Ok(None)
            },
            |_, _| {
                // Bob already validated the block. Close without returning its hash.
                confirmed = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(confirmed);
        let error = sender.unwrap().join().unwrap();
        assert!(
            error.contains("Settlement status unknown") && error.contains("Alice confirm response"),
            "{error}"
        );
    }

    #[test]
    fn expired_exchange_never_connects() {
        let e = Endpoint {
            port: 1,
            session: [1; 32],
            destination: [2; 32],
        };
        let err = e
            .call_until::<Hash>("offer", 0, Instant::now() - Duration::from_millis(1))
            .unwrap_err();
        assert_eq!(err.to_string(), "expired exchange");
    }

    #[test]
    fn confirm_unequal_inputs_from_devnet_funding() -> AnyResult<()> {
        let mut c = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let mut pow = RandomXEngine::new();
        let (mut funder, mut a, mut b) = (Wallet::default(), Wallet::default(), Wallet::default());
        let key = a.new_address();
        let address = key.addr_hash()?;
        c.mine_one_block(funder.new_address().addr_hash()?, &mut pow)?;
        c.mine_one_block(b.new_address().addr_hash()?, &mut pow)?;
        c.mine_one_block([13; 32], &mut pow)?;
        let funding = funder.build_and_sign_tx(
            &[(op(1), lookup(&c, op(1))?.utxo)],
            address,
            28_000_000,
            MAX_FEE,
        )?;
        c.add_to_mempool(funding)?;
        c.mine_one_block([14; 32], &mut pow)?;
        let sender = lookup(&c, c.utxos_for_addresses(&[address])[0].0)?;
        let coin = lookup(&c, op(2))?;
        let recipient_input = coin.utxo.output.amount;
        assert_ne!(sender.utxo.output.amount, recipient_input);
        let o = Offer {
            fee: 0,
            session: rand::random(),
            sender,
            amount: 7_000_000,
            destination: b.new_address().addr_hash()?,
            change: a.new_address().addr_hash()?,
        }
        .priced(&coin)?;
        let signed = SignedOffer::new(o.clone(), c.tip_hash(), &key)?;
        let reply = Receiver::new(o.clone(), coin).respond(&c, &b, &signed)?;
        let tx = Sender::new(o.clone()).finish(&c, &a, reply)?;
        c.add_to_mempool(tx.clone())?;
        c.mine_one_block([15; 32], &mut pow)?;
        check_outputs(&c, &tx, &o, recipient_input, 5, 1)?;
        assert!(check_outputs(&c, &tx, &o, recipient_input + 1, 5, 1).is_err());
        assert!(check_outputs(&c, &tx, &o, recipient_input, 4, 1).is_err());
        Ok(())
    }
}
