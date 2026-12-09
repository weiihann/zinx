use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use bytes::Bytes;
use monad_crypto::certificate_signature::PubKey as CertificatePubKey;
use monad_crypto::hasher::{Hash, Hasher, HasherType};
use monad_crypto::signing_domain::{NameRecord, RaptorcastAppMessage, RaptorcastChunk};
use monad_leanudp::{Config as LeanUdpConfig, DecodeOutcome, FragmentPolicy, IdentityScore};
use monad_merkle::{MerkleHash, MerkleProof, MerkleTree};
use monad_raptor::r10::CodeParameters;
use monad_raptor::{Encoder, ManagedDecoder};
use monad_secp::{KeyPair, PubKey, SecpSignature};
use monad_wireauth::messages::Packet;
use monad_wireauth::{Config as WireAuthConfig, TestContext, API, DEFAULT_METRICS};
use rand::seq::SliceRandom;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use zerocopy::IntoBytes;

const FRAME_PAYLOAD_MAX: usize = 8 * 1024 * 1024;

const STATUS_OK: u16 = 0;
const STATUS_UNKNOWN_OPCODE: u16 = 1;
const STATUS_BAD_INPUT: u16 = 2;
const STATUS_ORACLE_ERROR: u16 = 3;

const OP_PING: u16 = 0x0001;
const OP_RAPTOR_PARAMS: u16 = 0x0101;
const OP_RAPTOR_ENCODE: u16 = 0x0102;
const OP_RAPTOR_DECODE: u16 = 0x0103;
const OP_MERKLE_BUILD: u16 = 0x0201;
const OP_CHACHA_SHUFFLE: u16 = 0x0301;
const OP_VERIFY_V0_PACKETS: u16 = 0x0401;
const OP_VERIFY_V1_PACKETS: u16 = 0x0402;
const OP_SECP_VERIFY: u16 = 0x0501;
const OP_SECP_SIGN: u16 = 0x0502;
const OP_WIREAUTH_RESP_INIT: u16 = 0x0503;
const OP_WIREAUTH_RESP_DATA: u16 = 0x0504;
const OP_LEANUDP_ENCODE: u16 = 0x0601;
const OP_LEANUDP_DECODE: u16 = 0x0602;

struct StubScore;

impl IdentityScore for StubScore {
    type Identity = u64;

    fn score(&self, _identity: &Self::Identity) -> FragmentPolicy {
        FragmentPolicy::Regular
    }
}

struct OracleState {
    wireauth_responder: Option<API<TestContext, KeyPair>>,
    wireauth_remote: SocketAddr,
}

impl OracleState {
    fn new() -> Self {
        Self {
            wireauth_responder: None,
            wireauth_remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9000),
        }
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, ()> {
        if self.offset + 1 > self.data.len() {
            return Err(());
        }
        let val = self.data[self.offset];
        self.offset += 1;
        Ok(val)
    }

    fn read_u16(&mut self) -> Result<u16, ()> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, ()> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ()> {
        let end = self.offset.checked_add(len).ok_or(())?;
        if end > self.data.len() {
            return Err(());
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn ensure_eof(&self) -> Result<(), ()> {
        if self.offset == self.data.len() {
            Ok(())
        } else {
            Err(())
        }
    }
}

fn handle_raptor_params(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let Ok(k) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let Ok(params) = CodeParameters::new(usize::from(k)) else {
        return STATUS_ORACLE_ERROR;
    };
    out.extend_from_slice(&(params.num_source_symbols() as u16).to_le_bytes());
    out.extend_from_slice(&(params.num_ldpc_symbols() as u16).to_le_bytes());
    out.extend_from_slice(&(params.num_half_symbols() as u16).to_le_bytes());
    out.extend_from_slice(&(params.num_intermediate_symbols() as u16).to_le_bytes());
    out.extend_from_slice(&(params.num_intermediate_symbols_prime() as u16).to_le_bytes());
    out.extend_from_slice(&(params.systematic_index() as u16).to_le_bytes());
    STATUS_OK
}

fn handle_raptor_encode(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(symbol_len), Ok(src_len)) = (cur.read_u16(), cur.read_u32()) else {
        return STATUS_BAD_INPUT;
    };
    let Ok(src) = cur.read_bytes(src_len as usize) else {
        return STATUS_BAD_INPUT;
    };
    let Ok(esi_count) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    let mut esis = Vec::with_capacity(usize::from(esi_count));
    for _ in 0..esi_count {
        let Ok(esi) = cur.read_u16() else {
            return STATUS_BAD_INPUT;
        };
        esis.push(esi);
    }
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }

    let Ok(encoder) = Encoder::new(src, usize::from(symbol_len)) else {
        return STATUS_ORACLE_ERROR;
    };
    out.extend_from_slice(&(encoder.num_source_symbols() as u16).to_le_bytes());
    out.extend_from_slice(&symbol_len.to_le_bytes());

    let mut buf = vec![0u8; usize::from(symbol_len)];
    for esi in esis {
        buf.fill(0);
        encoder.encode_symbol(&mut buf, usize::from(esi));
        out.extend_from_slice(&buf);
    }
    STATUS_OK
}

fn handle_raptor_decode(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(k), Ok(symbol_len), Ok(capacity), Ok(sym_count)) = (
        cur.read_u16(),
        cur.read_u16(),
        cur.read_u16(),
        cur.read_u16(),
    ) else {
        return STATUS_BAD_INPUT;
    };

    let Ok(mut decoder) = ManagedDecoder::new(
        usize::from(k),
        usize::from(capacity),
        usize::from(symbol_len),
    ) else {
        return STATUS_ORACLE_ERROR;
    };

    for _ in 0..sym_count {
        let Ok(esi) = cur.read_u16() else {
            return STATUS_BAD_INPUT;
        };
        let Ok(sym) = cur.read_bytes(usize::from(symbol_len)) else {
            return STATUS_BAD_INPUT;
        };
        decoder.received_encoded_symbol(sym, usize::from(esi));
    }
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }

    decoder.try_decode();
    if let Some(data) = decoder.reconstruct_source_data() {
        out.push(1);
        out.extend_from_slice(&data);
    } else {
        out.push(0);
    }
    STATUS_OK
}

fn handle_merkle_build(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(depth), Ok(leaf_count), Ok(leaf_len)) =
        (cur.read_u8(), cur.read_u16(), cur.read_u16())
    else {
        return STATUS_BAD_INPUT;
    };
    if depth == 0 || depth > 15 || leaf_count == 0 {
        return STATUS_BAD_INPUT;
    }

    let mut hashes: Vec<Hash> = Vec::with_capacity(usize::from(leaf_count));
    for _ in 0..leaf_count {
        let Ok(leaf_bytes) = cur.read_bytes(usize::from(leaf_len)) else {
            return STATUS_BAD_INPUT;
        };
        let mut hasher = HasherType::new();
        hasher.update(leaf_bytes);
        hashes.push(hasher.hash());
    }
    let Ok(proof_idx) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let max_leaves = 1usize << (depth - 1);
    if usize::from(leaf_count) > max_leaves || usize::from(proof_idx) >= max_leaves {
        return STATUS_BAD_INPUT;
    }

    let tree = MerkleTree::new_with_depth(&hashes, depth);
    let proof = tree.proof(proof_idx);
    out.extend_from_slice(tree.root());
    out.push(proof.siblings().len() as u8);
    for sib in proof.siblings() {
        out.extend_from_slice(sib);
    }
    STATUS_OK
}

fn handle_chacha_shuffle(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(seed_slice), Ok(count)) = (cur.read_bytes(32), cur.read_u16()) else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(seed_slice);
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut items: Vec<u16> = (0..count).collect();
    items.shuffle(&mut rng);
    for item in items {
        out.extend_from_slice(&item.to_le_bytes());
    }
    STATUS_OK
}

fn handle_secp_verify(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(domain_tag), Ok(sig_bytes), Ok(msg_len)) =
        (cur.read_u8(), cur.read_bytes(65), cur.read_u32())
    else {
        return STATUS_BAD_INPUT;
    };
    let Ok(msg) = cur.read_bytes(msg_len as usize) else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let Ok(sig) = SecpSignature::deserialize(sig_bytes) else {
        return STATUS_ORACLE_ERROR;
    };
    let pk_res = match domain_tag {
        0 => sig.recover_pubkey::<RaptorcastChunk>(msg),
        1 => sig.recover_pubkey::<RaptorcastAppMessage>(msg),
        2 => sig.recover_pubkey::<NameRecord>(msg),
        _ => return STATUS_BAD_INPUT,
    };
    let Ok(pk) = pk_res else {
        return STATUS_ORACLE_ERROR;
    };
    out.extend_from_slice(&pk.bytes_compressed());
    out.extend_from_slice(&pk.bytes());
    let mut node_hasher = HasherType::new();
    node_hasher.update(&CertificatePubKey::bytes(&pk));
    let node_hash = node_hasher.hash();
    out.extend_from_slice(&node_hash.0[..20]);
    STATUS_OK
}

fn handle_secp_sign(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(secret_slice), Ok(domain_tag), Ok(msg_len)) =
        (cur.read_bytes(32), cur.read_u8(), cur.read_u32())
    else {
        return STATUS_BAD_INPUT;
    };
    let Ok(msg) = cur.read_bytes(msg_len as usize) else {
        return STATUS_BAD_INPUT;
    };
    let Ok(peer_pub_slice) = cur.read_bytes(33) else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(secret_slice);
    let Ok(kp) = KeyPair::from_bytes(&mut secret) else {
        return STATUS_ORACLE_ERROR;
    };
    let Ok(peer_pk) = PubKey::from_slice(peer_pub_slice) else {
        return STATUS_ORACLE_ERROR;
    };
    let sig = match domain_tag {
        0 => kp.sign::<RaptorcastChunk>(msg),
        1 => kp.sign::<RaptorcastAppMessage>(msg),
        2 => kp.sign::<NameRecord>(msg),
        _ => return STATUS_BAD_INPUT,
    };
    let shared = kp.ecdh(&peer_pk);
    out.extend_from_slice(&sig.serialize());
    out.extend_from_slice(&shared);
    out.extend_from_slice(&kp.pubkey().bytes_compressed());
    STATUS_OK
}

fn handle_wireauth_resp_init(state: &mut OracleState, input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(secret_slice), Ok(psk_slice), Ok(init_pkt_slice)) =
        (cur.read_bytes(32), cur.read_bytes(32), cur.read_bytes(150))
    else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(secret_slice);
    let Ok(kp) = KeyPair::from_bytes(&mut secret) else {
        return STATUS_ORACLE_ERROR;
    };
    let mut psk = [0u8; 32];
    psk.copy_from_slice(psk_slice);
    let cfg = WireAuthConfig {
        psk: psk.into(),
        ..WireAuthConfig::default()
    };
    let mut api = API::new(&DEFAULT_METRICS, cfg, kp, TestContext::new());
    let mut raw = init_pkt_slice.to_vec();
    let Ok(Packet::Control(ctrl)) = Packet::try_from(raw.as_mut_slice()) else {
        return STATUS_ORACLE_ERROR;
    };
    if api.dispatch_control(ctrl, state.wireauth_remote).is_err() {
        return STATUS_ORACLE_ERROR;
    }
    let Some((_addr, resp_bytes)) = api.next_packet() else {
        return STATUS_ORACLE_ERROR;
    };
    out.extend_from_slice(&resp_bytes);
    state.wireauth_responder = Some(api);
    STATUS_OK
}

fn handle_wireauth_resp_data(state: &mut OracleState, input: &[u8], out: &mut Vec<u8>) -> u16 {
    let Some(api) = state.wireauth_responder.as_mut() else {
        return STATUS_ORACLE_ERROR;
    };
    let mut cur = Cursor::new(input);
    let Ok(pkt_len) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    let Ok(pkt_slice) = cur.read_bytes(usize::from(pkt_len)) else {
        return STATUS_BAD_INPUT;
    };
    let Ok(reply_len) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    let Ok(reply_plain) = cur.read_bytes(usize::from(reply_len)) else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let mut raw = pkt_slice.to_vec();
    let Ok(Packet::Data(data_pkt)) = Packet::try_from(raw.as_mut_slice()) else {
        return STATUS_ORACLE_ERROR;
    };
    let Ok((plain, sender_pk)) = api.decrypt(data_pkt, state.wireauth_remote) else {
        return STATUS_ORACLE_ERROR;
    };
    let plain_vec = plain.as_ref().to_vec();
    let mut reply_wire = vec![0u8; 32 + reply_plain.len()];
    reply_wire[32..].copy_from_slice(reply_plain);
    let Ok(final_hdr) = api.encrypt_by_public_key(&sender_pk, &mut reply_wire[32..]) else {
        return STATUS_ORACLE_ERROR;
    };
    reply_wire[0..32].copy_from_slice(final_hdr.as_bytes());

    out.extend_from_slice(&sender_pk.bytes_compressed());
    out.extend_from_slice(&(plain_vec.len() as u16).to_le_bytes());
    out.extend_from_slice(&plain_vec);
    out.extend_from_slice(&(reply_wire.len() as u16).to_le_bytes());
    out.extend_from_slice(&reply_wire);
    STATUS_OK
}

fn handle_leanudp_encode(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let (Ok(max_frag_payload), Ok(payload_len)) = (cur.read_u16(), cur.read_u32()) else {
        return STATUS_BAD_INPUT;
    };
    let Ok(payload) = cur.read_bytes(payload_len as usize) else {
        return STATUS_BAD_INPUT;
    };
    if cur.ensure_eof().is_err() || max_frag_payload <= 6 {
        return STATUS_BAD_INPUT;
    }

    let cfg = LeanUdpConfig {
        max_fragment_payload: usize::from(max_frag_payload),
        ..LeanUdpConfig::default()
    };
    let (mut encoder, _decoder) = cfg.build(StubScore);
    let Ok(iter) = encoder.fragment(Bytes::copy_from_slice(payload)) else {
        return STATUS_ORACLE_ERROR;
    };
    let frags: Vec<(monad_leanudp::PacketHeader, Bytes)> = iter.collect();
    out.extend_from_slice(&(frags.len() as u16).to_le_bytes());
    for (header, body) in frags {
        let header_bytes = header.as_bytes();
        let total_len = header_bytes.len() + body.len();
        out.extend_from_slice(&(total_len as u16).to_le_bytes());
        out.extend_from_slice(header_bytes);
        out.extend_from_slice(&body);
    }
    STATUS_OK
}

fn handle_leanudp_decode(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let Ok(frag_count) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    let (_enc, mut decoder) = LeanUdpConfig::default().build(StubScore);
    let mut decoded: Option<Bytes> = None;
    for _ in 0..frag_count {
        let Ok(flen) = cur.read_u16() else {
            return STATUS_BAD_INPUT;
        };
        let Ok(fbytes) = cur.read_bytes(usize::from(flen)) else {
            return STATUS_BAD_INPUT;
        };
        let Ok(outcome) = decoder.decode(1u64, Bytes::copy_from_slice(fbytes)) else {
            return STATUS_ORACLE_ERROR;
        };
        if let DecodeOutcome::Complete(msg) = outcome {
            decoded = Some(msg);
        }
    }
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    match decoded {
        Some(msg) => {
            out.push(1);
            out.extend_from_slice(&msg);
            STATUS_OK
        }
        None => {
            out.push(0);
            STATUS_OK
        }
    }
}

fn handle_verify_v0_packets(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let Ok(pkt_count) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    if pkt_count == 0 {
        return STATUS_BAD_INPUT;
    }
    let mut decoder: Option<ManagedDecoder> = None;
    let mut app_len: usize = 0;
    let mut author_comp = [0u8; 33];

    for idx in 0..pkt_count {
        let Ok(plen) = cur.read_u16() else {
            return STATUS_BAD_INPUT;
        };
        let Ok(pkt) = cur.read_bytes(usize::from(plen)) else {
            return STATUS_BAD_INPUT;
        };
        if pkt.len() < 108 + 24 {
            return STATUS_ORACLE_ERROR;
        }
        let version = u16::from_le_bytes([pkt[65], pkt[66]]);
        if version != 0 {
            return STATUS_ORACLE_ERROR;
        }
        let depth = pkt[67] & 0x0f;
        if depth == 0 || depth > 9 {
            return STATUS_ORACLE_ERROR;
        }
        let proof_len = usize::from(depth - 1) * 20;
        let chunk_hdr_off = 108 + proof_len;
        if pkt.len() <= chunk_hdr_off + 24 {
            return STATUS_ORACLE_ERROR;
        }
        let app_message_len = u32::from_le_bytes([pkt[104], pkt[105], pkt[106], pkt[107]]) as usize;
        let leaf_idx = u16::from(pkt[chunk_hdr_off + 20]);
        let chunk_id = u16::from_le_bytes([pkt[chunk_hdr_off + 22], pkt[chunk_hdr_off + 23]]);
        let payload = &pkt[chunk_hdr_off + 24..];

        let mut siblings = Vec::with_capacity(usize::from(depth - 1));
        for s in 0..usize::from(depth - 1) {
            let mut h: MerkleHash = [0u8; 20];
            h.copy_from_slice(&pkt[108 + s * 20..108 + (s + 1) * 20]);
            siblings.push(h);
        }
        let Some(proof) = MerkleProof::new_from_leaf_idx(siblings, leaf_idx) else {
            return STATUS_ORACLE_ERROR;
        };
        let mut leaf_hasher = HasherType::new();
        leaf_hasher.update(&pkt[chunk_hdr_off..]);
        let Some(root) = proof.compute_root(&leaf_hasher.hash()) else {
            return STATUS_ORACLE_ERROR;
        };

        let mut signed = [0u8; 43 + 20];
        signed[0..43].copy_from_slice(&pkt[65..108]);
        signed[43..63].copy_from_slice(&root);
        let Ok(sig) = SecpSignature::deserialize(&pkt[0..65]) else {
            return STATUS_ORACLE_ERROR;
        };
        let Ok(pk) = sig.recover_pubkey::<RaptorcastChunk>(&signed) else {
            return STATUS_ORACLE_ERROR;
        };
        if idx == 0 {
            author_comp = pk.bytes_compressed();
            app_len = app_message_len;
            let k = app_message_len.div_ceil(payload.len()).max(1);
            let Ok(dec) = ManagedDecoder::new(k, usize::from(pkt_count) + 4, payload.len()) else {
                return STATUS_ORACLE_ERROR;
            };
            decoder = Some(dec);
        } else if pk.bytes_compressed() != author_comp {
            return STATUS_ORACLE_ERROR;
        }
        if let Some(dec) = decoder.as_mut() {
            dec.received_encoded_symbol(payload, usize::from(chunk_id));
        }
    }
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let Some(mut dec) = decoder else {
        return STATUS_ORACLE_ERROR;
    };
    dec.try_decode();
    let Some(recon) = dec.reconstruct_source_data() else {
        return STATUS_ORACLE_ERROR;
    };
    if recon.len() < app_len {
        return STATUS_ORACLE_ERROR;
    }
    out.extend_from_slice(&author_comp);
    out.extend_from_slice(&recon[..app_len]);
    STATUS_OK
}

fn handle_verify_v1_packets(input: &[u8], out: &mut Vec<u8>) -> u16 {
    let mut cur = Cursor::new(input);
    let Ok(pkt_count) = cur.read_u16() else {
        return STATUS_BAD_INPUT;
    };
    if pkt_count == 0 {
        return STATUS_BAD_INPUT;
    }
    let mut decoder: Option<ManagedDecoder> = None;
    let mut app_len: usize = 0;
    let mut author_comp = [0u8; 33];

    for idx in 0..pkt_count {
        let Ok(plen) = cur.read_u16() else {
            return STATUS_BAD_INPUT;
        };
        let Ok(pkt) = cur.read_bytes(usize::from(plen)) else {
            return STATUS_BAD_INPUT;
        };
        if pkt.len() < 117 + 4 {
            return STATUS_ORACLE_ERROR;
        }
        let version = u16::from_le_bytes([pkt[65], pkt[66]]);
        if version != 1 || pkt[68] != 1 {
            return STATUS_ORACLE_ERROR;
        }
        let depth = pkt[67] & 0x0f;
        if !(3..=15).contains(&depth) {
            return STATUS_ORACLE_ERROR;
        }
        let proof_len = usize::from(depth - 1) * 20;
        let chunk_hdr_off = 117 + proof_len;
        if pkt.len() <= chunk_hdr_off + 4 {
            return STATUS_ORACLE_ERROR;
        }
        let app_message_len = u32::from_le_bytes([pkt[113], pkt[114], pkt[115], pkt[116]]) as usize;
        let chunk_id = u16::from_le_bytes([pkt[chunk_hdr_off + 2], pkt[chunk_hdr_off + 3]]);
        let payload = &pkt[chunk_hdr_off + 4..];

        let mut siblings = Vec::with_capacity(usize::from(depth - 1));
        for s in 0..usize::from(depth - 1) {
            let mut h: MerkleHash = [0u8; 20];
            h.copy_from_slice(&pkt[117 + s * 20..117 + (s + 1) * 20]);
            siblings.push(h);
        }
        let Some(proof) = MerkleProof::new_from_leaf_idx(siblings, chunk_id) else {
            return STATUS_ORACLE_ERROR;
        };
        let mut leaf_hasher = HasherType::new();
        leaf_hasher.update(&pkt[chunk_hdr_off..]);
        let Some(root) = proof.compute_root(&leaf_hasher.hash()) else {
            return STATUS_ORACLE_ERROR;
        };
        if root.as_slice() != &pkt[93..113] {
            return STATUS_ORACLE_ERROR;
        }

        let Ok(sig) = SecpSignature::deserialize(&pkt[0..65]) else {
            return STATUS_ORACLE_ERROR;
        };
        let Ok(pk) = sig.recover_pubkey::<RaptorcastChunk>(&pkt[65..117]) else {
            return STATUS_ORACLE_ERROR;
        };
        if idx == 0 {
            author_comp = pk.bytes_compressed();
            app_len = app_message_len;
            let k = app_message_len.div_ceil(payload.len()).max(1);
            let Ok(dec) = ManagedDecoder::new(k, usize::from(pkt_count) + 4, payload.len()) else {
                return STATUS_ORACLE_ERROR;
            };
            decoder = Some(dec);
        } else if pk.bytes_compressed() != author_comp {
            return STATUS_ORACLE_ERROR;
        }
        if let Some(dec) = decoder.as_mut() {
            dec.received_encoded_symbol(payload, usize::from(chunk_id));
        }
    }
    if cur.ensure_eof().is_err() {
        return STATUS_BAD_INPUT;
    }
    let Some(mut dec) = decoder else {
        return STATUS_ORACLE_ERROR;
    };
    dec.try_decode();
    let Some(recon) = dec.reconstruct_source_data() else {
        return STATUS_ORACLE_ERROR;
    };
    if recon.len() < app_len {
        return STATUS_ORACLE_ERROR;
    }
    out.extend_from_slice(&author_comp);
    out.extend_from_slice(&recon[..app_len]);
    STATUS_OK
}

fn dispatch(state: &mut OracleState, opcode: u16, payload: &[u8], out: &mut Vec<u8>) -> u16 {
    out.clear();
    match opcode {
        OP_PING => {
            out.extend_from_slice(payload);
            STATUS_OK
        }
        OP_RAPTOR_PARAMS => handle_raptor_params(payload, out),
        OP_RAPTOR_ENCODE => handle_raptor_encode(payload, out),
        OP_RAPTOR_DECODE => handle_raptor_decode(payload, out),
        OP_MERKLE_BUILD => handle_merkle_build(payload, out),
        OP_CHACHA_SHUFFLE => handle_chacha_shuffle(payload, out),
        OP_VERIFY_V0_PACKETS => handle_verify_v0_packets(payload, out),
        OP_VERIFY_V1_PACKETS => handle_verify_v1_packets(payload, out),
        OP_SECP_VERIFY => handle_secp_verify(payload, out),
        OP_SECP_SIGN => handle_secp_sign(payload, out),
        OP_WIREAUTH_RESP_INIT => handle_wireauth_resp_init(state, payload, out),
        OP_WIREAUTH_RESP_DATA => handle_wireauth_resp_data(state, payload, out),
        OP_LEANUDP_ENCODE => handle_leanudp_encode(payload, out),
        OP_LEANUDP_DECODE => handle_leanudp_decode(payload, out),
        _ => STATUS_UNKNOWN_OPCODE,
    }
}

fn decode_hex_32(hex_str: &str) -> io::Result<[u8; 32]> {
    if hex_str.len() != 64 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected 64 hex chars"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid hex"))?;
    }
    Ok(out)
}

fn run_udp_interop_responder(secret_hex: &str, psk_hex: &str) -> io::Result<()> {
    let mut secret = decode_hex_32(secret_hex)?;
    let psk = decode_hex_32(psk_hex)?;
    let kp = KeyPair::from_bytes(&mut secret)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad secret key"))?;
    let cfg = WireAuthConfig {
        psk: psk.into(),
        ..WireAuthConfig::default()
    };
    let mut api = API::new(&DEFAULT_METRICS, cfg, kp, TestContext::new());
    let (_enc, mut lean_dec) = LeanUdpConfig::default().build(StubScore);

    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    let port = sock.local_addr()?.port();
    println!("{port}");
    io::stdout().flush()?;

    let mut buf = [0u8; 2048];
    for _ in 0..64 {
        let (n, peer_addr) = sock.recv_from(&mut buf)?;
        let packet_slice = &mut buf[..n];
        match Packet::try_from(packet_slice) {
            Ok(Packet::Control(ctrl)) => {
                api.dispatch_control(ctrl, peer_addr)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
                while let Some((dest, pkt)) = api.next_packet() {
                    sock.send_to(&pkt, dest)?;
                }
            }
            Ok(Packet::Data(data_pkt)) => {
                let (plain, sender_pk) = api
                    .decrypt(data_pkt, peer_addr)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
                let outcome = lean_dec
                    .decode(1u64, Bytes::copy_from_slice(plain.as_ref()))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
                if let DecodeOutcome::Complete(msg) = outcome {
                    let mut cur = Cursor::new(&msg);
                    let k = cur.read_u16().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "k"))?;
                    let sym_len = cur.read_u16().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sym_len"))?;
                    let src_len = cur.read_u32().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "src_len"))? as usize;
                    let sym_count = cur.read_u16().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cnt"))?;
                    let mut rdec = ManagedDecoder::new(usize::from(k), usize::from(sym_count) + 4, usize::from(sym_len))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
                    for _ in 0..sym_count {
                        let esi = cur.read_u16().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "esi"))?;
                        let sym = cur.read_bytes(usize::from(sym_len))
                            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sym"))?;
                        rdec.received_encoded_symbol(sym, usize::from(esi));
                    }
                    rdec.try_decode();
                    let recon = rdec
                        .reconstruct_source_data()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "r10 decode failed"))?;
                    let mut hasher = HasherType::new();
                    hasher.update(&recon[..src_len]);
                    let digest = hasher.hash();

                    let mut reply_wire = vec![0u8; 32 + 32];
                    reply_wire[32..64].copy_from_slice(&digest.0);
                    let hdr = api
                        .encrypt_by_public_key(&sender_pk, &mut reply_wire[32..64])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
                    reply_wire[0..32].copy_from_slice(hdr.as_bytes());
                    sock.send_to(&reply_wire, peer_addr)?;
                    return Ok(());
                }
            }
            Err(e) => {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")));
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "interop loop limit reached"))
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "--udp-interop" {
        return run_udp_interop_responder(&args[2], &args[3]);
    }
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut state = OracleState::new();
    let mut header = [0u8; 6];
    let mut request = Vec::new();
    let mut response = Vec::new();

    loop {
        match stdin.read_exact(&mut header) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err),
        }
        let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let opcode = u16::from_le_bytes([header[4], header[5]]);
        if payload_len > FRAME_PAYLOAD_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request exceeds FRAME_PAYLOAD_MAX",
            ));
        }

        request.resize(payload_len, 0);
        stdin.read_exact(&mut request)?;

        let status = dispatch(&mut state, opcode, &request, &mut response);
        let resp_len = response.len() as u32;
        let mut resp_hdr = [0u8; 6];
        resp_hdr[0..4].copy_from_slice(&resp_len.to_le_bytes());
        resp_hdr[4..6].copy_from_slice(&status.to_le_bytes());
        stdout.write_all(&resp_hdr)?;
        stdout.write_all(&response)?;
        stdout.flush()?;
    }

    Ok(())
}
