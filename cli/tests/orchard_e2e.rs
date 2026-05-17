//! Hermetic Orchard end-to-end test against the docker-compose
//! regtest stack.
//!
//! Drives the full pipeline (matches spike test 23) through our
//! production modules — NO new crypto in this test:
//!
//!   1. FROST-RedPallas dealer keygen (`causeway_reddsa::orchard`)
//!   2. Orchard FVK rejection-sampling against the FROST `ak`
//!   3. Encode UA + fund vault via `docker exec zcashd z_sendmany`
//!   4. Decrypt the inbound action via `OrchardDomain::for_compact_action`
//!   5. Reconstruct MerkleHashOrchard witness by scanning regtest blocks
//!   6. Build PCZT bundle via `causeway_coordinator::orchard::builder::build_unsigned_pczt`
//!   7. Halo 2 prove via `orchard::pczt::Bundle::create_proof`
//!   8. ZIP-244 sighash via `causeway_coordinator::orchard::sighash::compute_shielded_sighash`
//!   9. `finalize_io` (sets binding-signing key)
//!  10. 5-of-7 FROST-RedPallas round in-process across the 7 dealer-derived shares
//!  11. `causeway_coordinator::orchard::finalize::apply_signature`
//!  12. `apply_binding_signature` + freeze (via `finalize::extract_and_freeze`)
//!  13. Broadcast via `docker exec zcashd sendrawtransaction`
//!  14. Mine + verify
//!
//! Gated on `CAUSEWAY_LIVE_TESTS=1` since it requires the
//! docker-compose stack running.

#[test]
#[ignore = "requires CAUSEWAY_LIVE_TESTS=1 and a running causeway-zcashd-1 container"]
fn orchard_e2e_full_demo_pipeline() {
    if std::env::var("CAUSEWAY_LIVE_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: CAUSEWAY_LIVE_TESTS != 1");
        return;
    }
    run_orchard_e2e();
}

fn run_orchard_e2e() {
    use std::collections::{BTreeMap, HashMap};
    use std::process::Command;
    use std::time::Instant;

    use causeway_coordinator::orchard::builder::{build_unsigned_pczt, BuildSpendInputs};
    use causeway_coordinator::orchard::finalize::{apply_signature, extract_and_freeze};
    use causeway_coordinator::orchard::sighash::compute_shielded_sighash;
    use causeway_reddsa::orchard as reddsa_orchard;
    use ff::{Field, PrimeField};
    use frost_rerandomized::RandomizedParams;
    use incrementalmerkletree::{
        frontier::CommitmentTree as FrontierTree, witness::IncrementalWitness,
    };
    use orchard::{
        builder::BundleType,
        keys::{FullViewingKey, IncomingViewingKey, PreparedIncomingViewingKey, Scope},
        note::Note as OrchardNote,
        note_encryption::OrchardDomain,
        tree::{MerkleHashOrchard, MerklePath as OrchardMerklePath},
        Anchor,
    };
    use pasta_curves::pallas;
    use rand::{thread_rng, RngCore};
    use rand_core::SeedableRng;
    use rand_xorshift::XorShiftRng;
    use reddsa::frost::redpallas as frost_pal;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;

    const N_OP: u16 = 7;
    const K_SIG: u16 = 5;

    let zcli = |args: &[&str]| -> std::process::Output {
        let mut full = vec![
            "exec",
            "causeway-zcashd-1",
            "zcash-cli",
            "-conf=/etc/causeway-zcash/zcash.conf",
        ];
        full.extend_from_slice(args);
        Command::new("docker").args(&full).output().unwrap()
    };

    // ---- (A) FROST-RedPallas keygen + Orchard FVK rejection sampling ----
    let mut sys_rng = thread_rng();
    let mut seed = [0u8; 16];
    sys_rng.fill_bytes(&mut seed);
    let mut xrng = XorShiftRng::from_seed(seed);

    let mut fvk_opt: Option<FullViewingKey> = None;
    let mut frost_state: Option<(
        HashMap<reddsa_orchard::Identifier, reddsa_orchard::KeyPackage>,
        reddsa_orchard::PublicKeyPackage,
    )> = None;

    for outer in 0..32u32 {
        let (shares, pubkey_package) = frost_pal::keys::generate_with_dealer(
            N_OP,
            K_SIG,
            frost_pal::keys::IdentifierList::Default,
            &mut sys_rng,
        )
        .unwrap();
        let kps: HashMap<_, _> = shares
            .into_iter()
            .map(|(id, s)| (id, reddsa_orchard::KeyPackage::try_from(s).unwrap()))
            .collect();
        let ak_bytes: [u8; 32] = pubkey_package.group_public().serialize();
        for _ in 0..256u32 {
            let mut bytes = [0u8; 96];
            bytes[..32].copy_from_slice(&ak_bytes);
            bytes[32..64].copy_from_slice(&pallas::Base::random(&mut xrng).to_repr());
            bytes[64..96].copy_from_slice(&pallas::Scalar::random(&mut xrng).to_repr());
            if let Some(v) = FullViewingKey::from_bytes(&bytes) {
                fvk_opt = Some(v);
                break;
            }
        }
        if fvk_opt.is_some() {
            eprintln!("✓ Orchard FVK constructed (outer attempt {})", outer + 1);
            frost_state = Some((kps, pubkey_package));
            break;
        }
    }
    let (key_packages, pubkey_package) = frost_state.expect("FROST + FVK pair");
    let fvk = fvk_opt.unwrap();
    let recipient_addr = fvk.address_at(0u32, Scope::External);
    let raw43: [u8; 43] = recipient_addr.to_raw_address_bytes();

    // ---- (B) Encode UA for regtest ----
    use zcash_address::unified::{Address as UA, Encoding, Receiver};
    use zcash_protocol::consensus::NetworkType;
    let ua = UA::try_from_items(vec![Receiver::Orchard(raw43)]).expect("UA from items");
    let vault_ua = ua.encode(&NetworkType::Regtest);
    eprintln!("vault UA: {}", vault_ua);

    // ---- (C) Fund vault via z_sendmany ----
    let amounts = format!(r#"[{{"address":"{}","amount":6.24985}}]"#, vault_ua);
    let unspent = zcli(&["listunspent", "100"]);
    let v: serde_json::Value = serde_json::from_slice(&unspent.stdout).unwrap();
    let mut from_addr = None;
    for u in v.as_array().unwrap() {
        if let Some(a) = u["address"].as_str() {
            from_addr = Some(a.to_string());
            break;
        }
    }
    let from_addr = from_addr.expect("mature utxo in zcashd wallet");

    let r = zcli(&[
        "z_sendmany",
        &from_addr,
        &amounts,
        "1",
        "null",
        "AllowFullyTransparent",
    ]);
    let opid = String::from_utf8_lossy(&r.stdout).trim().to_string();
    let mut funding_txid: Option<String> = None;
    for _ in 0..30 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let r = zcli(&["z_getoperationresult", &format!("[\"{}\"]", opid)]);
        let s = String::from_utf8_lossy(&r.stdout);
        if s.contains("\"status\": \"success\"") {
            if let Some(idx) = s.find("\"txid\":") {
                let rest = &s[idx + 8..];
                if let Some(start) = rest.find('"') {
                    let r2 = &rest[start + 1..];
                    if let Some(end) = r2.find('"') {
                        funding_txid = Some(r2[..end].to_string());
                        break;
                    }
                }
            }
        } else if s.contains("\"status\": \"failed\"") {
            panic!("orchard funding failed: {}", s);
        }
    }
    let funding_txid = funding_txid.expect("funded");
    zcli(&["generate", "1"]);
    eprintln!("✓ funded ORCHARD vault: {}", funding_txid);

    // ---- (D) Decrypt Orchard Action via our domain path ----
    let raw = zcli(&["getrawtransaction", &funding_txid]);
    let raw_hex = String::from_utf8_lossy(&raw.stdout).trim().to_string();
    let funding_tx_bytes = hex::decode(&raw_hex).unwrap();
    let funding_tx = Transaction::read(&funding_tx_bytes[..], BranchId::Nu6).unwrap();
    let orchard_bundle = funding_tx.orchard_bundle().expect("orchard bundle in funding tx");

    let ivk: IncomingViewingKey = fvk.to_ivk(Scope::External);
    let prepared_ivk = PreparedIncomingViewingKey::new(&ivk);
    let mut our_note: Option<(usize, OrchardNote)> = None;
    for (i, action) in orchard_bundle.actions().iter().enumerate() {
        let domain = OrchardDomain::for_action(action);
        if let Some((note, _to, _memo)) =
            zcash_note_encryption::try_note_decryption(&domain, &prepared_ivk, action)
        {
            our_note = Some((i, note));
            break;
        }
    }
    let (our_action_idx, our_note) = our_note.expect("decrypted");
    eprintln!(
        "✓ decrypted Orchard note: value = {} zat (action[{}])",
        our_note.value().inner(),
        our_action_idx
    );

    // ---- (E) Reconstruct merkle witness ----
    let info = zcli(&["getblockchaininfo"]);
    let info_str = String::from_utf8_lossy(&info.stdout);
    let tip_height: u32 = {
        let v: serde_json::Value = serde_json::from_str(&info_str).unwrap();
        v["blocks"].as_u64().unwrap() as u32
    };
    let mut tree: FrontierTree<MerkleHashOrchard, 32> = FrontierTree::empty();
    let mut witness: Option<IncrementalWitness<MerkleHashOrchard, 32>> = None;
    let our_cmx_bytes = {
        let cm = our_note.commitment();
        let cmx: orchard::note::ExtractedNoteCommitment = cm.into();
        cmx.to_bytes()
    };
    eprintln!("scanning {} blocks for our cmx...", tip_height);
    for h in 1u32..=tip_height {
        let bh = zcli(&["getblockhash", &h.to_string()]);
        let block_hash = String::from_utf8_lossy(&bh.stdout).trim().to_string();
        let br = zcli(&["getblock", &block_hash, "2"]);
        let block_json: serde_json::Value = serde_json::from_slice(&br.stdout).unwrap();
        let txs = block_json["tx"].as_array().unwrap();
        for tx_obj in txs {
            let txid = tx_obj["txid"].as_str().unwrap_or_default();
            if let Some(actions) = tx_obj["orchard"]["actions"].as_array() {
                for a in actions {
                    let cmx_hex = a["cmx"].as_str().unwrap();
                    let mut cmx_bytes = [0u8; 32];
                    hex::decode_to_slice(cmx_hex, &mut cmx_bytes).unwrap();
                    let node = MerkleHashOrchard::from_bytes(&cmx_bytes)
                        .into_option()
                        .expect("cmx parses as LE Pallas::Base");
                    tree.append(node).unwrap();
                    if let Some(w) = witness.as_mut() {
                        w.append(node).unwrap();
                    }
                    let is_our = txid == funding_txid && cmx_bytes == our_cmx_bytes;
                    if is_our && witness.is_none() {
                        witness = IncrementalWitness::from_tree(tree.clone());
                    }
                }
            }
        }
    }
    let witness = witness.expect("witnessed our orchard note");
    let merkle_path: OrchardMerklePath = witness.path().expect("orchard merkle path").into();
    eprintln!(
        "✓ orchard witness reconstructed (tree.size={})",
        tree.size()
    );

    // ---- (F) Build unsigned PCZT bundle via our coordinator module ----
    let orchard_anchor = Anchor::from(witness.root());
    let send_value = our_note.value().inner() - 15_000;
    let unsigned = build_unsigned_pczt(BuildSpendInputs {
        vault_fvk: fvk.clone(),
        vault_payment_address: recipient_addr,
        note: our_note.clone(),
        merkle_path,
        anchor: orchard_anchor,
        recipient: recipient_addr, // self-send (round-trip)
        amount_zat: send_value,
        fee_zat: 15_000,
        anchor_height: tip_height,
        _marker: std::marker::PhantomData,
    })
    .expect("build_unsigned_pczt");
    let mut pczt = unsigned.pczt;
    let spend_action_index = unsigned.spend_action_index;
    eprintln!(
        "✓ orchard PCZT bundle constructed (via coordinator::orchard::builder), spend_action_index={}",
        spend_action_index
    );

    // ---- (G) Halo 2 prove ----
    eprintln!("⏳ building Orchard ProvingKey (~45s)...");
    let pk = orchard::circuit::ProvingKey::build();
    eprintln!("⏳ creating Orchard Halo 2 proof...");
    let t0 = Instant::now();
    pczt.create_proof(&pk, &mut sys_rng)
        .expect("orchard create_proof");
    eprintln!("✓ orchard proof in {:.2}s", t0.elapsed().as_secs_f32());

    // ---- (H) ZIP-244 sighash via our coordinator module ----
    let expiry_height = tip_height + 40;
    let sighash_bytes =
        compute_shielded_sighash(&pczt, BranchId::Nu6, expiry_height).expect("sighash");
    eprintln!("real Orchard ZIP-244 sighash = 0x{}", hex::encode(sighash_bytes));

    // ---- (I) finalize_io (sets bsk) ----
    pczt.finalize_io(sighash_bytes, &mut sys_rng)
        .expect("finalize_io");

    // ---- (J) FROST-RedPallas round in-process ----
    let alpha: pallas::Scalar = pczt.actions()[spend_action_index]
        .spend()
        .alpha()
        .as_ref()
        .copied()
        .expect("orchard alpha");
    let randomized = RandomizedParams::from_randomizer(&pubkey_package, alpha);
    let participating: Vec<_> = key_packages.keys().copied().take(K_SIG as usize).collect();
    let mut nonces = HashMap::new();
    let mut commitments = BTreeMap::new();
    for id in &participating {
        let (n, c) = frost_pal::round1::commit(key_packages[id].secret_share(), &mut sys_rng);
        nonces.insert(*id, n);
        commitments.insert(*id, c);
    }
    let sp = frost_pal::SigningPackage::new(commitments, &sighash_bytes);
    let mut shares_out = HashMap::new();
    for id in &participating {
        let s = frost_pal::round2::sign(
            &sp,
            &nonces[id],
            &key_packages[id],
            randomized.randomizer_point(),
        )
        .unwrap();
        shares_out.insert(*id, s);
    }
    let gs = frost_pal::aggregate(&sp, &shares_out, &pubkey_package, &randomized).unwrap();
    let sig_bytes: [u8; 64] = gs.serialize();
    eprintln!("✓ FROST-RedPallas 5-of-7 signed real Orchard sighash");

    // ---- (K) Apply signature via our coordinator module ----
    apply_signature(&mut pczt, spend_action_index, sighash_bytes, sig_bytes)
        .expect("apply_signature");

    // ---- (L) extract + bind + freeze via our coordinator module ----
    let finalised = extract_and_freeze(pczt, sighash_bytes, BranchId::Nu6, expiry_height)
        .expect("extract_and_freeze");
    eprintln!("✓ orchard tx serialized: {} bytes", finalised.raw_tx.len());

    // ---- (M) Broadcast via zcashd sendrawtransaction ----
    let r = zcli(&["sendrawtransaction", &hex::encode(&finalised.raw_tx)]);
    let stdout = String::from_utf8_lossy(&r.stdout);
    let stderr = String::from_utf8_lossy(&r.stderr);
    if !(r.status.success() && !stdout.trim().is_empty()) {
        panic!("orchard broadcast rejected: {:?} {:?}", stdout, stderr);
    }
    let txid = stdout.trim().trim_matches('"').to_string();
    zcli(&["generate", "1"]);
    eprintln!("🎉 LIVE ORCHARD THRESHOLD SPEND MINED: {}", txid);
}
