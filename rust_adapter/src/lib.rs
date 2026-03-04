use bbs::prelude::*;
use bbs::{pm_hidden, pm_revealed};
use bls12_381::{G1Affine, G1Projective, Scalar};
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::time::Instant;

fn hash_once(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn hash_many(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(p);
    }
    hasher.finalize().into()
}

fn expand_digest(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut state = seed.to_vec();
    while out.len() < out_len {
        state = hash_once(&state).to_vec();
        out.extend_from_slice(&state);
    }
    out.truncate(out_len);
    out
}

fn hash_to_scalar(parts: &[&[u8]]) -> Scalar {
    let h0 = hash_many(parts);
    let h1 = hash_many(&[b"expand|", &h0]);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h0);
    wide[32..].copy_from_slice(&h1);
    Scalar::from_bytes_wide(&wide)
}

fn hash_to_g1(parts: &[&[u8]]) -> G1Projective {
    G1Projective::generator() * hash_to_scalar(parts)
}

fn ensure_bytes(name: &str, data: &[u8]) -> PyResult<()> {
    if data.is_empty() {
        return Err(PyTypeError::new_err(format!("{name} must not be empty")));
    }
    Ok(())
}

thread_local! {
    static ISSUER_KEYS_CACHE: RefCell<Option<(PublicKey, SecretKey)>> = RefCell::new(None);
}

fn get_or_init_issuer_keys(message_count: usize) -> PyResult<(PublicKey, SecretKey)> {
    ISSUER_KEYS_CACHE.with(|cell| {
        if let Some((pk, sk)) = cell.borrow().as_ref() {
            return Ok((pk.clone(), sk.clone()));
        }
        let (pk, sk) = Issuer::new_keys(message_count)
            .map_err(|e| PyTypeError::new_err(format!("bbs keygen failed: {e}")))?;
        *cell.borrow_mut() = Some((pk.clone(), sk.clone()));
        Ok((pk, sk))
    })
}

fn parse_g1(bytes: &[u8], name: &str) -> PyResult<G1Projective> {
    if bytes.len() != 48 {
        return Err(PyTypeError::new_err(format!("{name} must be 48 bytes")));
    }
    let mut arr = [0u8; 48];
    arr.copy_from_slice(bytes);
    let aff_opt = G1Affine::from_compressed(&arr);
    let aff = Option::<G1Affine>::from(aff_opt)
        .ok_or_else(|| PyTypeError::new_err(format!("{name} is not a valid compressed G1 point")))?;
    Ok(G1Projective::from(aff))
}

fn parse_scalar(bytes: &[u8], name: &str) -> PyResult<Scalar> {
    if bytes.len() != 32 {
        return Err(PyTypeError::new_err(format!("{name} must be 32 bytes")));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    let s_opt = Scalar::from_bytes(&arr);
    Option::<Scalar>::from(s_opt)
        .ok_or_else(|| PyTypeError::new_err(format!("{name} is not a canonical scalar")))
}

fn compute_bind_challenge(
    window_index: u64,
    context: &str,
    nym_pub: &[u8],
    se_attestation: &[u8],
    h_int_ec: &[u8],
    c1: &[u8],
    c2: &[u8],
    rev_tag: &[u8],
    pi_bbs: &[u8],
    a1: &[u8],
    a2: &[u8],
    a3: &[u8],
) -> Scalar {
    hash_to_scalar(&[
        b"bind_chal|",
        &window_index.to_be_bytes(),
        context.as_bytes(),
        nym_pub,
        se_attestation,
        h_int_ec,
        c1,
        c2,
        rev_tag,
        pi_bbs,
        a1,
        a2,
        a3,
    ])
}

fn build_bind_proof(
    window_index: u64,
    context: &str,
    nym_pub: &[u8],
    se_attestation: &[u8],
    h_int_ec: &[u8],
    m: Scalar,
    r: Scalar,
    c1_pt: G1Projective,
    c2_pt: G1Projective,
    rev_pt: G1Projective,
    pi_bbs: &[u8],
) -> (Vec<u8>, f64) {
    let t0 = Instant::now();
    let g = G1Projective::generator();
    let pk_t = g * hash_to_scalar(&[b"ta_sk_demo|"]);
    let h_rev_base = hash_to_g1(&[b"rev_base|", context.as_bytes(), &window_index.to_be_bytes()]);

    let t_r = hash_to_scalar(&[
        b"t_r|",
        &window_index.to_be_bytes(),
        context.as_bytes(),
        nym_pub,
        se_attestation,
        h_int_ec,
    ]);
    let t_m = hash_to_scalar(&[
        b"t_m|",
        &window_index.to_le_bytes(),
        context.as_bytes(),
        h_int_ec,
        se_attestation,
    ]);

    let a1 = g * t_r;
    let a2 = pk_t * t_r + g * t_m;
    let a3 = h_rev_base * t_m;

    let a1_b = G1Affine::from(a1).to_compressed();
    let a2_b = G1Affine::from(a2).to_compressed();
    let a3_b = G1Affine::from(a3).to_compressed();
    let c1_b = G1Affine::from(c1_pt).to_compressed();
    let c2_b = G1Affine::from(c2_pt).to_compressed();
    let rev_b = G1Affine::from(rev_pt).to_compressed();

    let c = compute_bind_challenge(
        window_index,
        context,
        nym_pub,
        se_attestation,
        h_int_ec,
        &c1_b,
        &c2_b,
        &rev_b,
        pi_bbs,
        &a1_b,
        &a2_b,
        &a3_b,
    );
    let z_r = t_r + c * r;
    let z_m = t_m + c * m;

    let mut proof = Vec::with_capacity(48 * 3 + 32 * 2);
    proof.extend_from_slice(&a1_b);
    proof.extend_from_slice(&a2_b);
    proof.extend_from_slice(&a3_b);
    proof.extend_from_slice(&z_r.to_bytes());
    proof.extend_from_slice(&z_m.to_bytes());
    (proof, t0.elapsed().as_secs_f64() * 1000.0)
}

fn verify_bind_proof_internal(
    window_index: u64,
    context: &str,
    nym_pub: &[u8],
    se_attestation: &[u8],
    h_int_ec: &[u8],
    c1: &[u8],
    c2: &[u8],
    rev_tag: &[u8],
    pi_bbs: &[u8],
    pi_bind: &[u8],
) -> PyResult<bool> {
    if pi_bind.len() != (48 * 3 + 32 * 2) {
        return Ok(false);
    }
    let a1 = parse_g1(&pi_bind[0..48], "a1")?;
    let a2 = parse_g1(&pi_bind[48..96], "a2")?;
    let a3 = parse_g1(&pi_bind[96..144], "a3")?;
    let z_r = parse_scalar(&pi_bind[144..176], "z_r")?;
    let z_m = parse_scalar(&pi_bind[176..208], "z_m")?;

    let c1_pt = parse_g1(c1, "c1")?;
    let c2_pt = parse_g1(c2, "c2")?;
    let rev_pt = parse_g1(rev_tag, "rev_tag")?;

    let g = G1Projective::generator();
    let pk_t = g * hash_to_scalar(&[b"ta_sk_demo|"]);
    let h_rev_base = hash_to_g1(&[b"rev_base|", context.as_bytes(), &window_index.to_be_bytes()]);

    let c = compute_bind_challenge(
        window_index,
        context,
        nym_pub,
        se_attestation,
        h_int_ec,
        c1,
        c2,
        rev_tag,
        pi_bbs,
        &pi_bind[0..48],
        &pi_bind[48..96],
        &pi_bind[96..144],
    );

    let lhs1 = g * z_r;
    let rhs1 = a1 + c1_pt * c;
    if lhs1 != rhs1 {
        return Ok(false);
    }

    let lhs2 = pk_t * z_r + g * z_m;
    let rhs2 = a2 + c2_pt * c;
    if lhs2 != rhs2 {
        return Ok(false);
    }

    let lhs3 = h_rev_base * z_m;
    let rhs3 = a3 + rev_pt * c;
    if lhs3 != rhs3 {
        return Ok(false);
    }

    Ok(true)
}

#[pyfunction]
#[pyo3(signature = (
    *,
    window_index,
    context,
    nym_pub,
    se_attestation,
    h_int_ec,
    m_id_secret,
    cred_public
))]
fn compute_wobj_components(
    py: Python<'_>,
    window_index: u64,
    context: &str,
    nym_pub: &[u8],
    se_attestation: &[u8],
    h_int_ec: &[u8],
    m_id_secret: &[u8],
    cred_public: &[u8],
) -> PyResult<PyObject> {
    ensure_bytes("nym_pub", nym_pub)?;
    ensure_bytes("se_attestation", se_attestation)?;
    ensure_bytes("h_int_ec", h_int_ec)?;
    ensure_bytes("m_id_secret", m_id_secret)?;
    ensure_bytes("cred_public", cred_public)?;

    let m = hash_to_scalar(&[b"m_id|", m_id_secret]);
    let m_bytes = m.to_bytes();

    // Authenticated pseudonym derivation using BBS+ signature proof of knowledge.
    let mut msg0 = Vec::with_capacity(m_bytes.len() + 16);
    msg0.extend_from_slice(&m_bytes);
    msg0.extend_from_slice(&window_index.to_be_bytes());

    let mut msg1 = Vec::with_capacity(nym_pub.len() + context.len());
    msg1.extend_from_slice(nym_pub);
    msg1.extend_from_slice(context.as_bytes());

    let mut msg2 = Vec::with_capacity(h_int_ec.len() + cred_public.len());
    msg2.extend_from_slice(h_int_ec);
    msg2.extend_from_slice(cred_public);

    let mut msg3 = Vec::with_capacity(se_attestation.len() + 16);
    msg3.extend_from_slice(se_attestation);
    msg3.extend_from_slice(&window_index.to_le_bytes());

    let mut msg4 = Vec::with_capacity(context.len() + 32);
    msg4.extend_from_slice(context.as_bytes());
    msg4.extend_from_slice(hash_once(se_attestation).as_slice());

    let preimages = vec![msg0, msg1, msg2, msg3, msg4];

    let t0 = Instant::now();
    let (pk, sk) = get_or_init_issuer_keys(preimages.len())?;
    let messages: Vec<SignatureMessage> = preimages.iter().map(|m| SignatureMessage::hash(m)).collect();
    let signature = Signature::new(messages.as_slice(), &sk, &pk)
        .map_err(|e| PyTypeError::new_err(format!("bbs sign failed: {e}")))?;

    let nonce = Verifier::generate_proof_nonce();
    // Reveal one message and hide the rest.
    let proof_request = Verifier::new_proof_request(&[1], &pk)
        .map_err(|e| PyTypeError::new_err(format!("bbs proof request failed: {e}")))?;
    let proof_messages = vec![
        pm_hidden!(preimages[0].as_slice()),
        pm_revealed!(preimages[1].as_slice()),
        pm_hidden!(preimages[2].as_slice()),
        pm_hidden!(preimages[3].as_slice()),
        pm_hidden!(preimages[4].as_slice()),
    ];
    let pok = Prover::commit_signature_pok(&proof_request, proof_messages.as_slice(), &signature)
        .map_err(|e| PyTypeError::new_err(format!("bbs commit pok failed: {e}")))?;
    let challenge = Prover::create_challenge_hash(std::slice::from_ref(&pok), None, &nonce)
        .map_err(|e| PyTypeError::new_err(format!("bbs challenge failed: {e}")))?;
    let proof = Prover::generate_signature_pok(pok, &challenge)
        .map_err(|e| PyTypeError::new_err(format!("bbs proof generation failed: {e}")))?;
    Verifier::verify_signature_pok(&proof_request, &proof, &nonce)
        .map_err(|e| PyTypeError::new_err(format!("bbs verify failed: {e}")))?;
    let pi_bbs = proof.to_bytes_compressed_form();
    let bbs_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Generate an ElGamal-style ciphertext and revocation tag in G1 for conditional privacy.
    let t0 = Instant::now();
    let g = G1Projective::generator();
    let r = hash_to_scalar(&[
        b"r|",
        &window_index.to_be_bytes(),
        context.as_bytes(),
        nym_pub,
        se_attestation,
        h_int_ec,
        cred_public,
    ]);
    let y_id = g * m;
    let sk_t = hash_to_scalar(&[b"ta_sk_demo|"]);
    let pk_t = g * sk_t;
    let c1_pt = g * r;
    let c2_pt = pk_t * r + y_id;
    let h_rev_base = hash_to_g1(&[b"rev_base|", context.as_bytes(), &window_index.to_be_bytes()]);
    let rev_pt = h_rev_base * m;

    let c1 = G1Affine::from(c1_pt).to_compressed().to_vec();
    let c2 = G1Affine::from(c2_pt).to_compressed().to_vec();
    let rev_tag = G1Affine::from(rev_pt).to_compressed().to_vec();
    let elg_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Construct a non-interactive zero-knowledge (NIZK) proof to bind the shared witness.
    let (pi_bind, nizk_ms) = build_bind_proof(
        window_index,
        context,
        nym_pub,
        se_attestation,
        h_int_ec,
        m,
        r,
        c1_pt,
        c2_pt,
        rev_pt,
        pi_bbs.as_slice(),
    );
    if !verify_bind_proof_internal(
        window_index,
        context,
        nym_pub,
        se_attestation,
        h_int_ec,
        c1.as_slice(),
        c2.as_slice(),
        rev_tag.as_slice(),
        pi_bbs.as_slice(),
        pi_bind.as_slice(),
    )? {
        return Err(PyTypeError::new_err("internal bind proof self-verification failed"));
    }

    let timings = PyDict::new(py);
    timings.set_item("bbs_prove_ms", bbs_ms)?;
    timings.set_item("elgamal_enc_ms", elg_ms)?;
    timings.set_item("nizk_bind_ms", nizk_ms)?;

    let out = PyDict::new(py);
    out.set_item("c1", c1)?;
    out.set_item("c2", c2)?;
    out.set_item("rev_tag", rev_tag)?;
    out.set_item("pi_bbs", pi_bbs)?;
    out.set_item("pi_bind", pi_bind)?;
    out.set_item("timings_ms", timings)?;
    Ok(out.into())
}

#[pyfunction]
#[pyo3(signature = (
    *,
    window_index,
    context,
    nym_pub,
    se_attestation,
    h_int_ec,
    c1,
    c2,
    rev_tag,
    pi_bbs,
    pi_bind
))]
fn verify_wobj_components(
    window_index: u64,
    context: &str,
    nym_pub: &[u8],
    se_attestation: &[u8],
    h_int_ec: &[u8],
    c1: &[u8],
    c2: &[u8],
    rev_tag: &[u8],
    pi_bbs: &[u8],
    pi_bind: &[u8],
) -> PyResult<bool> {
    verify_bind_proof_internal(
        window_index,
        context,
        nym_pub,
        se_attestation,
        h_int_ec,
        c1,
        c2,
        rev_tag,
        pi_bbs,
        pi_bind,
    )
}

#[pymodule]
fn vpass_pairing_adapter_real(_py: Python<'_>, m: &PyModule) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(compute_wobj_components, m)?)?;
    m.add_function(wrap_pyfunction!(verify_wobj_components, m)?)?;
    Ok(())
}
