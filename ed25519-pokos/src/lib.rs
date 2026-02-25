#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use ed25519_heea::{SigningKey, VerificationKey};
use sha2::{Digest, Sha512};
use sha512_circuit::{
    INITIAL_STATE as SHA512_INITIAL_STATE, Sha512MessageInstance, Sha512MultiBlockProof,
    Sha512ProofSettings, deserialize_multi_block_proof, prove_message_with_settings,
    serialize_multi_block_proof, verify_message_proof_with_settings,
};

pub const DEFAULT_REG_CONTEXT: &[u8] = b"ed25519-pokos-reg-v1";
pub const DEFAULT_AUTH_CONTEXT: &[u8] = b"ed25519-pokos-auth-v1";
pub const DEFAULT_COMMIT_DOMAIN: &[u8] = b"ed25519-pokos-seed-commit-v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seed(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedCommitment(pub Vec<u8>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageDigest(pub Vec<u8>);

impl AsRef<[u8]> for MessageDigest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationProof {
    // Temporary bridge proof: reveals seed bytes.
    BridgeRevealedSeed {
        stage_a_seed_hash: StageASeedHashProof,
        revealed_seed: [u8; 32],
        binding_tag: [u8; 64],
    },
    // Future private-witness proof shape.
    PrivateWitness {
        opaque_proof: Vec<u8>,
        binding_tag: [u8; 64],
        version: u16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthProof(pub Vec<u8>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PokosParams {
    pub version: u16,
    pub registration_circuit_id: String,
    pub auth_circuit_id: String,
    pub seed_hash_id: String,
    pub message_hash_id: String,
    pub commitment_scheme_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationArtifact<P> {
    pub proof: P,
    pub public_key: PublicKey,
    pub seed_commitment: SeedCommitment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageAuthArtifact<P, D> {
    pub proof: P,
    pub public_key: PublicKey,
    pub seed_commitment: SeedCommitment,
    pub digest: D,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PokosError {
    EmptyContext,
    EmptyCommitment,
    EmptyDigest,
    PublicKeyMismatch,
    CommitmentMismatch,
    DigestMismatch,
    VerifierPolicyMismatch,
    NotRegistered,
    InvalidSha512Proof,
    UnsupportedProofKind,
    InvalidPrivateWitnessPayload,
    Backend(String),
}

impl Display for PokosError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyContext => write!(f, "context must not be empty"),
            Self::EmptyCommitment => write!(f, "seed commitment must not be empty"),
            Self::EmptyDigest => write!(f, "message digest must not be empty"),
            Self::PublicKeyMismatch => write!(f, "public key does not match derived key"),
            Self::CommitmentMismatch => write!(f, "seed commitment opening does not match seed"),
            Self::DigestMismatch => write!(f, "message digest mismatch"),
            Self::VerifierPolicyMismatch => write!(f, "proof settings do not match verifier policy"),
            Self::NotRegistered => write!(f, "public key and seed commitment are not registered"),
            Self::InvalidSha512Proof => write!(f, "invalid sha512-circuit proof payload"),
            Self::UnsupportedProofKind => write!(f, "unsupported proof kind for this backend"),
            Self::InvalidPrivateWitnessPayload => write!(f, "invalid private witness payload"),
            Self::Backend(msg) => write!(f, "backend error: {msg}"),
        }
    }
}

impl Error for PokosError {}

pub trait MessageHasher {
    type Digest: AsRef<[u8]> + Clone + Eq;
    fn hash_message(context: &[u8], message: &[u8]) -> Self::Digest;
}

pub trait SeedToPublicKey {
    type Error;
    fn derive_public_key(seed: &Seed) -> Result<PublicKey, Self::Error>;
}

pub trait SeedCommitmentScheme {
    type Error;

    fn commit(
        seed: &Seed,
        commitment_opening: &[u8],
        domain_separator: &[u8],
    ) -> Result<SeedCommitment, Self::Error>;
}

pub trait PokosRegistrar {
    type RegistrationProof;
    type Error;

    fn register(
        &self,
        seed: Seed,
        reg_context: &[u8],
    ) -> Result<RegistrationArtifact<Self::RegistrationProof>, Self::Error>;
}

pub trait PokosAuthenticator {
    type AuthProof;
    type Error;
    type Digest: AsRef<[u8]> + Clone + Eq;

    fn prove_message(
        &self,
        seed: Seed,
        commitment_opening: &[u8],
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        message: &[u8],
        auth_context: &[u8],
    ) -> Result<MessageAuthArtifact<Self::AuthProof, Self::Digest>, Self::Error>;
}

pub trait PokosVerifier {
    type RegistrationProof;
    type AuthProof;
    type Error;
    type Digest: AsRef<[u8]> + Clone + Eq;

    fn verify_registration(
        &self,
        proof: &Self::RegistrationProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<bool, Self::Error>;

    fn verify_message(
        &self,
        proof: &Self::AuthProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        message: &[u8],
        auth_context: &[u8],
        expected_digest: &Self::Digest,
    ) -> Result<bool, Self::Error>;
}

pub trait RegistrationStore {
    type Error;

    fn insert(
        &mut self,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
    ) -> Result<(), Self::Error>;

    fn is_registered(
        &self,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
    ) -> Result<bool, Self::Error>;
}

pub struct PokosCoordinator<B, S> {
    backend: B,
    store: S,
}

impl<B, S> PokosCoordinator<B, S> {
    pub fn new(backend: B, store: S) -> Self {
        Self { backend, store }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }
}

impl<B, S> PokosCoordinator<B, S>
where
    B: PokosRegistrar<RegistrationProof = RegistrationProof, Error = PokosError>
        + PokosAuthenticator<AuthProof = AuthProof, Error = PokosError, Digest = MessageDigest>
        + PokosVerifier<
            RegistrationProof = RegistrationProof,
            AuthProof = AuthProof,
            Error = PokosError,
            Digest = MessageDigest,
        >,
    S: RegistrationStore<Error = PokosError>,
{
    pub fn register_and_store(
        &mut self,
        seed: Seed,
        reg_context: &[u8],
    ) -> Result<RegistrationArtifact<RegistrationProof>, PokosError> {
        let artifact = self.backend.register(seed, reg_context)?;
        let ok = self.backend.verify_registration(
            &artifact.proof,
            artifact.public_key,
            &artifact.seed_commitment,
            reg_context,
        )?;
        if !ok {
            return Err(PokosError::InvalidSha512Proof);
        }
        self.store
            .insert(artifact.public_key, &artifact.seed_commitment)?;
        Ok(artifact)
    }

    pub fn prove_message(
        &self,
        seed: Seed,
        commitment_opening: &[u8],
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        message: &[u8],
        auth_context: &[u8],
    ) -> Result<MessageAuthArtifact<AuthProof, MessageDigest>, PokosError> {
        self.backend.prove_message(
            seed,
            commitment_opening,
            public_key,
            seed_commitment,
            message,
            auth_context,
        )
    }

    pub fn verify_message_with_registration(
        &self,
        proof: &AuthProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        message: &[u8],
        auth_context: &[u8],
        expected_digest: &MessageDigest,
    ) -> Result<bool, PokosError> {
        if !self.store.is_registered(public_key, seed_commitment)? {
            return Err(PokosError::NotRegistered);
        }
        self.backend.verify_message(
            proof,
            public_key,
            seed_commitment,
            message,
            auth_context,
            expected_digest,
        )
    }
}

#[derive(Default, Debug)]
pub struct InMemoryRegistrationStore {
    entries: BTreeSet<(PublicKey, Vec<u8>)>,
}

impl InMemoryRegistrationStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RegistrationStore for InMemoryRegistrationStore {
    type Error = PokosError;

    fn insert(
        &mut self,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
    ) -> Result<(), Self::Error> {
        if seed_commitment.0.is_empty() {
            return Err(PokosError::EmptyCommitment);
        }
        self.entries
            .insert((public_key, seed_commitment.0.clone()));
        Ok(())
    }

    fn is_registered(
        &self,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
    ) -> Result<bool, Self::Error> {
        if seed_commitment.0.is_empty() {
            return Err(PokosError::EmptyCommitment);
        }
        Ok(self
            .entries
            .contains(&(public_key, seed_commitment.0.clone())))
    }
}

pub struct Sha512MessageHasher;

impl MessageHasher for Sha512MessageHasher {
    type Digest = MessageDigest;

    fn hash_message(context: &[u8], message: &[u8]) -> Self::Digest {
        let mut hasher = Sha512::new();
        hasher.update((context.len() as u64).to_le_bytes());
        hasher.update(context);
        hasher.update((message.len() as u64).to_le_bytes());
        hasher.update(message);
        MessageDigest(hasher.finalize().to_vec())
    }
}

pub struct Ed25519HeeaKeyDeriver;

impl SeedToPublicKey for Ed25519HeeaKeyDeriver {
    type Error = PokosError;

    fn derive_public_key(seed: &Seed) -> Result<PublicKey, Self::Error> {
        let signing = SigningKey::from_bytes(&seed.0);
        let vk: VerificationKey = signing.verification_key();
        Ok(PublicKey(vk.into()))
    }
}

pub struct Sha512SeedCommitment;

impl SeedCommitmentScheme for Sha512SeedCommitment {
    type Error = PokosError;

    fn commit(
        seed: &Seed,
        commitment_opening: &[u8],
        domain_separator: &[u8],
    ) -> Result<SeedCommitment, Self::Error> {
        if domain_separator.is_empty() {
            return Err(PokosError::EmptyContext);
        }

        let mut hasher = Sha512::new();
        hasher.update((domain_separator.len() as u64).to_le_bytes());
        hasher.update(domain_separator);
        hasher.update(seed.0);
        hasher.update((commitment_opening.len() as u64).to_le_bytes());
        hasher.update(commitment_opening);
        Ok(SeedCommitment(hasher.finalize().to_vec()))
    }
}

pub trait StageASeedHashEngine {
    fn prove_registration(
        &self,
        seed: &Seed,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<RegistrationProof, PokosError>;

    fn verify_registration(
        &self,
        proof: &RegistrationProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<bool, PokosError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PrivateSeedStageAEngine;

impl StageASeedHashEngine for PrivateSeedStageAEngine {
    fn prove_registration(
        &self,
        _seed: &Seed,
        _public_key: PublicKey,
        _seed_commitment: &SeedCommitment,
        _reg_context: &[u8],
    ) -> Result<RegistrationProof, PokosError> {
        Err(PokosError::Backend(
            "private-witness Stage A engine is not implemented yet".to_string(),
        ))
    }

    fn verify_registration(
        &self,
        _proof: &RegistrationProof,
        _public_key: PublicKey,
        _seed_commitment: &SeedCommitment,
        _reg_context: &[u8],
    ) -> Result<bool, PokosError> {
        Err(PokosError::Backend(
            "private-witness Stage A engine is not implemented yet".to_string(),
        ))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PublicSeedSha512StageABridge;

impl PublicSeedSha512StageABridge {
    fn registration_binding_tag(
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
        seed_hash_digest: &[u8; 64],
    ) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(b"registration-binding-v1");
        hasher.update(public_key.0);
        hasher.update((seed_commitment.0.len() as u64).to_le_bytes());
        hasher.update(&seed_commitment.0);
        hasher.update((reg_context.len() as u64).to_le_bytes());
        hasher.update(reg_context);
        hasher.update(seed_hash_digest);
        hasher.finalize().into()
    }
}

impl StageASeedHashEngine for PublicSeedSha512StageABridge {
    fn prove_registration(
        &self,
        seed: &Seed,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<RegistrationProof, PokosError> {
        let stage_a_seed_hash = prove_seed_hash_statement(seed)?;
        let binding_tag = Self::registration_binding_tag(
            public_key,
            seed_commitment,
            reg_context,
            &stage_a_seed_hash.digest,
        );
        Ok(RegistrationProof::BridgeRevealedSeed {
            stage_a_seed_hash,
            revealed_seed: seed.0,
            binding_tag,
        })
    }

    fn verify_registration(
        &self,
        proof: &RegistrationProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<bool, PokosError> {
        let RegistrationProof::BridgeRevealedSeed {
            stage_a_seed_hash,
            revealed_seed,
            binding_tag,
        } = proof
        else {
            return Err(PokosError::UnsupportedProofKind);
        };

        let expected_binding = Self::registration_binding_tag(
            public_key,
            seed_commitment,
            reg_context,
            &stage_a_seed_hash.digest,
        );
        if *binding_tag != expected_binding {
            return Ok(false);
        }

        let seed = Seed(*revealed_seed);
        if !stage_a_seed_hash.verify_against_message(&seed.0)? {
            return Ok(false);
        }
        let derived_pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed)?;
        if derived_pk != public_key {
            return Ok(false);
        }
        let derived_commitment = Sha512SeedCommitment::commit(&seed, &[], DEFAULT_COMMIT_DOMAIN)?;
        Ok(derived_commitment == *seed_commitment)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BridgeBackend<E = PublicSeedSha512StageABridge> {
    stage_a: E,
}

impl<E> BridgeBackend<E> {
    pub fn new(stage_a: E) -> Self {
        Self { stage_a }
    }

    fn message_proof_bytes(
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        digest: &MessageDigest,
        auth_context: &[u8],
    ) -> Vec<u8> {
        let mut hasher = Sha512::new();
        hasher.update(b"auth-proof-v0");
        hasher.update(public_key.0);
        hasher.update((seed_commitment.0.len() as u64).to_le_bytes());
        hasher.update(&seed_commitment.0);
        hasher.update((digest.0.len() as u64).to_le_bytes());
        hasher.update(&digest.0);
        hasher.update((auth_context.len() as u64).to_le_bytes());
        hasher.update(auth_context);
        hasher.finalize().to_vec()
    }
}

impl Default for BridgeBackend<PublicSeedSha512StageABridge> {
    fn default() -> Self {
        Self {
            stage_a: PublicSeedSha512StageABridge,
        }
    }
}

#[deprecated(note = "Use BridgeBackend instead; this is a temporary seed-disclosure bridge.")]
pub type InsecureReferenceBackend = BridgeBackend<PublicSeedSha512StageABridge>;

impl<E> PokosRegistrar for BridgeBackend<E>
where
    E: StageASeedHashEngine,
{
    type RegistrationProof = RegistrationProof;
    type Error = PokosError;

    fn register(
        &self,
        seed: Seed,
        reg_context: &[u8],
    ) -> Result<RegistrationArtifact<Self::RegistrationProof>, Self::Error> {
        if reg_context.is_empty() {
            return Err(PokosError::EmptyContext);
        }
        let public_key = Ed25519HeeaKeyDeriver::derive_public_key(&seed)?;
        let seed_commitment = Sha512SeedCommitment::commit(&seed, &[], DEFAULT_COMMIT_DOMAIN)?;
        let proof = self
            .stage_a
            .prove_registration(&seed, public_key, &seed_commitment, reg_context)?;
        Ok(RegistrationArtifact {
            proof,
            public_key,
            seed_commitment,
        })
    }
}

impl<E> PokosAuthenticator for BridgeBackend<E>
where
    E: StageASeedHashEngine,
{
    type AuthProof = AuthProof;
    type Error = PokosError;
    type Digest = MessageDigest;

    fn prove_message(
        &self,
        seed: Seed,
        commitment_opening: &[u8],
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        message: &[u8],
        auth_context: &[u8],
    ) -> Result<MessageAuthArtifact<Self::AuthProof, Self::Digest>, Self::Error> {
        if auth_context.is_empty() {
            return Err(PokosError::EmptyContext);
        }
        if seed_commitment.0.is_empty() {
            return Err(PokosError::EmptyCommitment);
        }

        let derived_pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed)?;
        if derived_pk != public_key {
            return Err(PokosError::PublicKeyMismatch);
        }
        let derived_commitment =
            Sha512SeedCommitment::commit(&seed, commitment_opening, DEFAULT_COMMIT_DOMAIN)?;
        if derived_commitment != *seed_commitment {
            return Err(PokosError::CommitmentMismatch);
        }

        let digest = Sha512MessageHasher::hash_message(auth_context, message);
        let proof = AuthProof(Self::message_proof_bytes(
            public_key,
            seed_commitment,
            &digest,
            auth_context,
        ));
        Ok(MessageAuthArtifact {
            proof,
            public_key,
            seed_commitment: seed_commitment.clone(),
            digest,
        })
    }
}

impl<E> PokosVerifier for BridgeBackend<E>
where
    E: StageASeedHashEngine,
{
    type RegistrationProof = RegistrationProof;
    type AuthProof = AuthProof;
    type Error = PokosError;
    type Digest = MessageDigest;

    fn verify_registration(
        &self,
        proof: &Self::RegistrationProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<bool, Self::Error> {
        if reg_context.is_empty() {
            return Err(PokosError::EmptyContext);
        }
        if seed_commitment.0.is_empty() {
            return Err(PokosError::EmptyCommitment);
        }
        self.stage_a
            .verify_registration(proof, public_key, seed_commitment, reg_context)
    }

    fn verify_message(
        &self,
        proof: &Self::AuthProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        message: &[u8],
        auth_context: &[u8],
        expected_digest: &Self::Digest,
    ) -> Result<bool, Self::Error> {
        if auth_context.is_empty() {
            return Err(PokosError::EmptyContext);
        }
        if seed_commitment.0.is_empty() {
            return Err(PokosError::EmptyCommitment);
        }
        if expected_digest.0.is_empty() {
            return Err(PokosError::EmptyDigest);
        }

        let recomputed = Sha512MessageHasher::hash_message(auth_context, message);
        if recomputed != *expected_digest {
            return Err(PokosError::DigestMismatch);
        }
        Ok(proof.0 == Self::message_proof_bytes(
            public_key,
            seed_commitment,
            expected_digest,
            auth_context,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageASeedHashProof {
    pub digest: [u8; 64],
    pub settings: Sha512ProofSettings,
    pub serialized_proof: Vec<u8>,
}

pub fn stage_a_sha512_verifier_policy() -> Sha512ProofSettings {
    Sha512ProofSettings {
        log_blowup: 3,
        log_final_poly_len: 4,
        num_queries: 2,
        commit_proof_of_work_bits: 1,
        query_proof_of_work_bits: 1,
        rng_seed: 1,
    }
}

impl StageASeedHashProof {
    pub fn from_multi_block_proof(proof: &Sha512MultiBlockProof) -> Result<Self, PokosError> {
        let serialized_proof =
            serialize_multi_block_proof(proof).map_err(|e| PokosError::Backend(e.to_string()))?;
        Ok(Self {
            digest: proof.digest,
            settings: proof.settings,
            serialized_proof,
        })
    }

    pub fn to_multi_block_proof(&self) -> Result<Sha512MultiBlockProof, PokosError> {
        let proof = deserialize_multi_block_proof(&self.serialized_proof)
            .map_err(|_| PokosError::InvalidSha512Proof)?;
        if proof.digest != self.digest || proof.settings != self.settings {
            return Err(PokosError::InvalidSha512Proof);
        }
        Ok(proof)
    }

    pub fn verify_against_message(&self, message: &[u8]) -> Result<bool, PokosError> {
        if self.settings != stage_a_sha512_verifier_policy() {
            return Err(PokosError::VerifierPolicyMismatch);
        }
        let proof = self.to_multi_block_proof()?;
        let instance = Sha512MessageInstance {
            initial_state: SHA512_INITIAL_STATE,
            message: message.to_vec(),
        };
        Ok(verify_message_proof_with_settings(
            &instance,
            &proof,
            stage_a_sha512_verifier_policy(),
        ))
    }
}

pub fn prove_seed_hash_statement(seed: &Seed) -> Result<StageASeedHashProof, PokosError> {
    let instance = Sha512MessageInstance {
        initial_state: SHA512_INITIAL_STATE,
        message: seed.0.to_vec(),
    };
    let proof = prove_message_with_settings(&instance, stage_a_sha512_verifier_policy())
        .map_err(|e| PokosError::Backend(e.to_string()))?;
    StageASeedHashProof::from_multi_block_proof(&proof)
}

pub fn registration_and_authenticate(
    seed: Seed,
    message: &[u8],
    reg_context: &[u8],
    auth_context: &[u8],
) -> Result<
    (
        RegistrationArtifact<RegistrationProof>,
        MessageAuthArtifact<AuthProof, MessageDigest>,
    ),
    PokosError,
> {
    let backend = BridgeBackend::default();
    let store = InMemoryRegistrationStore::new();
    let mut coordinator = PokosCoordinator::new(backend, store);
    let reg = coordinator.register_and_store(seed, reg_context)?;
    let auth = coordinator.prove_message(
        seed,
        b"",
        reg.public_key,
        &reg.seed_commitment,
        message,
        auth_context,
    )?;
    Ok((reg, auth))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_store_roundtrip() {
        let pk = PublicKey([7_u8; 32]);
        let commitment = SeedCommitment(vec![1, 2, 3]);
        let mut store = InMemoryRegistrationStore::new();

        assert!(
            !store
                .is_registered(pk, &commitment)
                .expect("is_registered should work")
        );

        store.insert(pk, &commitment).expect("insert should work");
        assert!(
            store
                .is_registered(pk, &commitment)
                .expect("is_registered should work")
        );
    }

    #[test]
    fn registration_store_rejects_empty_commitment() {
        let pk = PublicKey([9_u8; 32]);
        let empty = SeedCommitment(vec![]);
        let mut store = InMemoryRegistrationStore::new();

        let err = store.insert(pk, &empty).expect_err("must reject empty");
        assert_eq!(err, PokosError::EmptyCommitment);
    }

    #[test]
    fn seed_to_public_key_derivation_is_stable() {
        let seed = Seed([42_u8; 32]);
        let pk1 = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive");
        let pk2 = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive");
        assert_eq!(pk1, pk2);
    }

    #[test]
    fn commitment_depends_on_opening() {
        let seed = Seed([11_u8; 32]);
        let c1 =
            Sha512SeedCommitment::commit(&seed, b"open-1", DEFAULT_COMMIT_DOMAIN).expect("commit");
        let c2 =
            Sha512SeedCommitment::commit(&seed, b"open-2", DEFAULT_COMMIT_DOMAIN).expect("commit");
        assert_ne!(c1, c2);
    }

    #[test]
    fn reference_backend_register_and_verify() {
        let backend = BridgeBackend::default();
        let seed = Seed([5_u8; 32]);

        let reg = backend.register(seed, DEFAULT_REG_CONTEXT).expect("register");
        assert!(
            backend
                .verify_registration(
                    &reg.proof,
                    reg.public_key,
                    &reg.seed_commitment,
                    DEFAULT_REG_CONTEXT
                )
                .expect("verify registration")
        );
    }

    #[test]
    fn reference_backend_prove_and_verify_message() {
        let backend = BridgeBackend::default();
        let seed = Seed([7_u8; 32]);
        let pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive pk");
        let opening = b"";
        let commitment =
            Sha512SeedCommitment::commit(&seed, opening, DEFAULT_COMMIT_DOMAIN).expect("commit");

        let auth = backend
            .prove_message(
                seed,
                opening,
                pk,
                &commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("prove");
        assert!(
            backend
                .verify_message(
                    &auth.proof,
                    auth.public_key,
                    &auth.seed_commitment,
                    b"hello",
                    DEFAULT_AUTH_CONTEXT,
                    &auth.digest
                )
                .expect("verify")
        );
    }

    #[test]
    fn reference_backend_rejects_wrong_digest() {
        let backend = BridgeBackend::default();
        let seed = Seed([17_u8; 32]);
        let pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive pk");
        let opening = b"";
        let commitment =
            Sha512SeedCommitment::commit(&seed, opening, DEFAULT_COMMIT_DOMAIN).expect("commit");

        let auth = backend
            .prove_message(
                seed,
                opening,
                pk,
                &commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("prove");

        let wrong_digest = MessageDigest(vec![0_u8; 64]);
        let err = backend
            .verify_message(
                &auth.proof,
                auth.public_key,
                &auth.seed_commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
                &wrong_digest,
            )
            .expect_err("must reject wrong digest");
        assert_eq!(err, PokosError::DigestMismatch);
    }

    #[test]
    fn stage_a_seed_hash_proof_roundtrip_and_verify() {
        let seed = Seed([99_u8; 32]);
        let stage_a = prove_seed_hash_statement(&seed).expect("stage a prove");
        assert!(
            stage_a
                .verify_against_message(&seed.0)
                .expect("verify against message")
        );
    }

    #[test]
    fn stage_a_seed_hash_proof_rejects_different_message() {
        let seed = Seed([100_u8; 32]);
        let stage_a = prove_seed_hash_statement(&seed).expect("stage a prove");
        let wrong_message = [101_u8; 32];
        assert!(
            !stage_a
                .verify_against_message(&wrong_message)
                .expect("verify against message")
        );
    }

    #[test]
    fn stage_a_seed_hash_proof_rejects_non_policy_settings() {
        let seed = Seed([44_u8; 32]);
        let mut stage_a = prove_seed_hash_statement(&seed).expect("stage a prove");
        stage_a.settings.rng_seed ^= 1;
        let err = stage_a
            .verify_against_message(&seed.0)
            .expect_err("must reject policy mismatch");
        assert_eq!(err, PokosError::VerifierPolicyMismatch);
    }

    #[test]
    fn registration_verify_rejects_tampered_binding_tag() {
        let backend = BridgeBackend::default();
        let seed = Seed([77_u8; 32]);
        let mut reg = backend.register(seed, DEFAULT_REG_CONTEXT).expect("register");
        if let RegistrationProof::BridgeRevealedSeed { binding_tag, .. } = &mut reg.proof {
            binding_tag[0] ^= 1;
        } else {
            panic!("expected bridge proof");
        }
        assert!(
            !backend
                .verify_registration(
                    &reg.proof,
                    reg.public_key,
                    &reg.seed_commitment,
                    DEFAULT_REG_CONTEXT
                )
                .expect("verify registration")
        );
    }

    #[test]
    fn coordinator_requires_registration_before_message_verify() {
        let backend = BridgeBackend::default();
        let store = InMemoryRegistrationStore::new();
        let coordinator = PokosCoordinator::new(backend, store);

        let seed = Seed([12_u8; 32]);
        let pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive pk");
        let commitment =
            Sha512SeedCommitment::commit(&seed, b"", DEFAULT_COMMIT_DOMAIN).expect("commit");
        let auth = coordinator
            .prove_message(
                seed,
                b"",
                pk,
                &commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("prove");

        let err = coordinator
            .verify_message_with_registration(
                &auth.proof,
                pk,
                &commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
                &auth.digest,
            )
            .expect_err("must reject unregistered");
        assert_eq!(err, PokosError::NotRegistered);
    }

    #[test]
    fn coordinator_verifies_after_registration() {
        let backend = BridgeBackend::default();
        let store = InMemoryRegistrationStore::new();
        let mut coordinator = PokosCoordinator::new(backend, store);

        let seed = Seed([13_u8; 32]);
        let reg = coordinator
            .register_and_store(seed, DEFAULT_REG_CONTEXT)
            .expect("register and store");
        let auth = coordinator
            .prove_message(
                seed,
                b"",
                reg.public_key,
                &reg.seed_commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("prove");
        assert!(
            coordinator
                .verify_message_with_registration(
                    &auth.proof,
                    reg.public_key,
                    &reg.seed_commitment,
                    b"hello",
                    DEFAULT_AUTH_CONTEXT,
                    &auth.digest,
                )
                .expect("verify")
        );
    }

    #[test]
    fn registration_and_authenticate_helper_roundtrip() {
        let seed = Seed([22_u8; 32]);
        let (reg, auth) = registration_and_authenticate(
            seed,
            b"hello",
            DEFAULT_REG_CONTEXT,
            DEFAULT_AUTH_CONTEXT,
        )
        .expect("full flow");
        let backend = BridgeBackend::default();
        let store = InMemoryRegistrationStore::new();
        let mut coordinator = PokosCoordinator::new(backend, store);
        coordinator
            .store_mut()
            .insert(reg.public_key, &reg.seed_commitment)
            .expect("insert");
        assert!(
            coordinator
                .verify_message_with_registration(
                    &auth.proof,
                    reg.public_key,
                    &reg.seed_commitment,
                    b"hello",
                    DEFAULT_AUTH_CONTEXT,
                    &auth.digest,
                )
                .expect("verify")
        );
    }

    #[test]
    fn private_stage_a_engine_is_explicitly_unimplemented() {
        let backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let err = backend
            .register(Seed([3_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect_err("must fail until private witness backend is implemented");
        assert!(matches!(err, PokosError::Backend(_)));
    }
}
