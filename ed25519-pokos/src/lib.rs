#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use curve25519::constants::ED25519_BASEPOINT_TABLE;
use curve25519::scalar::Scalar;
use ed25519_heea::{SigningKey, VerificationKey};
use sha2::{Digest, Sha512};
use sha512_circuit::{
    INITIAL_STATE as SHA512_INITIAL_STATE, Sha512MessageInstance, Sha512MultiBlockProof,
    Sha512ProofSettings, Sha512Seed32PrivateProof, deserialize_message_instance,
    deserialize_multi_block_proof, deserialize_seed32_private_proof, prove_message_with_settings,
    prove_seed32_private_with_settings, serialize_message_instance, serialize_multi_block_proof,
    serialize_seed32_private_proof, verify_message_proof_with_settings,
    verify_seed32_private_proof_with_settings,
};

pub const DEFAULT_REG_CONTEXT: &[u8] = b"ed25519-pokos-reg-v1";
pub const DEFAULT_AUTH_CONTEXT: &[u8] = b"ed25519-pokos-auth-v1";
pub const DEFAULT_COMMIT_DOMAIN: &[u8] = b"ed25519-pokos-seed-commit-v1";
pub const PROTOCOL_VERSION: u16 = 1;
const REG_PROOF_MAGIC: [u8; 4] = *b"RPF1";
const AUTH_PROOF_MAGIC: [u8; 4] = *b"APF1";
const REG_RECORD_MAGIC: [u8; 4] = *b"RCR1";
const AUTH_RECORD_MAGIC: [u8; 4] = *b"ACR1";
const MAX_REGISTRATION_PROOF_BYTES: usize = 16 * 1024 * 1024;
const MAX_AUTH_PROOF_BYTES: usize = 16 * 1024 * 1024;
const MAX_REGISTRATION_RECORD_BYTES: usize = 32 * 1024 * 1024;
const MAX_AUTH_RECORD_BYTES: usize = 32 * 1024 * 1024;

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
        revealed_opening: Vec<u8>,
        binding_tag: [u8; 64],
    },
    // Future private-witness proof shape.
    PrivateWitness {
        opaque_proof: Vec<u8>,
        revealed_opening: Vec<u8>,
        binding_tag: [u8; 64],
        version: u16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthProof {
    LegacyDigestBinding(Vec<u8>),
    Sha512Message {
        digest: [u8; 64],
        settings: Sha512ProofSettings,
        sealed_instance: Vec<u8>,
        sealed_proof: Vec<u8>,
        binding_tag: [u8; 64],
        version: u16,
    },
}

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
pub struct RegistrationSecrets {
    pub commitment_opening: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageAuthArtifact<P, D> {
    pub proof: P,
    pub public_key: PublicKey,
    pub seed_commitment: SeedCommitment,
    pub digest: D,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationRecord {
    pub version: u16,
    pub public_key: PublicKey,
    pub seed_commitment: SeedCommitment,
    pub reg_context: Vec<u8>,
    pub proof: RegistrationProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageAuthRecord {
    pub version: u16,
    pub public_key: PublicKey,
    pub seed_commitment: SeedCommitment,
    pub auth_context: Vec<u8>,
    pub digest: MessageDigest,
    pub proof: AuthProof,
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
    VersionMismatch,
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
            Self::VerifierPolicyMismatch => {
                write!(f, "proof settings do not match verifier policy")
            }
            Self::NotRegistered => write!(f, "public key and seed commitment are not registered"),
            Self::InvalidSha512Proof => write!(f, "invalid sha512-circuit proof payload"),
            Self::UnsupportedProofKind => write!(f, "unsupported proof kind for this backend"),
            Self::InvalidPrivateWitnessPayload => write!(f, "invalid private witness payload"),
            Self::VersionMismatch => write!(f, "protocol version mismatch"),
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

    pub fn verify_registration_record(
        &self,
        record: &RegistrationRecord,
    ) -> Result<bool, PokosError> {
        if record.version != PROTOCOL_VERSION {
            return Err(PokosError::VersionMismatch);
        }
        self.backend.verify_registration(
            &record.proof,
            record.public_key,
            &record.seed_commitment,
            &record.reg_context,
        )
    }

    pub fn ingest_registration_record(
        &mut self,
        record: &RegistrationRecord,
    ) -> Result<(), PokosError> {
        let ok = self.verify_registration_record(record)?;
        if !ok {
            return Err(PokosError::InvalidSha512Proof);
        }
        self.store
            .insert(record.public_key, &record.seed_commitment)?;
        Ok(())
    }

    pub fn verify_message_record(
        &self,
        record: &MessageAuthRecord,
        message: &[u8],
    ) -> Result<bool, PokosError> {
        if record.version != PROTOCOL_VERSION {
            return Err(PokosError::VersionMismatch);
        }
        self.verify_message_with_registration(
            &record.proof,
            record.public_key,
            &record.seed_commitment,
            message,
            &record.auth_context,
            &record.digest,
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
        self.entries.insert((public_key, seed_commitment.0.clone()));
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
        hasher.update(auth_message_preimage(context, message));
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

fn derive_public_key_from_sha512_digest(digest: &[u8; 64]) -> PublicKey {
    let mut scalar_bytes = [0_u8; 32];
    scalar_bytes.copy_from_slice(&digest[..32]);
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
    let scalar = Scalar::from_bytes_mod_order(scalar_bytes);
    let point = &scalar * ED25519_BASEPOINT_TABLE;
    PublicKey(point.compress().to_bytes())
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
        commitment_opening: &[u8],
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

impl PrivateSeedStageAEngine {
    const PRIVATE_WITNESS_VERSION: u16 = 1;
}

impl StageASeedHashEngine for PrivateSeedStageAEngine {
    fn prove_registration(
        &self,
        seed: &Seed,
        commitment_opening: &[u8],
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<RegistrationProof, PokosError> {
        let bundle = prove_seed32_private_with_settings(seed.0, stage_a_sha512_verifier_policy())
            .map_err(PokosError::Backend)?;
        let binding_tag = PublicSeedSha512StageABridge::registration_binding_tag(
            public_key,
            seed_commitment,
            reg_context,
            &bundle.digest,
        );
        let opaque_proof = serialize_seed32_private_proof(&bundle).map_err(PokosError::Backend)?;
        Ok(RegistrationProof::PrivateWitness {
            opaque_proof,
            revealed_opening: commitment_opening.to_vec(),
            binding_tag,
            version: Self::PRIVATE_WITNESS_VERSION,
        })
    }

    fn verify_registration(
        &self,
        proof: &RegistrationProof,
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        reg_context: &[u8],
    ) -> Result<bool, PokosError> {
        let RegistrationProof::PrivateWitness {
            opaque_proof,
            revealed_opening,
            binding_tag,
            version,
        } = proof
        else {
            return Err(PokosError::UnsupportedProofKind);
        };
        if *version != Self::PRIVATE_WITNESS_VERSION {
            return Err(PokosError::InvalidPrivateWitnessPayload);
        }

        let bundle: Sha512Seed32PrivateProof = deserialize_seed32_private_proof(opaque_proof)
            .map_err(|_| PokosError::InvalidPrivateWitnessPayload)?;
        let verified =
            verify_seed32_private_proof_with_settings(&bundle, stage_a_sha512_verifier_policy());
        if !verified {
            return Ok(false);
        }
        let expected_binding = PublicSeedSha512StageABridge::registration_binding_tag(
            public_key,
            seed_commitment,
            reg_context,
            &bundle.digest,
        );
        if *binding_tag != expected_binding {
            return Ok(false);
        }

        let instance = deserialize_message_instance(&bundle.sealed_instance)
            .map_err(|_| PokosError::InvalidPrivateWitnessPayload)?;
        if instance.initial_state != SHA512_INITIAL_STATE || instance.message.len() != 32 {
            return Ok(false);
        }
        let mut seed_bytes = [0_u8; 32];
        seed_bytes.copy_from_slice(&instance.message);
        let seed = Seed(seed_bytes);
        let derived_pk = derive_public_key_from_sha512_digest(&bundle.digest);
        if derived_pk != public_key {
            return Ok(false);
        }
        let derived_commitment =
            Sha512SeedCommitment::commit(&seed, revealed_opening, DEFAULT_COMMIT_DOMAIN)?;
        Ok(derived_commitment == *seed_commitment)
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
        commitment_opening: &[u8],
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
            revealed_opening: commitment_opening.to_vec(),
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
            revealed_opening,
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
        let derived_pk = derive_public_key_from_sha512_digest(&stage_a_seed_hash.digest);
        if derived_pk != public_key {
            return Ok(false);
        }
        let derived_commitment =
            Sha512SeedCommitment::commit(&seed, revealed_opening, DEFAULT_COMMIT_DOMAIN)?;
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

    fn legacy_message_proof_bytes(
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

    fn auth_binding_tag(
        public_key: PublicKey,
        seed_commitment: &SeedCommitment,
        digest: &[u8; 64],
        auth_context: &[u8],
    ) -> [u8; 64] {
        let mut hasher = Sha512::new();
        hasher.update(b"auth-binding-v1");
        hasher.update(public_key.0);
        hasher.update((seed_commitment.0.len() as u64).to_le_bytes());
        hasher.update(&seed_commitment.0);
        hasher.update(digest);
        hasher.update((auth_context.len() as u64).to_le_bytes());
        hasher.update(auth_context);
        hasher.finalize().into()
    }
}

impl<E> BridgeBackend<E>
where
    E: StageASeedHashEngine,
{
    pub fn register_with_opening(
        &self,
        seed: Seed,
        commitment_opening: &[u8],
        reg_context: &[u8],
    ) -> Result<RegistrationArtifact<RegistrationProof>, PokosError> {
        if reg_context.is_empty() {
            return Err(PokosError::EmptyContext);
        }
        let public_key = Ed25519HeeaKeyDeriver::derive_public_key(&seed)?;
        let seed_commitment =
            Sha512SeedCommitment::commit(&seed, commitment_opening, DEFAULT_COMMIT_DOMAIN)?;
        let proof =
            self.stage_a.prove_registration(
                &seed,
                commitment_opening,
                public_key,
                &seed_commitment,
                reg_context,
            )?;
        Ok(RegistrationArtifact {
            proof,
            public_key,
            seed_commitment,
        })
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
        let proof =
            self.stage_a
                .prove_registration(&seed, &[], public_key, &seed_commitment, reg_context)?;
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
        let preimage = auth_message_preimage(auth_context, message);
        let instance = Sha512MessageInstance {
            initial_state: SHA512_INITIAL_STATE,
            message: preimage,
        };
        let proof = prove_message_with_settings(&instance, stage_b_sha512_verifier_policy())
            .map_err(PokosError::Backend)?;
        let sealed_instance = serialize_message_instance(&instance).map_err(PokosError::Backend)?;
        let sealed_proof = serialize_multi_block_proof(&proof).map_err(PokosError::Backend)?;
        let mut digest_arr = [0_u8; 64];
        if digest.0.len() != 64 {
            return Err(PokosError::EmptyDigest);
        }
        digest_arr.copy_from_slice(&digest.0);
        let binding_tag =
            Self::auth_binding_tag(public_key, seed_commitment, &digest_arr, auth_context);
        let proof = AuthProof::Sha512Message {
            digest: digest_arr,
            settings: stage_b_sha512_verifier_policy(),
            sealed_instance,
            sealed_proof,
            binding_tag,
            version: 1,
        };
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
        let mut digest_arr = [0_u8; 64];
        if expected_digest.0.len() != 64 {
            return Err(PokosError::EmptyDigest);
        }
        digest_arr.copy_from_slice(&expected_digest.0);

        match proof {
            AuthProof::LegacyDigestBinding(bytes) => Ok(*bytes
                == Self::legacy_message_proof_bytes(
                    public_key,
                    seed_commitment,
                    expected_digest,
                    auth_context,
                )),
            AuthProof::Sha512Message {
                digest,
                settings,
                sealed_instance,
                sealed_proof,
                binding_tag,
                version,
            } => {
                if *version != 1 || *settings != stage_b_sha512_verifier_policy() {
                    return Err(PokosError::VerifierPolicyMismatch);
                }
                if *digest != digest_arr {
                    return Ok(false);
                }
                let expected_binding =
                    Self::auth_binding_tag(public_key, seed_commitment, digest, auth_context);
                if *binding_tag != expected_binding {
                    return Ok(false);
                }

                let instance = deserialize_message_instance(sealed_instance)
                    .map_err(|_| PokosError::InvalidSha512Proof)?;
                if instance.initial_state != SHA512_INITIAL_STATE {
                    return Ok(false);
                }
                let expected_preimage = auth_message_preimage(auth_context, message);
                if instance.message != expected_preimage {
                    return Ok(false);
                }
                let proof_obj = deserialize_multi_block_proof(sealed_proof)
                    .map_err(|_| PokosError::InvalidSha512Proof)?;
                if proof_obj.digest != *digest {
                    return Ok(false);
                }
                Ok(verify_message_proof_with_settings(
                    &instance, &proof_obj, *settings,
                ))
            }
        }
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

pub fn stage_b_sha512_verifier_policy() -> Sha512ProofSettings {
    stage_a_sha512_verifier_policy()
}

fn auth_message_preimage(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + context.len() + 8 + message.len());
    out.extend_from_slice(&(context.len() as u64).to_le_bytes());
    out.extend_from_slice(context);
    out.extend_from_slice(&(message.len() as u64).to_le_bytes());
    out.extend_from_slice(message);
    out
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
    registration_and_authenticate_with_backend_and_opening(
        backend,
        seed,
        b"",
        message,
        reg_context,
        auth_context,
    )
}

pub fn registration_and_authenticate_with_backend<E>(
    backend: BridgeBackend<E>,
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
>
where
    E: StageASeedHashEngine,
{
    registration_and_authenticate_with_backend_and_opening(
        backend,
        seed,
        b"",
        message,
        reg_context,
        auth_context,
    )
}

pub fn registration_and_authenticate_with_backend_and_opening<E>(
    backend: BridgeBackend<E>,
    seed: Seed,
    commitment_opening: &[u8],
    message: &[u8],
    reg_context: &[u8],
    auth_context: &[u8],
) -> Result<
    (
        RegistrationArtifact<RegistrationProof>,
        MessageAuthArtifact<AuthProof, MessageDigest>,
    ),
    PokosError,
>
where
    E: StageASeedHashEngine,
{
    let store = InMemoryRegistrationStore::new();
    let mut coordinator = PokosCoordinator::new(backend, store);
    let reg = coordinator
        .backend()
        .register_with_opening(seed, commitment_opening, reg_context)?;
    let ok = coordinator.backend().verify_registration(
        &reg.proof,
        reg.public_key,
        &reg.seed_commitment,
        reg_context,
    )?;
    if !ok {
        return Err(PokosError::InvalidSha512Proof);
    }
    coordinator
        .store_mut()
        .insert(reg.public_key, &reg.seed_commitment)?;
    let auth = coordinator.prove_message(
        seed,
        commitment_opening,
        reg.public_key,
        &reg.seed_commitment,
        message,
        auth_context,
    )?;
    Ok((reg, auth))
}

pub fn registration_and_authenticate_private(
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
    let backend = BridgeBackend::new(PrivateSeedStageAEngine);
    registration_and_authenticate_with_backend_and_opening(
        backend,
        seed,
        b"",
        message,
        reg_context,
        auth_context,
    )
}

pub fn registration_and_authenticate_private_with_opening(
    seed: Seed,
    commitment_opening: &[u8],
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
    let backend = BridgeBackend::new(PrivateSeedStageAEngine);
    registration_and_authenticate_with_backend_and_opening(
        backend,
        seed,
        commitment_opening,
        message,
        reg_context,
        auth_context,
    )
}

fn put_u16_le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64_le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_exact<'a>(bytes: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], PokosError> {
    if bytes.len().saturating_sub(*offset) < len {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let out = &bytes[*offset..*offset + len];
    *offset += len;
    Ok(out)
}

fn read_u16_le(bytes: &[u8], offset: &mut usize) -> Result<u16, PokosError> {
    let raw = read_exact(bytes, offset, 2)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u64_le(bytes: &[u8], offset: &mut usize) -> Result<u64, PokosError> {
    let raw = read_exact(bytes, offset, 8)?;
    let mut arr = [0_u8; 8];
    arr.copy_from_slice(raw);
    Ok(u64::from_le_bytes(arr))
}

fn serialize_stage_a_seed_hash_proof(proof: &StageASeedHashProof) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + 7 * 8 + proof.serialized_proof.len());
    out.extend_from_slice(&proof.digest);
    put_u64_le(&mut out, proof.settings.log_blowup as u64);
    put_u64_le(&mut out, proof.settings.log_final_poly_len as u64);
    put_u64_le(&mut out, proof.settings.num_queries as u64);
    put_u64_le(&mut out, proof.settings.commit_proof_of_work_bits as u64);
    put_u64_le(&mut out, proof.settings.query_proof_of_work_bits as u64);
    put_u64_le(&mut out, proof.settings.rng_seed);
    put_u64_le(&mut out, proof.serialized_proof.len() as u64);
    out.extend_from_slice(&proof.serialized_proof);
    out
}

fn deserialize_stage_a_seed_hash_proof(bytes: &[u8]) -> Result<StageASeedHashProof, PokosError> {
    let mut offset = 0;
    let digest_raw = read_exact(bytes, &mut offset, 64)?;
    let mut digest = [0_u8; 64];
    digest.copy_from_slice(digest_raw);

    let log_blowup = read_u64_le(bytes, &mut offset)? as usize;
    let log_final_poly_len = read_u64_le(bytes, &mut offset)? as usize;
    let num_queries = read_u64_le(bytes, &mut offset)? as usize;
    let commit_proof_of_work_bits = read_u64_le(bytes, &mut offset)? as usize;
    let query_proof_of_work_bits = read_u64_le(bytes, &mut offset)? as usize;
    let rng_seed = read_u64_le(bytes, &mut offset)?;
    let proof_len = read_u64_le(bytes, &mut offset)? as usize;
    if bytes.len().saturating_sub(offset) != proof_len {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }

    Ok(StageASeedHashProof {
        digest,
        settings: Sha512ProofSettings {
            log_blowup,
            log_final_poly_len,
            num_queries,
            commit_proof_of_work_bits,
            query_proof_of_work_bits,
            rng_seed,
        },
        serialized_proof: bytes[offset..].to_vec(),
    })
}

pub fn serialize_registration_proof(proof: &RegistrationProof) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&REG_PROOF_MAGIC);
    match proof {
        RegistrationProof::BridgeRevealedSeed {
            stage_a_seed_hash,
            revealed_seed,
            revealed_opening,
            binding_tag,
        } => {
            out.push(1);
            out.extend_from_slice(revealed_seed);
            put_u64_le(&mut out, revealed_opening.len() as u64);
            out.extend_from_slice(revealed_opening);
            out.extend_from_slice(binding_tag);
            let stage_a = serialize_stage_a_seed_hash_proof(stage_a_seed_hash);
            put_u64_le(&mut out, stage_a.len() as u64);
            out.extend_from_slice(&stage_a);
        }
        RegistrationProof::PrivateWitness {
            opaque_proof,
            revealed_opening,
            binding_tag,
            version,
        } => {
            out.push(2);
            put_u16_le(&mut out, *version);
            put_u64_le(&mut out, revealed_opening.len() as u64);
            out.extend_from_slice(revealed_opening);
            out.extend_from_slice(binding_tag);
            put_u64_le(&mut out, opaque_proof.len() as u64);
            out.extend_from_slice(opaque_proof);
        }
    }
    out
}

pub fn deserialize_registration_proof(bytes: &[u8]) -> Result<RegistrationProof, PokosError> {
    if bytes.len() > MAX_REGISTRATION_PROOF_BYTES {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let mut offset = 0;
    let magic = read_exact(bytes, &mut offset, 4)?;
    if magic != REG_PROOF_MAGIC {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let kind = *read_exact(bytes, &mut offset, 1)?
        .first()
        .ok_or(PokosError::InvalidPrivateWitnessPayload)?;
    match kind {
        1 => {
            let mut revealed_seed = [0_u8; 32];
            revealed_seed.copy_from_slice(read_exact(bytes, &mut offset, 32)?);
            let opening_len = read_u64_le(bytes, &mut offset)? as usize;
            let revealed_opening = read_exact(bytes, &mut offset, opening_len)?.to_vec();
            let mut binding_tag = [0_u8; 64];
            binding_tag.copy_from_slice(read_exact(bytes, &mut offset, 64)?);
            let stage_len = read_u64_le(bytes, &mut offset)? as usize;
            let stage_bytes = read_exact(bytes, &mut offset, stage_len)?;
            if offset != bytes.len() {
                return Err(PokosError::InvalidPrivateWitnessPayload);
            }
            let stage_a_seed_hash = deserialize_stage_a_seed_hash_proof(stage_bytes)?;
            Ok(RegistrationProof::BridgeRevealedSeed {
                stage_a_seed_hash,
                revealed_seed,
                revealed_opening,
                binding_tag,
            })
        }
        2 => {
            let version = read_u16_le(bytes, &mut offset)?;
            let opening_len = read_u64_le(bytes, &mut offset)? as usize;
            let revealed_opening = read_exact(bytes, &mut offset, opening_len)?.to_vec();
            let mut binding_tag = [0_u8; 64];
            binding_tag.copy_from_slice(read_exact(bytes, &mut offset, 64)?);
            let opaque_len = read_u64_le(bytes, &mut offset)? as usize;
            let opaque_proof = read_exact(bytes, &mut offset, opaque_len)?.to_vec();
            if offset != bytes.len() {
                return Err(PokosError::InvalidPrivateWitnessPayload);
            }
            Ok(RegistrationProof::PrivateWitness {
                opaque_proof,
                revealed_opening,
                binding_tag,
                version,
            })
        }
        _ => Err(PokosError::InvalidPrivateWitnessPayload),
    }
}

pub fn serialize_auth_proof(proof: &AuthProof) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&AUTH_PROOF_MAGIC);
    match proof {
        AuthProof::LegacyDigestBinding(payload) => {
            out.push(1);
            put_u64_le(&mut out, payload.len() as u64);
            out.extend_from_slice(payload);
        }
        AuthProof::Sha512Message {
            digest,
            settings,
            sealed_instance,
            sealed_proof,
            binding_tag,
            version,
        } => {
            out.push(2);
            put_u16_le(&mut out, *version);
            out.extend_from_slice(digest);
            put_u64_le(&mut out, settings.log_blowup as u64);
            put_u64_le(&mut out, settings.log_final_poly_len as u64);
            put_u64_le(&mut out, settings.num_queries as u64);
            put_u64_le(&mut out, settings.commit_proof_of_work_bits as u64);
            put_u64_le(&mut out, settings.query_proof_of_work_bits as u64);
            put_u64_le(&mut out, settings.rng_seed);
            out.extend_from_slice(binding_tag);
            put_u64_le(&mut out, sealed_instance.len() as u64);
            out.extend_from_slice(sealed_instance);
            put_u64_le(&mut out, sealed_proof.len() as u64);
            out.extend_from_slice(sealed_proof);
        }
    }
    out
}

pub fn deserialize_auth_proof(bytes: &[u8]) -> Result<AuthProof, PokosError> {
    if bytes.len() > MAX_AUTH_PROOF_BYTES {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let mut offset = 0;
    let magic = read_exact(bytes, &mut offset, 4)?;
    if magic != AUTH_PROOF_MAGIC {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let kind = *read_exact(bytes, &mut offset, 1)?
        .first()
        .ok_or(PokosError::InvalidPrivateWitnessPayload)?;
    match kind {
        1 => {
            let len = read_u64_le(bytes, &mut offset)? as usize;
            let payload = read_exact(bytes, &mut offset, len)?.to_vec();
            if offset != bytes.len() {
                return Err(PokosError::InvalidPrivateWitnessPayload);
            }
            Ok(AuthProof::LegacyDigestBinding(payload))
        }
        2 => {
            let version = read_u16_le(bytes, &mut offset)?;
            let mut digest = [0_u8; 64];
            digest.copy_from_slice(read_exact(bytes, &mut offset, 64)?);
            let settings = Sha512ProofSettings {
                log_blowup: read_u64_le(bytes, &mut offset)? as usize,
                log_final_poly_len: read_u64_le(bytes, &mut offset)? as usize,
                num_queries: read_u64_le(bytes, &mut offset)? as usize,
                commit_proof_of_work_bits: read_u64_le(bytes, &mut offset)? as usize,
                query_proof_of_work_bits: read_u64_le(bytes, &mut offset)? as usize,
                rng_seed: read_u64_le(bytes, &mut offset)?,
            };
            let mut binding_tag = [0_u8; 64];
            binding_tag.copy_from_slice(read_exact(bytes, &mut offset, 64)?);
            let inst_len = read_u64_le(bytes, &mut offset)? as usize;
            let sealed_instance = read_exact(bytes, &mut offset, inst_len)?.to_vec();
            let proof_len = read_u64_le(bytes, &mut offset)? as usize;
            let sealed_proof = read_exact(bytes, &mut offset, proof_len)?.to_vec();
            if offset != bytes.len() {
                return Err(PokosError::InvalidPrivateWitnessPayload);
            }
            Ok(AuthProof::Sha512Message {
                digest,
                settings,
                sealed_instance,
                sealed_proof,
                binding_tag,
                version,
            })
        }
        _ => Err(PokosError::InvalidPrivateWitnessPayload),
    }
}

impl RegistrationRecord {
    pub fn from_artifact(
        artifact: RegistrationArtifact<RegistrationProof>,
        reg_context: &[u8],
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            public_key: artifact.public_key,
            seed_commitment: artifact.seed_commitment,
            reg_context: reg_context.to_vec(),
            proof: artifact.proof,
        }
    }
}

impl MessageAuthRecord {
    pub fn from_artifact(
        artifact: MessageAuthArtifact<AuthProof, MessageDigest>,
        auth_context: &[u8],
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            public_key: artifact.public_key,
            seed_commitment: artifact.seed_commitment,
            auth_context: auth_context.to_vec(),
            digest: artifact.digest,
            proof: artifact.proof,
        }
    }
}

pub fn serialize_registration_record(record: &RegistrationRecord) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&REG_RECORD_MAGIC);
    put_u16_le(&mut out, record.version);
    out.extend_from_slice(&record.public_key.0);
    put_u64_le(&mut out, record.seed_commitment.0.len() as u64);
    out.extend_from_slice(&record.seed_commitment.0);
    put_u64_le(&mut out, record.reg_context.len() as u64);
    out.extend_from_slice(&record.reg_context);
    let proof = serialize_registration_proof(&record.proof);
    put_u64_le(&mut out, proof.len() as u64);
    out.extend_from_slice(&proof);
    out
}

pub fn deserialize_registration_record(bytes: &[u8]) -> Result<RegistrationRecord, PokosError> {
    if bytes.len() > MAX_REGISTRATION_RECORD_BYTES {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let mut offset = 0;
    let magic = read_exact(bytes, &mut offset, 4)?;
    if magic != REG_RECORD_MAGIC {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let version = read_u16_le(bytes, &mut offset)?;
    let mut pk = [0_u8; 32];
    pk.copy_from_slice(read_exact(bytes, &mut offset, 32)?);
    let commitment_len = read_u64_le(bytes, &mut offset)? as usize;
    let commitment = read_exact(bytes, &mut offset, commitment_len)?.to_vec();
    let ctx_len = read_u64_le(bytes, &mut offset)? as usize;
    let reg_context = read_exact(bytes, &mut offset, ctx_len)?.to_vec();
    let proof_len = read_u64_le(bytes, &mut offset)? as usize;
    let proof_bytes = read_exact(bytes, &mut offset, proof_len)?;
    if offset != bytes.len() {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    Ok(RegistrationRecord {
        version,
        public_key: PublicKey(pk),
        seed_commitment: SeedCommitment(commitment),
        reg_context,
        proof: deserialize_registration_proof(proof_bytes)?,
    })
}

pub fn serialize_message_auth_record(record: &MessageAuthRecord) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&AUTH_RECORD_MAGIC);
    put_u16_le(&mut out, record.version);
    out.extend_from_slice(&record.public_key.0);
    put_u64_le(&mut out, record.seed_commitment.0.len() as u64);
    out.extend_from_slice(&record.seed_commitment.0);
    put_u64_le(&mut out, record.auth_context.len() as u64);
    out.extend_from_slice(&record.auth_context);
    put_u64_le(&mut out, record.digest.0.len() as u64);
    out.extend_from_slice(&record.digest.0);
    let proof = serialize_auth_proof(&record.proof);
    put_u64_le(&mut out, proof.len() as u64);
    out.extend_from_slice(&proof);
    out
}

pub fn deserialize_message_auth_record(bytes: &[u8]) -> Result<MessageAuthRecord, PokosError> {
    if bytes.len() > MAX_AUTH_RECORD_BYTES {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let mut offset = 0;
    let magic = read_exact(bytes, &mut offset, 4)?;
    if magic != AUTH_RECORD_MAGIC {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    let version = read_u16_le(bytes, &mut offset)?;
    let mut pk = [0_u8; 32];
    pk.copy_from_slice(read_exact(bytes, &mut offset, 32)?);
    let commitment_len = read_u64_le(bytes, &mut offset)? as usize;
    let commitment = read_exact(bytes, &mut offset, commitment_len)?.to_vec();
    let ctx_len = read_u64_le(bytes, &mut offset)? as usize;
    let auth_context = read_exact(bytes, &mut offset, ctx_len)?.to_vec();
    let digest_len = read_u64_le(bytes, &mut offset)? as usize;
    let digest = read_exact(bytes, &mut offset, digest_len)?.to_vec();
    let proof_len = read_u64_le(bytes, &mut offset)? as usize;
    let proof_bytes = read_exact(bytes, &mut offset, proof_len)?;
    if offset != bytes.len() {
        return Err(PokosError::InvalidPrivateWitnessPayload);
    }
    Ok(MessageAuthRecord {
        version,
        public_key: PublicKey(pk),
        seed_commitment: SeedCommitment(commitment),
        auth_context,
        digest: MessageDigest(digest),
        proof: deserialize_auth_proof(proof_bytes)?,
    })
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
    fn digest_clamp_public_key_matches_seed_derivation() {
        for seed_bytes in [[0_u8; 32], [7_u8; 32], [42_u8; 32], [99_u8; 32]] {
            let seed = Seed(seed_bytes);
            let expected = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive");
            let digest: [u8; 64] = Sha512::digest(seed.0).into();
            let from_digest = derive_public_key_from_sha512_digest(&digest);
            assert_eq!(expected, from_digest);
        }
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

        let reg = backend
            .register(seed, DEFAULT_REG_CONTEXT)
            .expect("register");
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
        let mut reg = backend
            .register(seed, DEFAULT_REG_CONTEXT)
            .expect("register");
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
            .prove_message(seed, b"", pk, &commitment, b"hello", DEFAULT_AUTH_CONTEXT)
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
    fn private_stage_a_engine_produces_private_witness_variant() {
        let backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let reg = backend
            .register(Seed([3_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("private witness bridge should be functional");
        assert!(matches!(
            reg.proof,
            RegistrationProof::PrivateWitness { .. }
        ));
        assert!(
            backend
                .verify_registration(
                    &reg.proof,
                    reg.public_key,
                    &reg.seed_commitment,
                    DEFAULT_REG_CONTEXT
                )
                .expect("verification should pass")
        );
    }

    #[test]
    fn private_stage_a_engine_rejects_tampered_payload() {
        let backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let mut reg = backend
            .register(Seed([4_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("register");
        if let RegistrationProof::PrivateWitness { opaque_proof, .. } = &mut reg.proof {
            opaque_proof[0] ^= 1;
        } else {
            panic!("expected private witness proof");
        }

        let err = backend
            .verify_registration(
                &reg.proof,
                reg.public_key,
                &reg.seed_commitment,
                DEFAULT_REG_CONTEXT,
            )
            .expect_err("must fail on tampered payload");
        assert_eq!(err, PokosError::InvalidPrivateWitnessPayload);
    }

    #[test]
    fn coordinator_private_engine_register_and_verify_message() {
        let backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let store = InMemoryRegistrationStore::new();
        let mut coordinator = PokosCoordinator::new(backend, store);

        let seed = Seed([55_u8; 32]);
        let reg = coordinator
            .register_and_store(seed, DEFAULT_REG_CONTEXT)
            .expect("register and store");
        assert!(matches!(
            reg.proof,
            RegistrationProof::PrivateWitness { .. }
        ));
        let auth = coordinator
            .prove_message(
                seed,
                b"",
                reg.public_key,
                &reg.seed_commitment,
                b"private path",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("prove");
        assert!(
            coordinator
                .verify_message_with_registration(
                    &auth.proof,
                    reg.public_key,
                    &reg.seed_commitment,
                    b"private path",
                    DEFAULT_AUTH_CONTEXT,
                    &auth.digest,
                )
                .expect("verify")
        );
    }

    #[test]
    fn private_one_shot_helper_roundtrip() {
        let seed = Seed([56_u8; 32]);
        let (reg, auth) = registration_and_authenticate_private(
            seed,
            b"msg",
            DEFAULT_REG_CONTEXT,
            DEFAULT_AUTH_CONTEXT,
        )
        .expect("one shot private");
        assert!(matches!(
            reg.proof,
            RegistrationProof::PrivateWitness { .. }
        ));
        let backend = BridgeBackend::new(PrivateSeedStageAEngine);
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
                    b"msg",
                    DEFAULT_AUTH_CONTEXT,
                    &auth.digest,
                )
                .expect("verify")
        );
    }

    #[test]
    fn one_shot_with_opening_roundtrip() {
        let seed = Seed([59_u8; 32]);
        let opening = b"opening-v1";
        let (reg, auth) = registration_and_authenticate_with_backend_and_opening(
            BridgeBackend::default(),
            seed,
            opening,
            b"hello",
            DEFAULT_REG_CONTEXT,
            DEFAULT_AUTH_CONTEXT,
        )
        .expect("one shot with opening");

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
    fn prove_message_rejects_wrong_opening() {
        let backend = BridgeBackend::default();
        let seed = Seed([60_u8; 32]);
        let reg = backend
            .register_with_opening(seed, b"open-A", DEFAULT_REG_CONTEXT)
            .expect("register");
        let err = backend
            .prove_message(
                seed,
                b"open-B",
                reg.public_key,
                &reg.seed_commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect_err("must fail");
        assert_eq!(err, PokosError::CommitmentMismatch);
    }

    #[test]
    fn stage_b_uses_circuit_backed_auth_proof_variant() {
        let backend = BridgeBackend::default();
        let seed = Seed([57_u8; 32]);
        let pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive");
        let commitment =
            Sha512SeedCommitment::commit(&seed, b"", DEFAULT_COMMIT_DOMAIN).expect("commit");
        let auth = backend
            .prove_message(seed, b"", pk, &commitment, b"hello", DEFAULT_AUTH_CONTEXT)
            .expect("prove");
        assert!(matches!(auth.proof, AuthProof::Sha512Message { .. }));
    }

    #[test]
    fn stage_b_rejects_tampered_circuit_auth_payload() {
        let backend = BridgeBackend::default();
        let seed = Seed([58_u8; 32]);
        let pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive");
        let commitment =
            Sha512SeedCommitment::commit(&seed, b"", DEFAULT_COMMIT_DOMAIN).expect("commit");
        let mut auth = backend
            .prove_message(seed, b"", pk, &commitment, b"hello", DEFAULT_AUTH_CONTEXT)
            .expect("prove");
        if let AuthProof::Sha512Message { sealed_proof, .. } = &mut auth.proof {
            sealed_proof[0] ^= 1;
        } else {
            panic!("expected sha512 message proof");
        }
        let err = backend
            .verify_message(
                &auth.proof,
                pk,
                &commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
                &auth.digest,
            )
            .expect_err("tamper must fail");
        assert_eq!(err, PokosError::InvalidSha512Proof);
    }

    #[test]
    fn registration_proof_serialization_roundtrip_bridge_variant() {
        let backend = BridgeBackend::default();
        let reg = backend
            .register(Seed([90_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("register");
        let bytes = serialize_registration_proof(&reg.proof);
        let decoded = deserialize_registration_proof(&bytes).expect("decode");
        assert_eq!(decoded, reg.proof);
    }

    #[test]
    fn registration_proof_serialization_roundtrip_private_variant() {
        let backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let reg = backend
            .register(Seed([91_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("register");
        let bytes = serialize_registration_proof(&reg.proof);
        let decoded = deserialize_registration_proof(&bytes).expect("decode");
        assert_eq!(decoded, reg.proof);
    }

    #[test]
    fn auth_proof_serialization_roundtrip() {
        let backend = BridgeBackend::default();
        let seed = Seed([92_u8; 32]);
        let pk = Ed25519HeeaKeyDeriver::derive_public_key(&seed).expect("derive");
        let commitment =
            Sha512SeedCommitment::commit(&seed, b"", DEFAULT_COMMIT_DOMAIN).expect("commit");
        let auth = backend
            .prove_message(seed, b"", pk, &commitment, b"hello", DEFAULT_AUTH_CONTEXT)
            .expect("prove");
        let bytes = serialize_auth_proof(&auth.proof);
        let decoded = deserialize_auth_proof(&bytes).expect("decode");
        assert_eq!(decoded, auth.proof);
    }

    #[test]
    fn registration_proof_deserialization_rejects_bad_magic() {
        let mut bytes = vec![0_u8; 12];
        bytes[0..4].copy_from_slice(b"NOPE");
        let err = deserialize_registration_proof(&bytes).expect_err("must fail");
        assert_eq!(err, PokosError::InvalidPrivateWitnessPayload);
    }

    #[test]
    fn auth_proof_deserialization_rejects_bad_magic() {
        let mut bytes = vec![0_u8; 12];
        bytes[0..4].copy_from_slice(b"NOPE");
        let err = deserialize_auth_proof(&bytes).expect_err("must fail");
        assert_eq!(err, PokosError::InvalidPrivateWitnessPayload);
    }

    #[test]
    fn registration_record_roundtrip_and_verify() {
        let backend = BridgeBackend::default();
        let store = InMemoryRegistrationStore::new();
        let mut coordinator = PokosCoordinator::new(backend, store);
        let reg = coordinator
            .register_and_store(Seed([101_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("register");
        let record = RegistrationRecord::from_artifact(reg.clone(), DEFAULT_REG_CONTEXT);
        let bytes = serialize_registration_record(&record);
        let decoded = deserialize_registration_record(&bytes).expect("decode");
        assert_eq!(decoded, record);
        assert!(
            coordinator
                .verify_registration_record(&decoded)
                .expect("verify")
        );
    }

    #[test]
    fn message_auth_record_roundtrip_and_verify() {
        let backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let store = InMemoryRegistrationStore::new();
        let mut coordinator = PokosCoordinator::new(backend, store);
        let reg = coordinator
            .register_and_store(Seed([102_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("register");
        let auth = coordinator
            .prove_message(
                Seed([102_u8; 32]),
                b"",
                reg.public_key,
                &reg.seed_commitment,
                b"network payload",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("prove");
        let record = MessageAuthRecord::from_artifact(auth, DEFAULT_AUTH_CONTEXT);
        let bytes = serialize_message_auth_record(&record);
        let decoded = deserialize_message_auth_record(&bytes).expect("decode");
        assert_eq!(decoded, record);
        assert!(
            coordinator
                .verify_message_record(&decoded, b"network payload")
                .expect("verify")
        );
    }

    #[test]
    fn registration_record_rejects_wrong_version() {
        let backend = BridgeBackend::default();
        let store = InMemoryRegistrationStore::new();
        let mut coordinator = PokosCoordinator::new(backend, store);
        let reg = coordinator
            .register_and_store(Seed([103_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("register");
        let mut record = RegistrationRecord::from_artifact(reg, DEFAULT_REG_CONTEXT);
        record.version ^= 1;
        let err = coordinator
            .verify_registration_record(&record)
            .expect_err("must reject wrong version");
        assert_eq!(err, PokosError::VersionMismatch);
    }

    #[test]
    fn message_auth_record_rejects_wrong_version() {
        let backend = BridgeBackend::default();
        let store = InMemoryRegistrationStore::new();
        let mut coordinator = PokosCoordinator::new(backend, store);
        let reg = coordinator
            .register_and_store(Seed([104_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("register");
        let auth = coordinator
            .prove_message(
                Seed([104_u8; 32]),
                b"",
                reg.public_key,
                &reg.seed_commitment,
                b"hello",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("prove");
        let mut record = MessageAuthRecord::from_artifact(auth, DEFAULT_AUTH_CONTEXT);
        record.version ^= 1;
        let err = coordinator
            .verify_message_record(&record, b"hello")
            .expect_err("must reject wrong version");
        assert_eq!(err, PokosError::VersionMismatch);
    }

    #[test]
    fn receiver_ingests_registration_record_then_verifies_message_record() {
        let sender_backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let sender_store = InMemoryRegistrationStore::new();
        let mut sender = PokosCoordinator::new(sender_backend, sender_store);

        let seed = Seed([105_u8; 32]);
        let reg_artifact = sender
            .register_and_store(seed, DEFAULT_REG_CONTEXT)
            .expect("sender register");
        let auth_artifact = sender
            .prove_message(
                seed,
                b"",
                reg_artifact.public_key,
                &reg_artifact.seed_commitment,
                b"network verify",
                DEFAULT_AUTH_CONTEXT,
            )
            .expect("sender prove");

        let reg_record =
            RegistrationRecord::from_artifact(reg_artifact, DEFAULT_REG_CONTEXT);
        let auth_record = MessageAuthRecord::from_artifact(auth_artifact, DEFAULT_AUTH_CONTEXT);

        let reg_bytes = serialize_registration_record(&reg_record);
        let auth_bytes = serialize_message_auth_record(&auth_record);
        let reg_decoded = deserialize_registration_record(&reg_bytes).expect("decode reg");
        let auth_decoded = deserialize_message_auth_record(&auth_bytes).expect("decode auth");

        let receiver_backend = BridgeBackend::new(PrivateSeedStageAEngine);
        let receiver_store = InMemoryRegistrationStore::new();
        let mut receiver = PokosCoordinator::new(receiver_backend, receiver_store);
        receiver
            .ingest_registration_record(&reg_decoded)
            .expect("ingest");
        assert!(
            receiver
                .verify_message_record(&auth_decoded, b"network verify")
                .expect("verify")
        );
    }

    #[test]
    fn receiver_rejects_tampered_registration_record_on_ingest() {
        let backend = BridgeBackend::default();
        let store = InMemoryRegistrationStore::new();
        let mut sender = PokosCoordinator::new(backend, store);
        let reg_artifact = sender
            .register_and_store(Seed([106_u8; 32]), DEFAULT_REG_CONTEXT)
            .expect("sender register");
        let mut record = RegistrationRecord::from_artifact(reg_artifact, DEFAULT_REG_CONTEXT);
        if let RegistrationProof::BridgeRevealedSeed { binding_tag, .. } = &mut record.proof {
            binding_tag[0] ^= 1;
        } else {
            panic!("expected bridge proof");
        }

        let receiver_backend = BridgeBackend::default();
        let receiver_store = InMemoryRegistrationStore::new();
        let mut receiver = PokosCoordinator::new(receiver_backend, receiver_store);
        let err = receiver
            .ingest_registration_record(&record)
            .expect_err("ingest must fail");
        assert_eq!(err, PokosError::InvalidSha512Proof);
    }
}
