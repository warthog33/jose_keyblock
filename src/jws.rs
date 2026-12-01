use std::fmt::Debug;
use std::marker::PhantomData;
use josekit::jws::{JwsAlgorithm, JwsSigner, JwsVerifier};
use ml_dsa::{KeyExport, Keypair, Signer, Verifier, signature::SignatureEncoding};

use crate::jwe::calc_key_akp;



#[derive(Debug)]
pub struct JwsAkpSigner<S, G> { 
    signing_key: S, 
    phantom: PhantomData<G>,
    kid: String,
    label: &'static str,
}
//struct MldsaSigner { signing_key: Jwk }

impl<S, G> JwsAkpSigner<S, G> 
where S: Keypair,
    S::VerifyingKey: KeyExport
{
    pub fn signer_from_key ( signing_key: S, label: &'static str) -> Self
    //fn signer_from_key ( signing_key: Jwk) -> Self
    {
        let verifying_key = signing_key.verifying_key();
        let key_bytes = verifying_key.to_bytes();
        let kid = calc_key_akp(label, key_bytes.as_ref());
        Self { signing_key, kid, phantom: PhantomData, label }
    }
}
// impl std::fmt::Debug for MldsaSigner {
//     fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
//         f.debug_struct("MldsaSigner").field("signing_key", &self.signing_key).finish()
//     }
// }
impl<S, G> JwsAlgorithm for JwsAkpSigner<S, G>
where S: Send + Sync + Debug,
    G: Send + Sync + Debug
{
    fn name(&self) -> &str {
       self.label //"ML-DSA-87" //self.signing_key.algorithm().unwrap()
    }

    fn box_clone(&self) -> Box<dyn JwsAlgorithm> {
        todo!()
    }
}
impl<S, G> JwsSigner for JwsAkpSigner<S, G>
where S: Send + Sync + Debug + Signer<G>,// + RandomizedSigner<G>,
    G: Send + Sync + Debug + SignatureEncoding

{
    fn algorithm(&self) -> &dyn josekit::jws::JwsAlgorithm {
        self
    }

    fn key_id(&self) -> Option<&str> {
        Some(&self.kid)
    }

    fn signature_len(&self) -> usize {
        todo!()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, josekit::JoseError> {
        //let seed_bytes = URL_SAFE_NO_PAD.decode(self.signing_key.parameter("priv").unwrap().as_str().unwrap()).unwrap();
        //let signing_key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed_bytes.try_into().unwrap());
        let result = self.signing_key.try_sign(message).unwrap();
        //let result = self.signing_key.sign_with_rng(&mut rand::thread_rng(), message);
        Ok(result.to_bytes().as_ref().to_vec())
    }

    fn box_clone(&self) -> Box<dyn JwsSigner> {
        todo!()
    }
}

#[derive(Debug)]
pub struct JwsAkpVerifier<V,G>
 { 
    verification_key: V, //ml_dsa::VerifyingKey<MlDsa87>, 
    kid: String,
    phantom: PhantomData<G>,
    label: &'static str,
}
//struct MldsaVerifier { verification_key: Jwk }

impl<V, G> JwsAkpVerifier<V, G> 
where V: KeyExport,
{
    pub fn verifier_from_key ( verification_key: V, label: &'static str) -> Self
    //fn verifier_from_key ( verification_key: Jwk) -> Self
    {
        let kid = {
            let vk_ref = &verification_key;
            let key_bytes =vk_ref.to_bytes();
            calc_key_akp(label, key_bytes.as_ref())
        };
        Self { verification_key, kid, phantom: PhantomData, label }
    }
}
impl<V,G> JwsAlgorithm for JwsAkpVerifier<V,G>
where V: Send + Sync + Debug,
      G: Send + Sync + Debug
{
    fn name(&self) -> &str {
        self.label //self.verification_key.algorithm().unwrap()
    }
    fn box_clone(&self) -> Box<dyn JwsAlgorithm> {
        todo!()
    }
}
impl<V,G> JwsVerifier for JwsAkpVerifier<V,G>
where V: Send + Sync + Debug + Verifier<G>,
      G: Send + Sync + Debug + for<'a> TryFrom<&'a [u8]>,
      for<'a> <G as TryFrom<&'a [u8]>>::Error: Debug
{
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        self
    }
    fn box_clone(&self) -> Box<dyn JwsVerifier> {
        todo!()
    }
    fn key_id(&self) -> Option<&str> {
        //self.verification_key.key_id()
        Some(&self.kid)
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), josekit::JoseError> {
        //let key_bytes = URL_SAFE_NO_PAD.decode(self.verification_key.parameter("pub").unwrap().as_str().unwrap()).unwrap();
        //let verification_key = ml_dsa::VerifyingKey::<MlDsa87>::new_from_slice(&key_bytes).unwrap();
        let signature = G::try_from(signature.try_into().unwrap()).unwrap();
        let result = self.verification_key.verify(message, &signature);
        match result
        {
            Ok(()) => Ok(()),
            //Err(e) => todo!() //Err(josekit::JoseError::InvalidSignature("mldsa failure".into()))
            Err(e) => Err(josekit::JoseError::InvalidSignature(e.into()))
        }
    }
}
