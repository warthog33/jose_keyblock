use std::ops::{Add, Sub};
#[cfg(not(feature="hacks"))]
use aead::common::getrandom::SysRng;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cipher::typenum::Unsigned;
use elliptic_curve::{CurveArithmetic, FieldBytesSize, PublicKey};
use elliptic_curve::point::PointCompression;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
#[cfg(feature="hacks")]
use hex_literal::hex;
use json::object;
use aead::rand_core::TryRng;

use aead::{Aead, KeyInit};

use josekit::{JoseError, Value, Map};
use josekit::jwe::{JweAlgorithm, JweContentEncryption, JweDecrypter, JweEncrypter, JweHeader};
use josekit::jwk::Jwk;
use kdfs::{Kdf, Label};
use kdfs::hybrid_array::{Array, ArraySize, sizes::U32};
use kdfs::misc::Kmac256Kdf;
use kdfs::nistsp800_56::ConcatKdf;
use kems::jwe::JweKemEcSha256;
use kems::{FromKey, kem_with_kdf::JwaKdf};
use ml_dsa::KeyExport;
use ml_kem::Decapsulate;
use ml_kem::kem::Decapsulator;
use sha2::{Digest, Sha256};
use kems::{EncapsulateDeterministic, Kem, KemExtensions, SetKdf};
use base64::Engine;
use hpke::hpke_kdf::HpkeKdf;
use hpke::{AeadId, HpkeDecryptor, HpkeEncryptor, HpkeIes, HpkeIesTypes, KdfId, KemParams};

use keyblock::KeyBlockDAes256;

pub fn calc_key_ecc ( _algorithm: &str, curve: &str, x: &[u8], y: &[u8]) -> String
{
    let input_json = object! {
        "crv":curve,
        "kty":"EC",
        "x":URL_SAFE_NO_PAD.encode(x),
        "y":URL_SAFE_NO_PAD.encode(y),
    };

    println! ( "calc_key_id3 = {}", input_json);
    //println! ( "{input_json}");
    URL_SAFE_NO_PAD.encode(&Sha256::digest(input_json.to_string()))
}

pub fn calc_key_akp ( algorithm: &str, public_key_bytes: &[u8]) -> String
{
    let input_json = object! {
        "alg":algorithm,
        "kty":"AKP", 
        "pub":URL_SAFE_NO_PAD.encode(public_key_bytes),
    };

    URL_SAFE_NO_PAD.encode(&Sha256::digest(input_json.to_string()))
}




#[derive(Debug)]
pub struct Iso20038ContentEncryption {}

impl Iso20038ContentEncryption {
     pub fn new() -> Self
     {
          Self{}
     }
}

impl JweContentEncryption for Iso20038ContentEncryption
{
    fn name(&self) -> &str {
        "ISO20038-A256"
    }

    fn key_len(&self) -> usize {
        32
    }

    fn iv_len(&self) -> usize {
        0
    }

    fn encrypt(
        &self,
        key: &[u8],
        _iv: Option<&[u8]>, // IV is not used
        message: &[u8],
        _aad: &[u8], // Iso20038 doesn't support additional authenticated data
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), josekit::JoseError> {
        let mut key_block_factory = KeyBlockDAes256::new(key.try_into().unwrap());
        Ok((key_block_factory.encrypt(message).unwrap().as_bytes().to_vec(), None))
    }

    fn decrypt(
        &self,
        key: &[u8],
        _iv: Option<&[u8]>, // IV is not used
        encrypted_message: &[u8],
        _aad: &[u8],    // ISO20038 doesn't support additional authenticated data
        _tag: Option<&[u8]>, // Tag is included as part of the encrypted_message
    ) -> Result<Vec<u8>, josekit::JoseError> {
        let mut key_block_factory = KeyBlockDAes256::new(key.try_into().unwrap());
        Ok(key_block_factory.decrypt(encrypted_message).unwrap())
    }

    fn box_clone(&self) -> Box<dyn JweContentEncryption> {
        todo!()
    }
}







pub struct EcdhEncrypter<C: CurveArithmetic> { encapsulation_key: elliptic_curve::PublicKey<C>, jwk: Jwk}

impl<C: CurveArithmetic> EcdhEncrypter<C> 
where C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize
{
    pub fn encrypter_from_jwk ( jwk: &Jwk ) -> Self
    {
        let x = match jwk.parameter("x") {
            Some(Value::String(val)) => URL_SAFE_NO_PAD.decode(val).unwrap(),
            Some(_) => panic!("A parameter x must be a string."),
            None => panic!("A parameter x is required."),
        };
        let y = match jwk.parameter("y") {
            Some(Value::String(val)) => URL_SAFE_NO_PAD.decode(val).unwrap(),
            Some(_) => panic!("A parameter y must be a string."),
            None => panic!("A parameter y is required."),
        };
        let mut vec = Vec::with_capacity(1 + x.len() + y.len());
        vec.push(0x04);
        vec.extend_from_slice(&x);
        vec.extend_from_slice(&y);

        Self{ encapsulation_key: PublicKey::<C>::from_sec1_bytes(&vec).unwrap(), jwk: jwk.clone() }
    }
}
impl<C: CurveArithmetic> std::fmt::Debug for EcdhEncrypter<C>
{
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        todo!(); //f.debug_struct("MlkemEncrypter").field("encapsulation_key", &self.encapsulation_key).finish()
    }
}
impl<C: CurveArithmetic> JweAlgorithm for EcdhEncrypter<C>
{
    fn name(&self) -> &str {
        "ECDH-ES"
    }

    fn box_clone(&self) -> Box<dyn JweAlgorithm> {
        todo!()
    }
}
impl<C: CurveArithmetic> JweEncrypter for EcdhEncrypter<C>
where
    C: PointCompression + Send + Sync,
    FieldBytesSize<C>: ModulusSize + Unsigned + Add,
    C::AffinePoint: FromSec1Point<C> + ToSec1Point<C>,
    <FieldBytesSize<C> as Add>::Output:  ArraySize + Sub<FieldBytesSize<C>, Output = FieldBytesSize<C>>,
    JweKemEcSha256<C, U32>: Kem,
    <JweKemEcSha256<C, U32> as Kem>::EncapsulationKey:
        FromKey<Key = PublicKey<C>>
            + EncapsulateDeterministic<Kem = JweKemEcSha256<C, U32>>
            + SetKdf<Kdf = JwaKdf<ConcatKdf<Sha256>, true>>,
{
    fn algorithm(&self) -> &dyn JweAlgorithm {
        self
    }

    fn key_id(&self) -> Option<&str> {
        self.jwk.key_id()
    }

    fn compute_content_encryption_key(
        &'_ self,
        cencryption: &dyn JweContentEncryption,
        _in_header: &JweHeader,
        out_header: &mut JweHeader,
    ) -> Result<Option<std::borrow::Cow<'_, [u8]>>, JoseError> {

        //let kdf = JwaKdf::<ConcatKdf<Sha256>,true>::new(cencryption.name().as_bytes(), &[], &[]);
        assert_eq! ( cencryption.name(), "ISO20038-A256");
        let kdf = JwaKdf::<ConcatKdf<Sha256>,true>::new(b"ISO20038-A256", &[], &[]);
        println! ( "cencryption.name()={}", cencryption.name());

        //let mut kem = KemWithKdf::<EcdhKemUncompressed<NistP521, SeedAsScalar>,CombinerNoKeys,_, U32>::from_public_key(self.encapsulation_key);
        let mut kem =
            JweKemEcSha256::<C, U32>::from_public_key(self.encapsulation_key.clone());
        kem.set_kdf(kdf);

        let mut seed = vec![0x55; <FieldBytesSize<C> as Unsigned>::USIZE];
        seed[0] = 0x1;
        let (ct, key2) = kem.encapsulate_deterministic(&seed);

        //let (ct, key2) = kem.encapsulate();

        let coordinate_size = <FieldBytesSize<C> as Unsigned>::USIZE;
        let x = URL_SAFE_NO_PAD.encode(&ct[..coordinate_size]);
        let y = URL_SAFE_NO_PAD.encode(&ct[coordinate_size..]);
        let mut epk = Map::new();
        epk.insert("kty".to_string(), Value::String("EC".to_string()));
        epk.insert("crv".to_string(), self.jwk.parameter("crv").cloned().unwrap());
        epk.insert("x".to_string(), Value::String(x));
        epk.insert("y".to_string(), Value::String(y));
        out_header.set_claim("epk", Some(Value::Object(epk))).unwrap();
        Ok(Some(std::borrow::Cow::Owned(key2.to_vec())))
    }

    fn encrypt(
        &self,
        _key: &[u8],
        _in_header: &JweHeader,
        _out_header: &mut JweHeader,
    ) -> Result<Option<Vec<u8>>, josekit::JoseError> {
        Ok(None)
    }

    fn box_clone(&self) -> Box<dyn JweEncrypter> {
        todo!()
    }
}











pub struct JweHpkeEncrypter<H: HpkeIesTypes> { encapsulation_key: H::Encryptor, kid: String, label: String}


impl<C,K,A> JweHpkeEncrypter<HpkeIes<C,K,A>> 
where C: Kem + KemParams,
    K: HpkeKdf<A::KeySize, A::NonceSize> + KdfId,
    A: Aead + KeyInit + AeadId,
    A::NonceSize: Add<A::KeySize>,
    K: Default,
    HpkeIes<C,K,A>: Label,
{
     pub fn encrypter_from_key ( encapsulation_key: HpkeEncryptor<C, K, A> ) -> Self
     {
        let label = String::from_utf8(HpkeIes::<C,K,A>::LABEL.to_vec() ).unwrap() + "-KE";

        let kid = match HpkeIes::<C,K,A>::LABEL {
            b"HPKE-0" => calc_key_ecc(&label, "P-256", &encapsulation_key.get_encapsulator().to_bytes()[1..33], &encapsulation_key.get_encapsulator().to_bytes()[33..]),
            b"HPKE-13" | b"HPKE-10" => calc_key_akp(&label, &encapsulation_key.get_encapsulator().to_bytes()),
            _ => panic! ( "unsupported HPKE type")
        };

        Self{ encapsulation_key, kid, label }
     }
}
impl<H: HpkeIesTypes> std::fmt::Debug for JweHpkeEncrypter<H>
{
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        todo!(); //f.debug_struct("MlkemEncrypter").field("encapsulation_key", &self.encapsulation_key).finish()
    }
}
impl<H: HpkeIesTypes> JweAlgorithm for JweHpkeEncrypter<H>
where H: Sync + Send,
    H::Encryptor: Sync + Send
{
    fn name(&self) -> &str {
        &self.label
    }

    fn box_clone(&self) -> Box<dyn JweAlgorithm> {
        todo!()
    }
}

impl<C,K,A> JweEncrypter for JweHpkeEncrypter<HpkeIes<C,K,A>>
where C: Kem + KemParams + Send + Send,
    <C as Kem>::EncapsulationKey: Send + Sync + EncapsulateDeterministic,
    K: HpkeKdf<A::KeySize, A::NonceSize> + KdfId + Send + Sync,
    A: Aead + KeyInit + AeadId + Sync + Send,
    A::NonceSize: Add<A::KeySize>,
    K: Default,
    HpkeIes<C,K,A>: Label,
{
    fn algorithm(&self) -> &dyn josekit::jwe::JweAlgorithm {
        self
    }

    fn key_id(&self) -> Option<&str> {
        Some(&self.kid)
    }

    fn compute_content_encryption_key(
        &self,
        _cencryption: &dyn josekit::jwe::JweContentEncryption,
        _in_header: &JweHeader,
        _out_header: &mut JweHeader,
    ) -> Result<Option<std::borrow::Cow<'_, [u8]>>, josekit::JoseError> {
        println!( "self.name={}", self.name());
        // Deterministic cek, so it aligns with the samples 
#[cfg(feature="hacks")]
        let content_encryption_key = match self.name()
        {
            "HPKE-0-KE" => hex!("29A4ABC7B0D0B0E14841E67F7090A0F5").as_slice(),
            "HPKE-13-KE" => &hex!("81A375BDDB5EDEBA3C812F485D7D577E12980C45524527019EC13F234AB14FED"),
            "HPKE-10-KE" => &hex!("6CB305878F834AD492E409FEF47DB843D3DD920D0FC49321CE17255145FDE491"),
            _ => panic! ( "unsupported HPKE type")
        };
#[cfg(not(feature="hacks"))]
        let content_encryption_key = {
            let mut bytes = [0u8; 32];
            SysRng.try_fill_bytes(&mut bytes).unwrap();
            bytes
        };

        Ok(Some(std::borrow::Cow::Owned(content_encryption_key.to_vec())))
    }

    fn encrypt(
        &self,
        content_encryption_key: &[u8],
        _in_header: &JweHeader,
        out_header: &mut JweHeader,
    ) -> Result<Option<Vec<u8>>, josekit::JoseError> {

        let recipient_extra_info = b"";
        let enc = out_header.content_encryption();
        
        let recipient_structure = [ b"JOSE-HPKE rcpt".as_slice(), b"\xFF", enc.unwrap().as_bytes(), b"\xFF", recipient_extra_info].concat();

        println! ( "Info={:02X?}", recipient_structure);
        println! ( "Msg={:02X?}", content_encryption_key);

        let mut seed = Array::<u8,<<C as Kem>::EncapsulationKey as EncapsulateDeterministic>::SeedSize>::default();
        seed.iter_mut().for_each(|v|*v=0x1F);

        //let plaintext = self.decapsulation_key.single_shot_open(&ek2, info, aead::Payload{msg, aad}, None); //.decapsulate(&ek.as_slice().try_into().unwrap());
        let (ek2, encrypted_key) = self.encapsulation_key.single_shot_seal_deterministic(&seed, aead::Payload{msg: &content_encryption_key, aad: &[] },  &recipient_structure, None).unwrap();
        
        out_header.set_claim("ek", Some(URL_SAFE_NO_PAD.encode(ek2).into())).unwrap();
                
        Ok(Some(encrypted_key))
    }

    fn box_clone(&self) -> Box<dyn JweEncrypter> {
        todo!()
    }
}





pub struct JweHpkeDecrypter<H: HpkeIesTypes>  { decapsulation_key: H::Decryptor, kid: String, label: String}

impl<C,K,A> JweHpkeDecrypter<HpkeIes<C,K,A>>
where C: Kem + KemParams,
    K: HpkeKdf<A::KeySize, A::NonceSize> + KdfId,
    A: Aead + KeyInit + AeadId,
    A::NonceSize: Add<A::KeySize>,
    K: Default,
    HpkeIes<C,K,A>: Label,
{
    pub fn decrypter_from_key ( decapsulation_key: HpkeDecryptor<C,K,A> ) -> Self
    {
        let label = String::from_utf8(HpkeIes::<C,K,A>::LABEL.to_vec() ).unwrap() + "-KE";
        let kid = match HpkeIes::<C,K,A>::LABEL {
            b"HPKE-0" => calc_key_ecc(&label, "P-256", &decapsulation_key.get_decapsulator().encapsulation_key().to_bytes()[1..33], &decapsulation_key.get_decapsulator().encapsulation_key().to_bytes()[33..]),
            b"HPKE-13" | b"HPKE-10" => calc_key_akp(&label, &decapsulation_key.get_decapsulator().encapsulation_key().to_bytes()),
            _ => panic! ( "unsupported HPKE type")
        };
        println! ( "kid={:02X?}", kid);
        
        Self{ decapsulation_key, kid, label }
    }
}
impl<H: HpkeIesTypes> std::fmt::Debug for JweHpkeDecrypter<H>
{
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        todo!(); //f.debug_struct("MlkemEncrypter").field("encapsulation_key", &self.encapsulation_key).finish()
    }
}
impl<H: HpkeIesTypes> JweAlgorithm for JweHpkeDecrypter<H>
where H: Sync + Send,
    H::Decryptor: Sync + Send
{
    fn name(&self) -> &str {
        &self.label //"HPKE-13-KE"
    }

    fn box_clone(&self) -> Box<dyn JweAlgorithm> {
        todo!()
    }
}

impl<C,K,A> JweDecrypter for JweHpkeDecrypter<HpkeIes<C,K,A>>
where C: Kem + KemParams + Send + Sync,
    <C as Kem>::DecapsulationKey: Sync + Send,
    K: HpkeKdf<A::KeySize, A::NonceSize> + KdfId,
    A: Aead + KeyInit + AeadId + Send + Sync,
    A::NonceSize: Add<A::KeySize>,
    K: Default + Send + Sync,
    HpkeIes<C,K,A>: Label,
{
    fn algorithm(&self) -> &dyn JweAlgorithm {
        self
    }

    fn key_id(&self) -> Option<&str> {
        Some(&self.kid)
    }

    fn decrypt(
        &self,
        _encrypted_key: Option<&[u8]>,
        _cencryption: &dyn JweContentEncryption,
        header: &JweHeader,
    ) -> Result<std::borrow::Cow<'_, [u8]>, josekit::JoseError> {

        let ek = URL_SAFE_NO_PAD.decode(header.claim("ek").unwrap().as_str().unwrap()).unwrap();
        let ek2 = ek.as_slice().try_into().unwrap();
        
        let recipient_extra_info = b"";
        let encrypted_key = _encrypted_key.unwrap();

        let enc = header.content_encryption();
                
        let recipient_structure = [ b"JOSE-HPKE rcpt".as_slice(), b"\xFF", enc.unwrap().as_bytes(), b"\xFF", recipient_extra_info].concat();

        println! ( "EcapsulatedKey={:02X?}", ek2);
        println! ( "Info={:02X?}", recipient_structure);
        println! ( "Msg={:02X?}", encrypted_key);
        //let plaintext = self.decapsulation_key.single_shot_open(&ek2, info, aead::Payload{msg, aad}, None); //.decapsulate(&ek.as_slice().try_into().unwrap());
        let cek = self.decapsulation_key.single_shot_open(ek2, &recipient_structure, aead::Payload{msg: &encrypted_key, aad: &[] }, None).unwrap();

        println! ( "Cek={:02X?}", cek);
       
        Ok(cek.to_vec().into())
    }

    fn box_clone(&self) -> Box<dyn JweDecrypter> {
        todo!()
    }
}





pub struct MlkemEncrypter { encapsulation_key: <ml_kem::MlKem1024 as Kem>::EncapsulationKey, kid: String}

impl MlkemEncrypter {
     pub fn encrypter_from_key ( encapsulation_key: <ml_kem::MlKem1024 as Kem>::EncapsulationKey ) -> Self
     {
        let kid = calc_key_akp("ML-KEM-1024", &encapsulation_key.to_bytes());
        Self{ encapsulation_key, kid }
     }
}
impl std::fmt::Debug for MlkemEncrypter
{
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        todo!(); //f.debug_struct("MlkemEncrypter").field("encapsulation_key", &self.encapsulation_key).finish()
    }
}
impl JweAlgorithm for MlkemEncrypter
{
    fn name(&self) -> &str {
        "ML-KEM-1024"
    }

    fn box_clone(&self) -> Box<dyn JweAlgorithm> {
        todo!()
    }
}
impl JweEncrypter for MlkemEncrypter
{
    fn algorithm(&self) -> &dyn josekit::jwe::JweAlgorithm {
        self
    }

    fn key_id(&self) -> Option<&str> {
        Some(&self.kid)
    }

    fn compute_content_encryption_key(
        &self,
        _cencryption: &dyn josekit::jwe::JweContentEncryption,
        _in_header: &JweHeader,
        out_header: &mut JweHeader,
    ) -> Result<Option<std::borrow::Cow<'_, [u8]>>, josekit::JoseError> {
        let (ct, key) = ml_kem::Encapsulate::encapsulate(&self.encapsulation_key);

        let kdf = JwaKdf::<Kmac256Kdf,false>::new(self.name().as_bytes(), &[], &[]);
        let key2: Array<u8, U32> = kdf.derive_self_secret_other(&key, &[]);
        
        let ek = URL_SAFE_NO_PAD.encode(ct);
        out_header.set_claim("ek", Some(Value::String(ek))).unwrap();
        Ok(Some(std::borrow::Cow::Owned(key2.to_vec())))
    }

    fn encrypt(
        &self,
        _key: &[u8],
        _in_header: &JweHeader,
        _out_header: &mut JweHeader,
    ) -> Result<Option<Vec<u8>>, josekit::JoseError> {
        Ok(None)
    }

    fn box_clone(&self) -> Box<dyn JweEncrypter> {
        todo!()
    }
}



pub struct MlkemDecrypter { decapsulation_key: <ml_kem::MlKem1024 as Kem>::DecapsulationKey, kid: String}
//struct MlkemDecrypter { decapsulation_key: Jwk}

impl MlkemDecrypter {
     pub fn decrypter_from_key ( decapsulation_key: <ml_kem::MlKem1024 as Kem>::DecapsulationKey ) -> Self
     //fn decrypter_from_key ( decapsulation_key: Jwk ) -> Self
     {
        let kid = calc_key_akp("ML-KEM-1024", &decapsulation_key.encapsulation_key().to_bytes());
        Self{ decapsulation_key, kid }
     }
}
impl std::fmt::Debug for MlkemDecrypter
{
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        todo!(); //f.debug_struct("MlkemEncrypter").field("encapsulation_key", &self.encapsulation_key).finish()
    }
}
impl JweAlgorithm for MlkemDecrypter
{
    fn name(&self) -> &str {
        "ML-KEM-1024"
    }

    fn box_clone(&self) -> Box<dyn JweAlgorithm> {
        todo!()
    }
}
impl JweDecrypter for MlkemDecrypter
{
    fn algorithm(&self) -> &dyn JweAlgorithm {
        self
    }

    fn key_id(&self) -> Option<&str> {
        //self.decapsulation_key.key_id()
        Some(&self.kid)
    }

    fn decrypt(
        &self,
        _encrypted_key: Option<&[u8]>,
        _cencryption: &dyn JweContentEncryption,
        header: &JweHeader,
    ) -> Result<std::borrow::Cow<'_, [u8]>, josekit::JoseError> {

        let ek = URL_SAFE_NO_PAD.decode(header.claim("ek").unwrap().as_str().unwrap()).unwrap();
        let key = self.decapsulation_key.decapsulate(&ek.as_slice().try_into().unwrap());

        //let kdf = JwaKdf::<ConcatKdf<Sha256>>::new(self.name().as_bytes(), &[], &[]);
        let kdf = JwaKdf::<Kmac256Kdf,false>::new(self.name().as_bytes(), &[], &[]);
        let key2: Array<u8, U32> = kdf.derive_self_secret_others(&key, None);
        Ok(key2.to_vec().into())
    }

    fn box_clone(&self) -> Box<dyn JweDecrypter> {
        todo!()
    }
}

