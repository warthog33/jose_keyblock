use std::time::SystemTime;
use hex_literal::hex;

use aead::KeyInit;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use composite_signatures::{mldsa87_p384};
use hpke::hpke_types::{draft_ietf_jose_hpke_encrypt::HPKE0P256Aes128, draft_ietf_jose_hpke_pq::{HPKE10MlKem768P384Aes256, HPKE13MlKem1024Aes256}};
use josekit::{Value, jwe::{JweContext, JweHeaderSet}, jwk::Jwk, jws::JwsHeaderSet};
use kems::{KemExtensions, draft_ietf_lamps_pq_composite_kem::HybridKemMlKem1024P384Sha3_256};
use keyblock::{KeyAlgorithm, KeyBlockDAes256, KeyBlockFields, KeyExportability, KeyMode, KeyUsage};
use asymmetric_keyblock::jwe::{Iso20038ContentEncryption, JweHpkeDecrypter, JweHpkeEncrypter, MlkemDecrypter, MlkemEncrypter, calc_key_akp};
use asymmetric_keyblock::jws::{JwsAkpSigner, JwsAkpVerifier};
use ml_dsa::{KeyExport, Keypair, MlDsa87};
use ml_kem::{FromSeed, kem::Decapsulator};



// This is based on draft ML-KEM in JOSE and COSE spec, https://datatracker.ietf.org/doc/draft-ietf-jose-pqc-kem/
// The JOSE part part abandoned in 2026, encouraging people to use the HPKE version instead.
// The COSE draft continues, but it not relevant for key blocks https://datatracker.ietf.org/doc/draft-ietf-cose-pqc-kem/
#[test]
fn test_native_mlkem ()
{
     let mut symmetric_key_block =  KeyBlockFields::new();
     symmetric_key_block
        //.set_version( KeyBlockVersion('D'))
        .set_secret (&hex!("11223344556677889900AABBCCDDEEFFFFEEDDCCBBAA00998877665544332211"))
        //.set_usage ( KeyUsage::from("S0"))
        .set_usage ( KeyUsage("K4")) // Key Block Protection Key for ISO 20038 
        .set_algorithm (  KeyAlgorithm::AES )
        .set_keyversion("00")
        .set_mode (  KeyMode::B_ENCRYPT_WRAP_DECRYPT_UNWRAP)
        .set_exportability( KeyExportability::N_NON_EXPORTABLE);

    let signing_key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[0x12;32].into());
    let verifying_key = signing_key.verifying_key();

    let signer = JwsAkpSigner::signer_from_key(signing_key, "ML-DSA-87");
    let verifier = JwsAkpVerifier::verifier_from_key(verifying_key, "ML-DSA-87");
     
    let (decapsulation_key, encapsulation_key) = ml_kem::MlKem1024::from_seed(&[0x34u8; 64].into() );
   
    let encrypter = MlkemEncrypter::encrypter_from_key(encapsulation_key);
    let decryptor = MlkemDecrypter::decrypter_from_key(decapsulation_key);
    
    let mut key_block_factory =  KeyBlockDAes256::new(&[0u8;32].try_into().unwrap());
    
    // let mut header = JweHeader::new();
    // header.set_content_encryption("ISO20038-A256");
    let mut header_set = JweHeaderSet::new();
    header_set.set_content_encryption("ISO20038-A256", true);

    let mut jwe_context = JweContext::new();
    jwe_context.add_content_encryption(Box::new(Iso20038ContentEncryption::new()));

    let payload = key_block_factory.assemble(&mut symmetric_key_block);
    //let mut inner = jwe_context.serialize_flattened_json(&payload, None, Some(&header), None, &encrypter).unwrap();
    let mut inner = jwe_context.serialize_flattened_json(&payload, Some(&header_set), None, None, &encrypter).unwrap();

    // This jwe library includes iv and tag as empty strings, whereas the specification says they should be absent, remove the objects manually.
    let mut inner2 = json::parse(&inner).unwrap();
    inner2.remove("iv");
    inner2.remove("tag");
    inner = inner2.to_string();

    println! ( "\ninner={}", inner);

    let inner_protected = json::parse(&str::from_utf8(&URL_SAFE_NO_PAD.decode(inner2["protected"].as_str().unwrap()).unwrap()).unwrap()).unwrap();

    println! ( "\ninner_protected={}", inner_protected);

    assert_eq!( inner_protected["alg"], "ML-KEM-1024");
    assert_eq!( inner_protected["kid"], "qrAvfAQ0w_jGtiseVPukvJkWtSymRYhvpIXxWn3jy_I");

    
    let outer = josekit::jws::serialize_flattened_json(inner.as_bytes(), &JwsHeaderSet::new(), &signer).unwrap();

    println! ( "\nouter={}", outer);
    let outer2 = json::parse(&outer).unwrap();
    println! ( "\nouter_protected={:?}", String::from_utf8(URL_SAFE_NO_PAD.decode(outer2["protected"].as_str().unwrap()).unwrap()));
    
    let (inner3, signature_header) = josekit::jws::deserialize_json(outer, &verifier).unwrap();
    assert_eq!( signature_header.to_string(), r#"{"alg":"ML-DSA-87","kid":"eEUzIeRw1EGLRCldqt6GDj2j7PbpEna-aJtBwvw3O1Y"}"#);
    assert_eq! ( inner3, inner.as_bytes() );
        
    
    let (disassembled, encryption_header) = jwe_context.deserialize_json(&inner, &decryptor).unwrap();
    //assert_eq!( _header.claim("enc").unwrap().as_str().unwrap(), "ISO20038-A256");
    // The JweHeader seems to have new items now, not just the encryption field
    assert_eq! ( encryption_header.content_encryption(), Some("ISO20038-A256"));
    assert_eq! ( encryption_header.key_id(), Some("qrAvfAQ0w_jGtiseVPukvJkWtSymRYhvpIXxWn3jy_I"));
    assert_eq! ( encryption_header.algorithm(), Some("ML-KEM-1024"));

    
    let keyblock4 = key_block_factory.disassemble(&disassembled).unwrap();

    assert_eq! ( keyblock4.get_secret(), symmetric_key_block.get_secret());
}


// fn calc_key_id2 ( jwk: &Jwk) -> String
// {
//     let input_json = object! {
//         "alg":jwk.algorithm(), //"ML-KEM-768", //jwk.parameter("alg").unwrap().to_string(),
//         "kty":jwk.key_type(), 
//         "pub":jwk.parameter("pub").unwrap().as_str().unwrap(), //.to_string(),
//     };
//     println! ( "calc_key_id2 = {input_json}");
//     let hash = sha2::Sha256::digest(input_json.to_string());
//     URL_SAFE_NO_PAD.encode(&hash)
// }
















// https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/00
#[test]
fn test_draft_ietf_jose_hpke_a_2_hpke_0_ke ()
{
    let jtk = "\
    {\
     \"kty\": \"EC\",\
     \"crv\": \"P-256\",
     \"x\": \"erH26InyPQifTIwmyKs63u4SUzglAHXNm2ZWT2LQ-rM\",
     \"y\": \"GTGOC0_TnYc_Cm4dsgY8qdixil7AObs5-Xtk0QJeoH8\",
     \"d\": \"MzJOwOcw1LDGZ-Ia6Zz5ay9zWUZKIhXkBcfq0dPA5Do\",
     \"alg\": \"HPKE-0-KE\",
     \"use\": \"enc\",
     \"kid\": \"23i_7tQXiLxih47kQtE2yHy7d8q253Kp9R9i6aDyHng\"
    }";

    let jwe = "\
    {\
        \"protected\": \"eyJhbGciOiJIUEtFLTAtS0UiLCJraWQiOiIyM2lfN3RRWGlMeGlo\
       NDdrUXRFMnlIeTdkOHEyNTNLcDlSOWk2YUR5SG5nIiwiZW5jIjoiQTEyOEdDTSIs\
       ImVrIjoiQkNlSmd0RGZGeVdtTDlJek0yT1Vnd1owWm9tWHVhb3BEcW5fR0JYX2V4\
       N0pENlRyWWpLOUI5R2ZRYWhIamRuTGlsQ2V6WlNSX2NvaUtnVC1IQVhnSlFNIn0\",
     \"aad\": \"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",
     \"iv\": \"hsc8LLwbgwf33MdT\",
     \"ciphertext\": \"vwkACubXsG6xfuEbeZW24DJWq-ZlRExN1uaTyfwaNoCwDaURkrC\
       0Vkc5w9B_KntgOMYvOgAVfSkqkztcRFX-AKIaOKGKYvPAY9ujuQtyA7SFMvaOjma\
       o2XD96LtoeexaYrganCxHvJhjgyRH8xpb_QYVUGdmpjj9r_uNqZVTAuuUlrE87Lb\
       GkNaQuHpRCpYG7JbYHp8Sovnbepy84ORGXkhg7KamMfQQQ_ob5C5aY0g2BBqRgyu\
       NErzDCq3RVVo91ddpGbSys25jlvAbqziBW1YOLIoLoGJDdqbykKzjravg1R1g7QC\
       OpdN0ozcE_oEEHFEyRTilYRkxH_CqV2hxhakqDpGj3Q9qHGigJEk\",
     \"tag\": \"Afab-bCOAfBSYJgIsaxxZQ\",
     \"encrypted_key\": \"-mXiAU7aot-kdZ8KhWDoM_jXHk6_B5g0vH77u6r49os\"
    }";

    let decryption_jwk = josekit::jwk::Jwk::from_bytes(jtk).unwrap();
    let decryption_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("d").unwrap().as_str().unwrap()).unwrap();

    println! ( "PrivateKey={:02X?}", decryption_raw);
    let encryption_rawx = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("x").unwrap().as_str().unwrap()).unwrap();
    let encryption_rawy = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("y").unwrap().as_str().unwrap()).unwrap();
    let encryption_raw = [[0x4u8].as_slice(), &encryption_rawx, &encryption_rawy].concat();
    
    //let (decapsulation_key, encapsulation_key) = ml_kem::MlKem1024::from_seed(&[0x34u8; 64].into() );
      
    let decryptor = HPKE0P256Aes128::try_decryptor_from_slice(&decryption_raw).unwrap();
    let encryptor = HPKE0P256Aes128::try_encryptor_from_bytes(encryption_raw.as_slice().try_into().unwrap()).unwrap();

    assert_eq!( decryptor.get_decapsulator().encapsulation_key().to_bytes(), encryptor.get_encapsulator().to_bytes());

    let decrypter = JweHpkeDecrypter::<HPKE0P256Aes128>::decrypter_from_key(decryptor);
    let encrypter = JweHpkeEncrypter::<HPKE0P256Aes128>::encrypter_from_key(encryptor);

    let (buffer, header) = josekit::jwe::deserialize_json(jwe, &decrypter).unwrap();

    println! ( "inner={:02X?}", String::from_utf8(buffer.clone()));
    println! ( "header={:02X?}", header);


    //assert_eq! ( buffer, "You can trust us to stick with you through thick and thin–to the bitter end. And you can trust us to keep any secret of yours–closer than you keep it yourself. But you cannot trust us to let you face trouble alone, and go off without a word. We are your friends, Frodo.".as_bytes());
    assert_eq! ( buffer, "You can trust us to stick with you through thick and thin-to the bitter end. And you can trust us to keep any secret of yours-closer than you keep it yourself. But you cannot trust us to let you face trouble alone, and go off without a word. We are your friends, Frodo.".as_bytes());

    let mut header_set = JweHeaderSet::new();
    header_set.set_content_encryption("A128GCM", true);

    let jwe_context = JweContext::new();
    let re_encrypted = jwe_context.serialize_flattened_json(&buffer, Some(&header_set), None, None, &encrypter).unwrap();

    println! ( "inner={:02X?}", re_encrypted);

    // Decrypt
    let (re_decrypted, header) = josekit::jwe::deserialize_json(&re_encrypted, &decrypter).unwrap();

    println! ( "re-decrypted={:02X?}", String::from_utf8(re_decrypted.clone()));
    println! ( "header={:02X?}", header);


}







// https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/00
#[test]
fn test_draft_ietf_jose_hpke_pq_pqt_a_10_hpke_13_ke ()
{
    let jtk = "\
    {\
     \"kty\": \"AKP\",\
     \"alg\": \"HPKE-13-KE\",\
     \"kid\": \"OJo7M3Ej3shaFw4VdozYxtqoGXsMA9TDkwy4Pvn0BCo\",\
     \"pub\": \"h3uSp1uJz_gkIKvKFSE-v6IM7SQ3hRZpDpxr-3Wym8lDvzRM6yUrOOzPQK\
       FtUcU8FwxhUmVlMneNi7MenyAW_AyZtkaCAhaZhWRUGnUWcCNZkFO8K7yNU5qX0K\
       zDE5IlybiUH5GpXWrLx5fNqFU7BpzCe3K6X5JHdLG-ScfOVfgs4Eaoaym4W8oGLx\
       pSrBqZ_wYhsSiGCdguTIWfu4otmFMyaKIY46uzRTR2dvrEH1eZDhUc_lsULUSGS-\
       IuwEyBI5VNHgJj0YRuxEgU92WtFLlaRigckszNR6qrn3QgQZdC_Pk74qWPJlpbMI\
       hs-ytHTqZhi7RluIUeDMljOSNMNMw7nhe6lco61sSDirK4feYFqCcjMioL3yipPJ\
       kWWlV31MM9izaXGSUhroNdAkwMCDaUgPWN_8de7ZpNTIcnc3k5IcUg1qe0P2mYbw\
       wJkPDK5iKVscqdJhMA5wUK6bO6VbslDJIhfIp3a4tes1FFiDQtrTBtz7vJAMM8JK\
       BEy8nISMfKM9ZRu3F__UvDFmskvdl-YMdZ5SxCt4B4HnZbd6t_MzWGXZoFqOuaPE\
       ILzhcenNGkUxldIwfIM9UKVeGuYBNrONyef_BuCpjGLCU0RwVrAJExLjogO_ukK2\
       ipHMuA_eAB_YNEaQgarKQb-ZpojrUZt8XMSFM2dATITGHOIrkkBQFmIwHQfCR92f\
       wmz1YzRGUhHXRfjQGF23g5u_IEI_wPComPAQE3h-hajAA9bVxikYcmgQyUb_EXXz\
       RdJeVYC1jFWaMiR6RwX6SsP-fBiIIxk7dUhAY0XXlJgZok2PUxLuIqroV0X4A2VZ\
       MZQmoaFAu35CigSeo3kXKW1UkU6KGKYQOA05CnsVJ7JmJ2hiJhXfFP4Zi77xSQF7\
       SoxQsi5PqzuglA2kg2MRkq0fC2HxGWoVOe7yWBTEAvlvEHvbgo3lup8MUCsppEja\
       QgJbJFOilbpiV7bKJH_SCkDfE9LqUULeOykXV8tpaRteewTdZQzJiVLVkLpvQlVJ\
       QqGoKbC8cXD9UkPAJBD7ASEvvBYSqlSMIycHunJZdkzduGvJO-O9iVlmtgisS5wp\
       x82re6IzgT1bsniBECY4l-AFs37tuDhJZQp8kOulR4icCcemyEzMciILI0MiEB_4\
       skaXmFY_m6ify1PLs_ECRZXbWmYRZO6TpiBlUDgLSiwgVSVUIbyAxL7LOiVZQ8_5\
       q_xIeIsyUqYkcecGSdUsec7MJInYQlPJKT7WslMAAX3zl9o4ubt3aBXTe8pSV5uz\
       dNVFSL8rKed1lWw5BkT5qiJSYy0EvDemY7MUeRgpwntyDFHRSD9-Es1OfB84tq2Y\
       peHBR2g1GnbaEmflKb-3u20eB9SQhrHok7kwl_OSCEm6ELjfsI1rmxXbxl_ak-AE\
       MZ_hu75Myrc-ADNfYWexmRJZFWtCY1VJHBGjKVb8eY9upzw2PI1bNx1CAIkTQtYO\
       Cbi3nK3EFSgdVudZMARbIgPRcX1CCunFgEfTgRm_lxEcq6Qkca59JcfWTAF4SOdB\
       oi8jQn-yoTX8uZrLqqH2gCHUuTZ8A4nBULgSB8Z7sbdNB_lOdyn_yrFpACAEAl7a\
       J6MWhb-tPCJ8BSh7Qw1ypCWzVXhVScReg9ttkL0sMGYyyRI5B2dgepYJhVMLwsQA\
       IgdpfCGSEiTWSs2TpLpVi0znww9QPISQIa2pWN8Ht5PSW-iyefVdMYDosDzbOoQr\
       YNwVdhB_k6MhifKpKOrzAoQZYKdwg0krKV7ftkq7pQ-9Mc5HowjMmDfLhltEAJHt\
       Vtbzy3nnYI0-J4gAa5iHs26UC9IQEALFk2Gxx88kO3CPu3SvxGK8zD-jlrgvMffV\
       NExgpimqghNzyQhPMSw2AeA8U5_fpF9cbN0UQJx7t6gmE1c7kkepNATRecEeesdr\
       vKklyxuRazI4GL7qlKHUykktTBwQQfhNo_VMVArGSU_gjM-VaWIEJxefMJnQFsgq\
       Q0ALvBAsx0HCK1OcUkIuWaafccK2yKv6Vvf9wytulxiXknDkhMV7gTWYKcuHWDYA\
       JqezqBlWV6yvGGWkGqWquq7HwyPY-uATVbu8mdKz_H2sgmYdQ\",\
     \"priv\": \"TK5a5VLDLOMcxsYNS49vGjawNMMl0Bbm846PPVwPAKMvawmQFwwVBD-Ot\
       hN-LrGWW6f-d2jz_RlIcnSPhckg5A\"\
    }";

    let jwe = "\
    {\
     \"protected\": \"eyJhbGciOiJIUEtFLTEzLUtFIiwia2lkIjoiT0pvN00zRWozc2hh\
       Rnc0VmRvell4dHFvR1hzTUE5VERrd3k0UHZuMEJDbyIsImVuYyI6IkEyNTZHQ00i\
       LCJlayI6IjA2dmlReUFxSHZ0WE14R2lFMmw4NzByOEktYXRLOU42ZUVhcG8xajBM\
       X2dGNEp3MUF2Mjk4SkpVY2VHemh0RHMtSHhia01LS0Nsb1JHUU1rWEN3N3VYMGR4\
       emR2U3A3U3VYU3dDcmdYUEFXSWdKMVUwbVhTMFAtNG5XVjMyT29xRDlMOEFvdUc0\
       ZV90bzYwNV9RcEtiSjc5NkhSekhQeTBTODRjVmk4WVNWMWpCbGtlbnZSUXNEWHEw\
       UUxYRG9xd0ZNN1lmRjJZLThqQUJRQ0UzQ2J0T0JYdi1SZ3dSN1l1ZjB1VjFzZHpv\
       S2luM0VQTmoyMXZPcm1iUS1RSDc2YzVwR3NRaUlpQWRCUkpud1JhRFJJOE5kYW0z\
       MEFNMWVQemZ6UkVJR2dvdjhBSldaNUFWb0RpcTFSYmR5OE9PQm1fRm9ZNjJzTmZa\
       cWNIWmlnS3czcS1EeExLTmFpaEV1MEYwbDJrQ01BckJ1WDFycjF3dHA5dC1DQW5m\
       ZHhlazZlWWNoazFWOFM2RjlEMWFpUEJXeGhoTzZxRWxjMnZNYnk5eXRyTGl4d0t3\
       NVBVaWYxU1dqZEh1dlhnZy1MZDlyWDIxckhWc2NJSWRMMWI5anJxSEpjeENaN29W\
       amFiV0JpeDZDRVEzZkU5RzJTRGFTNG1uemxHQUphM0tmY01iQnU5Sm1QOWJDTjFQ\
       UUd5b21iWUNLWDZqSWstXy1lOVF1YnFicVNYVVVkNlMxU3ZrZDdWUmNZdHVmb1Mx\
       aWdINm5ET2UzZHlvYnNYLTJNTHVndlhYYThxT091UzR6eGFaMVA2LWMyalg4aG1k\
       M3FXSGpOc2YtTDk2eVFvd2gtY201ZFZ6MHhhLXpBQy16cUYxOXRGOGQ5dmdVQlpN\
       UC0tUzU4OUhpQVlLNG5MZk1CemxvSTRCR3pDN01hUElKSmp6dWJZWG1MQWhFYm0y\
       dzdtNTQ2dXNtaUQ2NTFPUUcyVkFMM3pjQ0hBQW1RLWpYalAxZUJKZGhCMnFFZjdF\
       bkhCRzMxY01fNHF1Rmt3TXNILTVnXy1rQzJuWmdOSW5HNlBHdXlTMVp4X2VyaUJX\
       VUlNOXV0TURtWG9UOGN1RUxiMnVBODhCM1RGN1BCeDVick9ZQWlIUnI5LWI0dHFm\
       UXJ1UTlvcnNHaWFDNDdOazBid2F0Q292YXl3UXhDR1hieVU3QUE4RUJhSm5UNVNT\
       V01PV1JBMDRLWU1PTFluX0MzazRUUm1ib0dpR2tjX3lfN1pKdGxjTnUxVG1xblJy\
       SVRjQWtQUDZNZlJxa1pOTGlUMWVQSElaSlp2VWV6ZkdMb1cteUFKQmptUkhvRGEz\
       SktqQmFSSVQ2V3dFSW9LbDBTZC1Gd3VBNlBnV2lsaV9yRWwwbHRVdWlmOF9heDJ4\
       RG0zRnpCc19sZFh0d0c5MTZsMHVwWFYxUkdwMlZmTlc2ak82WjRRM3VVbU82eGtn\
       Uy1VVklwbnFMdFlpek1lNWdCb2Zhb2tMV203bVotaG5VdXpwNGhndy02RWp3TlRH\
       WXp2dExseXBRVmZBM1pnZnRsVFVRYVhISDRsOFVHWFYyMTYwdUs0Vnk2bUc2WEIz\
       bTJLekYzczI3cHY4Mll5dF9qdFZxdmNfcDYxd2RpUkd2a0Y0RV8td2w3eUZaNXpq\
       Zk1BRjgta1FhZ1pTLUhWbGtTLW0xUjY3THFkRjlRcnNmSXVudThFSC12YW5zUlhx\
       UmhUTjByXzRGWGZoLTE5Y1ZjNHFnem1IVzMyNHNfZUxWa2dRSHVleUczeUlyUU9L\
       TkdwbFBjWWJFVmpuS3pvMUc0WGRlQVlWWjc3YzUyTGdBbTBlZnkycFZMRVBTd042\
       TnpXYTktY0R3bHJDZEd1dndzN2t0dnpUejk1czZDRTAtNEg5MHY5bERiNGFDREhv\
       VTJiNGVoVGl1QmpSNXB5V3JGMGRicUYyTVFMaXFqWHhmOWNzWnduU0U4Nl9TdXNh\
       X09TUlZpRXc2VzVOd2RoeWV4UnhKN1lMazVoalNLanVyNzVVUm5XQ0VpUjFiNERh\
       SXJ2ejFHd0xES3Flc0lWR19ZUEtLY0NtdGQ5VEJPNVhFWFg4TEFwNFh3aU9aT3RZ\
       UElXQW9iTHNVVDhZUDdUOHZ3MlJCYjlyeFhkZzg4U1pGYTlKaHN5b0pmRllXT24z\
       c1BEWFRCbnJsbFZhQ2tGVDhScW9hb2lDS09VUWM3czhfS1ppcmxGZkNyZlNLTVhh\
       VFk1c056RmxXT0hyWmlMMjlYZHJrZHl0WVc3ZExLWHZKUnNtMnJfMFB6OEZpc09k\
       bXZ3LUhOalFKM0dRZUY5QkNIaUY0UVdpa3hsSjMyU1BjQVZRRFp3NUEyQlE5SzU1\
       M1p5Yi1xeUNlUUlqZVNMcWlXQnFhNXRyNU82cGlwQWlZWU5GMHRIaVlCVHNkbDlv\
       dmJtdnZSRTd2S0VkMU9XUkstV2VvNFhHOVpJN0w3bml3TUk1eG5CYlJzM1NSUXlZ\
       VGNwbUdjS2dqa1pmNERhMzltRkxISy1DbmwwYzRpZjFwRm5IT05CZEE0NHJzR0Rp\
       N0UyRUZSSVcyOUJvZDJnRDJWeDJrTDhjQWh0UF9ObnFNWHhTeVZkSERwaHRiXy1Y\
       ZEsxSkY4LWJ2eUJsTkxVMDNENktZNHRtVVBmT2U5QkF0bWx6STVPZndRRjNUWC16\
       MjNfZ2pzcjI3WWRKeE1lUWFlQThNVEZadW80Nnd0ZFhVelJ2ME0yV25yaUN2bTlB\
       OFM0UG0walZyalV1cVJ0SjRLNHhMbk1GUTNkSWdIbEFqdyJ9\",\
     \"aad\": \"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\
     \"iv\": \"4kbBObrz8_rXvess\",\
     \"encrypted_key\": \"P0RlHe_TVfzgUj-hqTTlUXJgMpX8IJ6VY9sM_IWoAj9D7mEV\
       C6Hrha2xnIeUOp71\",\
     \"ciphertext\": \"rp61DElcDQKgF_QsxMP2YsdsXLUdFiBVV-FcfEg7rf5Dgny1s5Y\
       nTDs7d9Y_TPwWXEIhIUmPrsSlSd2VJPEmzW76oY663xchZ4VfXyQGHV3wmBWAIpN\
       m1rm0cIUgFJMUIkGsgGiFCs2mLhzQKpASFzzA7Iwu9jxnryhw01dMc9xbOYJ_fNr\
       MWQI5aepqyQKQcfCkSU8f_FSvp9NQypbd1jOf773NFk-vurwu9mg-I0P0UnIWcRW\
       gQpE6aXzdxZ3f8VzxxTBjpPw_HertfqyW0F-YfR3nHXwqnrItH1oY3NZWT8rPLuj\
       EqG4U5RBUY6fbNUiPc5FQCNNseTRUCWZNLFoLKQdHL4rd1IVK3MXMXuD0\",\
    \"tag\": \"857uXyIeZ-VhuBmOFb6Y3g\"\
    }";

    let decryption_jwk = josekit::jwk::Jwk::from_bytes(jtk).unwrap();
    let decryption_raw = URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("priv").unwrap().as_str().unwrap()).unwrap();

    println! ( "PrivateKey={:02X?}", decryption_raw);
    let encryption_raw = URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("pub").unwrap().as_str().unwrap()).unwrap();
    
    //let (decapsulation_key, encapsulation_key) = ml_kem::MlKem1024::from_seed(&[0x34u8; 64].into() );
      
    let decryptor = HPKE13MlKem1024Aes256::decryptor_from_bytes(decryption_raw.as_slice().try_into().unwrap());
    let encryptor = HPKE13MlKem1024Aes256::try_encryptor_from_bytes(encryption_raw.as_slice().try_into().unwrap()).unwrap();

    let decrypter = JweHpkeDecrypter::<HPKE13MlKem1024Aes256>::decrypter_from_key(decryptor);
    let encrypter = JweHpkeEncrypter::<HPKE13MlKem1024Aes256>::encrypter_from_key(encryptor);

    let (buffer, header) = josekit::jwe::deserialize_json(jwe, &decrypter).unwrap();

    println! ( "inner={:02X?}", String::from_utf8(buffer.clone()));
    println! ( "header={:02X?}", header);

    assert_eq! ( buffer, "You can trust us to stick with you through thick and thin–to the bitter end. And you can trust us to keep any secret of yours–closer than you keep it yourself. But you cannot trust us to let you face trouble alone, and go off without a word. We are your friends, Frodo.".as_bytes());

    let mut header_set = JweHeaderSet::new();
    header_set.set_content_encryption("A256GCM", true);

    let jwe_context = JweContext::new();
    let re_encrypted = jwe_context.serialize_flattened_json(&buffer, Some(&header_set), None, None, &encrypter).unwrap();

    println! ( "inner={:02X?}", re_encrypted);

    // Decrypt
    let (re_decrypted, header) = josekit::jwe::deserialize_json(&re_encrypted, &decrypter).unwrap();

    println! ( "re-decrypted={:02X?}", String::from_utf8(re_decrypted.clone()));
    println! ( "header={:02X?}", header);


    // let key : JwkHPKE = serde_json::from_str(jtk).unwrap();
    // let jwe: Jwe = serde_json::from_str(jwe).unwrap();
    
    // let protected_header: ProtectedHeader = serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(&jwe.protected).unwrap()).unwrap();

    // println! ( "protected={:?}", String::from_utf8(BASE64_URL_SAFE_NO_PAD.decode(&jwe.protected).unwrap()));

    // assert_eq!(protected_header.alg.unwrap(), "HPKE-13-KE");
    // assert_eq!(protected_header.kid.unwrap(), key.kid);
    // let content_encryption_alg = protected_header.enc.unwrap();
    // assert_eq!(content_encryption_alg, "A256GCM");

    // let iv = jwe.iv; //&BASE64_URL_SAFE_NO_PAD.decode(payload_json["iv"].as_str().unwrap()).unwrap();
    // let tag = jwe.tag; //&BASE64_URL_SAFE_NO_PAD.decode(payload_json["tag"].as_str().unwrap()).unwrap();
    // let mut buffer = jwe.ciphertext.clone(); //BASE64_URL_SAFE_NO_PAD.decode(payload_json["ciphertext"].as_str().unwrap()).unwrap().clone();

    // let encapsulated_key = &protected_header.ek.unwrap();
    // let encrypted_key = &jwe.encrypted_key.unwrap(); //protected_header.alg; //&BASE64_URL_SAFE_NO_PAD.decode(payload_json["recipients"][0]["header"]["ek"].as_str().unwrap()).unwrap();
    // let recipient_extra_info = b"";

    // let aad = [jwe.protected.as_bytes(), b".", jwe.aad.unwrap().as_bytes()].concat();
    // let recipient_structure = [ b"JOSE-HPKE rcpt".as_slice(), b"\xFF", content_encryption_alg.as_bytes() , b"\xFF", recipient_extra_info].concat();
    
    // //let decapsulator = hpke::hpke_types::draft_ietf_jose_hpke_encrypt::HPKE7P256Aes256::decryptor_from_slice(&key.d).unwrap();
    // let decapsulator = HPKE13MlKem1024Aes256::decryptor_from_slice(&key.priv2).unwrap();
    // let cek = decapsulator.single_shot_open(GenericArray::from_slice(&encapsulated_key), &recipient_structure, Payload{msg: &encrypted_key, aad: &[] }, None).unwrap();

    // let decryptor = Aes256Gcm::new(&Array::try_from(cek.as_slice()).unwrap());
    // decryptor.decrypt_inout_detached(&iv.unwrap().as_slice().try_into().unwrap(), 
    //     &aad, InOutBuf::from(buffer.as_mut_slice()), 
    //     &tag.unwrap().as_slice().try_into().unwrap()).unwrap();

    
}





// https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/00
#[test]
fn test_hpke_13_key_block ()
{
    let jtk = "\
    {\
     \"kty\": \"AKP\",\
     \"alg\": \"HPKE-13-KE\",\
     \"kid\": \"OJo7M3Ej3shaFw4VdozYxtqoGXsMA9TDkwy4Pvn0BCo\",\
     \"pub\": \"h3uSp1uJz_gkIKvKFSE-v6IM7SQ3hRZpDpxr-3Wym8lDvzRM6yUrOOzPQK\
       FtUcU8FwxhUmVlMneNi7MenyAW_AyZtkaCAhaZhWRUGnUWcCNZkFO8K7yNU5qX0K\
       zDE5IlybiUH5GpXWrLx5fNqFU7BpzCe3K6X5JHdLG-ScfOVfgs4Eaoaym4W8oGLx\
       pSrBqZ_wYhsSiGCdguTIWfu4otmFMyaKIY46uzRTR2dvrEH1eZDhUc_lsULUSGS-\
       IuwEyBI5VNHgJj0YRuxEgU92WtFLlaRigckszNR6qrn3QgQZdC_Pk74qWPJlpbMI\
       hs-ytHTqZhi7RluIUeDMljOSNMNMw7nhe6lco61sSDirK4feYFqCcjMioL3yipPJ\
       kWWlV31MM9izaXGSUhroNdAkwMCDaUgPWN_8de7ZpNTIcnc3k5IcUg1qe0P2mYbw\
       wJkPDK5iKVscqdJhMA5wUK6bO6VbslDJIhfIp3a4tes1FFiDQtrTBtz7vJAMM8JK\
       BEy8nISMfKM9ZRu3F__UvDFmskvdl-YMdZ5SxCt4B4HnZbd6t_MzWGXZoFqOuaPE\
       ILzhcenNGkUxldIwfIM9UKVeGuYBNrONyef_BuCpjGLCU0RwVrAJExLjogO_ukK2\
       ipHMuA_eAB_YNEaQgarKQb-ZpojrUZt8XMSFM2dATITGHOIrkkBQFmIwHQfCR92f\
       wmz1YzRGUhHXRfjQGF23g5u_IEI_wPComPAQE3h-hajAA9bVxikYcmgQyUb_EXXz\
       RdJeVYC1jFWaMiR6RwX6SsP-fBiIIxk7dUhAY0XXlJgZok2PUxLuIqroV0X4A2VZ\
       MZQmoaFAu35CigSeo3kXKW1UkU6KGKYQOA05CnsVJ7JmJ2hiJhXfFP4Zi77xSQF7\
       SoxQsi5PqzuglA2kg2MRkq0fC2HxGWoVOe7yWBTEAvlvEHvbgo3lup8MUCsppEja\
       QgJbJFOilbpiV7bKJH_SCkDfE9LqUULeOykXV8tpaRteewTdZQzJiVLVkLpvQlVJ\
       QqGoKbC8cXD9UkPAJBD7ASEvvBYSqlSMIycHunJZdkzduGvJO-O9iVlmtgisS5wp\
       x82re6IzgT1bsniBECY4l-AFs37tuDhJZQp8kOulR4icCcemyEzMciILI0MiEB_4\
       skaXmFY_m6ify1PLs_ECRZXbWmYRZO6TpiBlUDgLSiwgVSVUIbyAxL7LOiVZQ8_5\
       q_xIeIsyUqYkcecGSdUsec7MJInYQlPJKT7WslMAAX3zl9o4ubt3aBXTe8pSV5uz\
       dNVFSL8rKed1lWw5BkT5qiJSYy0EvDemY7MUeRgpwntyDFHRSD9-Es1OfB84tq2Y\
       peHBR2g1GnbaEmflKb-3u20eB9SQhrHok7kwl_OSCEm6ELjfsI1rmxXbxl_ak-AE\
       MZ_hu75Myrc-ADNfYWexmRJZFWtCY1VJHBGjKVb8eY9upzw2PI1bNx1CAIkTQtYO\
       Cbi3nK3EFSgdVudZMARbIgPRcX1CCunFgEfTgRm_lxEcq6Qkca59JcfWTAF4SOdB\
       oi8jQn-yoTX8uZrLqqH2gCHUuTZ8A4nBULgSB8Z7sbdNB_lOdyn_yrFpACAEAl7a\
       J6MWhb-tPCJ8BSh7Qw1ypCWzVXhVScReg9ttkL0sMGYyyRI5B2dgepYJhVMLwsQA\
       IgdpfCGSEiTWSs2TpLpVi0znww9QPISQIa2pWN8Ht5PSW-iyefVdMYDosDzbOoQr\
       YNwVdhB_k6MhifKpKOrzAoQZYKdwg0krKV7ftkq7pQ-9Mc5HowjMmDfLhltEAJHt\
       Vtbzy3nnYI0-J4gAa5iHs26UC9IQEALFk2Gxx88kO3CPu3SvxGK8zD-jlrgvMffV\
       NExgpimqghNzyQhPMSw2AeA8U5_fpF9cbN0UQJx7t6gmE1c7kkepNATRecEeesdr\
       vKklyxuRazI4GL7qlKHUykktTBwQQfhNo_VMVArGSU_gjM-VaWIEJxefMJnQFsgq\
       Q0ALvBAsx0HCK1OcUkIuWaafccK2yKv6Vvf9wytulxiXknDkhMV7gTWYKcuHWDYA\
       JqezqBlWV6yvGGWkGqWquq7HwyPY-uATVbu8mdKz_H2sgmYdQ\",\
     \"priv\": \"TK5a5VLDLOMcxsYNS49vGjawNMMl0Bbm846PPVwPAKMvawmQFwwVBD-Ot\
       hN-LrGWW6f-d2jz_RlIcnSPhckg5A\"\
    }";

    let decryption_jwk = Jwk::from_bytes(jtk).unwrap();
    let decryption_raw = URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("priv").unwrap().as_str().unwrap()).unwrap();
    let encryption_raw = URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("pub").unwrap().as_str().unwrap()).unwrap();
    
    //let (decapsulation_key, encapsulation_key) = ml_kem::MlKem1024::from_seed(&[0x34u8; 64].into() );
      
    let decryptor = HPKE13MlKem1024Aes256::decryptor_from_bytes(decryption_raw.as_slice().try_into().unwrap());
    let encryptor = HPKE13MlKem1024Aes256::try_encryptor_from_bytes(encryption_raw.as_slice().try_into().unwrap()).unwrap();
    let decrypter = JweHpkeDecrypter::<HPKE13MlKem1024Aes256>::decrypter_from_key(decryptor);
    let encrypter = JweHpkeEncrypter::<HPKE13MlKem1024Aes256>::encrypter_from_key(encryptor);

    let mut encryption_jwk = josekit::jwk::Jwk::new("AKP" );
    encryption_jwk.set_algorithm("HPKE-13-KE");
    encryption_jwk.set_key_id(calc_key_akp("HPKE-13-KE", &encryption_raw));
    encryption_jwk.set_parameter("pub", Some(Value::String(URL_SAFE_NO_PAD.encode(&encryption_raw)))).unwrap();

    println!("encryption_jwk={}", encryption_jwk.to_string());
    println!("decryption_key={:02X?}", decryption_raw);

    let signing_key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[0x12;32].into());
    let verifying_key = signing_key.verifying_key();
    let signer = JwsAkpSigner::signer_from_key(signing_key, "ML-DSA-87");
    let verifier = JwsAkpVerifier::verifier_from_key(verifying_key.clone(), "ML-DSA-87");

     let mut symmetric_key_block =  KeyBlockFields::new();
     symmetric_key_block
        //.set_version( KeyBlockVersion('D'))
        .set_secret (&hex!("11223344556677889900AABBCCDDEEFFFFEEDDCCBBAA00998877665544332211"))
        //.set_usage ( KeyUsage::from("S0"))
        .set_usage ( KeyUsage("K4")) // Key Block Protection Key for ISO 20038 
        .set_algorithm (  KeyAlgorithm::AES )
        .set_keyversion("00")
        .set_mode (  KeyMode::B_ENCRYPT_WRAP_DECRYPT_UNWRAP)
        .set_exportability( KeyExportability::N_NON_EXPORTABLE);

    let mut key_block_factory =  KeyBlockDAes256::new(&[0u8;32].try_into().unwrap());
    
    // let mut header = JweHeader::new();
    // header.set_content_encryption("ISO20038-A256");
    let mut header_set = JweHeaderSet::new();
    header_set.set_content_encryption("ISO20038-A256", true);
    header_set.set_algorithm(encryption_jwk.algorithm().unwrap(),true);
    header_set.set_key_id(encryption_jwk.key_id().unwrap(), true);
    header_set.set_critical(&vec!("exp"));
    let expiration : SystemTime = chrono::DateTime::parse_from_rfc3339("2027-03-30T12:00:00Z").unwrap().into();
    println! ( "Set expiry to 2027-03-30T12:00:00Z");
    header_set.set_claim("exp", Some(Value::Number(serde_json::Number::from(expiration.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()))), true).unwrap();

    //header_set.set_key_id(encryption_jwk.key_id().unwrap(), true);
    //header_set.set_content_encryption("A256GCM", true);

    let mut jwe_context = JweContext::new();
    jwe_context.add_content_encryption(Box::new(Iso20038ContentEncryption::new()));

    let payload = key_block_factory.assemble(&mut symmetric_key_block);
    //let mut inner = jwe_context.serialize_flattened_json(&payload, None, Some(&header), None, &encrypter).unwrap();
    let mut inner = jwe_context.serialize_flattened_json(&payload, Some(&header_set), None, None, &encrypter).unwrap();

    let mut inner2 = json::parse(&inner).unwrap();
    inner2.remove("iv");
    inner2.remove("tag");
    inner = inner2.to_string();
    
    println! ( "inner={:02X?}", inner2);


    let mut verification_jwk = Jwk::new("AKP");
    verification_jwk.set_key_use("sig");
    verification_jwk.set_key_id(calc_key_akp("ML-DSA-87", &KeyExport::to_bytes(&verifying_key)));
    verification_jwk.set_parameter("pub", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&KeyExport::to_bytes(&verifying_key))))).unwrap();
    
    
    // Sign
    
    let outer = josekit::jws::serialize_flattened_json(inner.as_bytes(), &JwsHeaderSet::new(), &signer).unwrap();
    

    println! ( "outer={}", outer);
    // Verify signature and unwrap

    let (inner3, signature_header) = josekit::jws::deserialize_json(outer, &verifier).unwrap();
    assert_eq!( signature_header.to_string(), r#"{"alg":"ML-DSA-87","kid":"eEUzIeRw1EGLRCldqt6GDj2j7PbpEna-aJtBwvw3O1Y"}"#);
    assert_eq! ( inner3, inner.as_bytes() );

    
    // Decrypt
    jwe_context.add_acceptable_critical("exp");
    let (buffer, header) = jwe_context.deserialize_json(&inner2.to_string(), &decrypter).unwrap();

    println! ( "re-decrypted={:02X?}", buffer.clone());
    println! ( "header={:02X?}", header);

    let expiration_retrieved = header.claim("exp").unwrap().as_u64().unwrap();
    assert_eq! ( expiration_retrieved, chrono::DateTime::parse_from_rfc3339("2027-03-30T12:00:00Z").unwrap().timestamp() as u64);
    assert_eq! ( header.critical(), Some(vec!("exp")));
    
    let keyblock4 = key_block_factory.disassemble(&buffer).unwrap();

    assert_eq! ( keyblock4.get_secret(), symmetric_key_block.get_secret());
    assert_eq! ( keyblock4, symmetric_key_block);
   
}




// https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/00
#[test]
fn test_hpke_10_key_block ()
{
    // Seed/private key as used in sample from https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/01/
    let seed = hex!("b920cf667c309cba 49d7c9700061e3ef 97be7c6a215bbcce 5a1006fbb0c62e2b");
    
    let (encryptor, decryptor) = HPKE10MlKem768P384Aes256::derive_pair_from_seed(&seed).unwrap();

    let mut jwk_encryption_key = josekit::jwk::Jwk::new("AKP" );
    jwk_encryption_key.set_algorithm("HPKE-10-KE");
    jwk_encryption_key.set_key_id(calc_key_akp("HPKE-10-KE", &encryptor.get_encapsulator().to_bytes()));
    jwk_encryption_key.set_parameter("pub", Some(Value::String(URL_SAFE_NO_PAD.encode(&encryptor.get_encapsulator().to_bytes())))).unwrap();

    println! ( "encryption_jwk={}", jwk_encryption_key);
     
    let jwe_decryptor = JweHpkeDecrypter::<HPKE10MlKem768P384Aes256>::decrypter_from_key(decryptor);
    let jwe_encryptor = JweHpkeEncrypter::<HPKE10MlKem768P384Aes256>::encrypter_from_key(encryptor);

    //let signing_key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[0x0;32].into());
    


    
    let mut symmetric_key_block =  KeyBlockFields::new();
    symmetric_key_block
    //.set_version( KeyBlockVersion('D'))
        .set_secret (&hex!("11223344556677889900AABBCCDDEEFFFFEEDDCCBBAA00998877665544332211"))
        //.set_usage ( KeyUsage::from("S0"))
        .set_usage ( KeyUsage("K4")) // Key Block Protection Key for ISO 20038 
        .set_algorithm (  KeyAlgorithm::AES )
        .set_keyversion("00")
        .set_mode (  KeyMode::B_ENCRYPT_WRAP_DECRYPT_UNWRAP)
        .set_exportability( KeyExportability::N_NON_EXPORTABLE);

    let mut key_block_factory =  KeyBlockDAes256::new(&[0u8;32].try_into().unwrap());
    
    // let mut header = JweHeader::new();
    // header.set_content_encryption("ISO20038-A256");
    let mut header_set = JweHeaderSet::new();
    header_set.set_content_encryption("ISO20038-A256", true);
    header_set.set_algorithm(jwk_encryption_key.algorithm().unwrap(),true);
    header_set.set_key_id(jwk_encryption_key.key_id().unwrap(), true);
    header_set.set_critical(&vec!("exp"));
    let expiration : SystemTime = chrono::DateTime::parse_from_rfc3339("2027-01-30T12:00:00Z").unwrap().into();
    println! ( "Set expiry to 2027-01-30T12:00:00Z");
    header_set.set_claim("exp", Some(Value::Number(serde_json::Number::from(expiration.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()))), true).unwrap();
   
    //header_set.set_content_encryption("A256GCM", true);

    let mut jwe_context = JweContext::new();
    jwe_context.add_content_encryption(Box::new(Iso20038ContentEncryption::new()));

    let payload = key_block_factory.assemble(&mut symmetric_key_block);
    //let mut inner = jwe_context.serialize_flattened_json(&payload, None, Some(&header), None, &encrypter).unwrap();
    let mut inner = jwe_context.serialize_flattened_json(&payload, Some(&header_set), None, None, &jwe_encryptor).unwrap();

    let mut inner2 = json::parse(&inner).unwrap();
    inner2.remove("iv");
    inner2.remove("tag");
    inner = inner2.to_string();
    
    println! ( "inner={:02X?}", inner2);
    
    // Sign, using the key from draft-ietf-jose-pq-compsite-sigs, https://github.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs/blob/main/examples/jose/examples/ML-DSA-87-ES384.jose.json
    let signing_bytes = URL_SAFE_NO_PAD.decode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwPgIBAQQwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABoAcGBSuBBAAi").unwrap();
    let signing_key = mldsa87_p384::SigningKey::new_from_slice(&signing_bytes).unwrap();
    let verifying_key = signing_key.verifying_key();
    let jws_signer = JwsAkpSigner::<mldsa87_p384::SigningKey,mldsa87_p384::Signature>::signer_from_key(signing_key, "ML-DSA-87-ES384");
    let jws_verifier = JwsAkpVerifier::verifier_from_key(verifying_key.clone(), "ML-DSA-87-ES384");

    let mut verification_jwk = Jwk::new("AKP");
    verification_jwk.set_algorithm("ML-DSA-87-ES384");
    let verification_key_bytes = composite_signatures::ToBytes::to_bytes(&verifying_key);
    verification_jwk.set_key_id(calc_key_akp("ML-DSA-87-ES384", verification_key_bytes.as_ref()));
    verification_jwk.set_parameter("pub", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&verification_key_bytes)))).unwrap();
    
    println! ( "verification_jwk={}", verification_jwk);
    let outer = josekit::jws::serialize_flattened_json(inner.as_bytes(), &JwsHeaderSet::new(), &jws_signer).unwrap();

    println! ( "outer={}", outer);
    // Verify signature and unwrap

    let (inner3, signature_header) = josekit::jws::deserialize_json(outer, &jws_verifier).unwrap();
    assert_eq!( signature_header.to_string(), r#"{"alg":"ML-DSA-87-ES384","kid":"yH7Hzh-v4jQOca8n6vLtFOG31o0pT2MDZD5FtvQ7Reg"}"#);
    assert_eq! ( inner3, inner.as_bytes() );
    
    // Decrypt
    jwe_context.add_acceptable_critical("exp");
    let (buffer, header) = jwe_context.deserialize_json(&inner2.to_string(), &jwe_decryptor).unwrap();

    println! ( "re-decrypted={:02X?}", buffer.clone());
    println! ( "header={:02X?}", header);

    let expiration_retrieved = header.claim("exp").unwrap().as_u64().unwrap();
    assert_eq! ( expiration_retrieved, chrono::DateTime::parse_from_rfc3339("2027-01-30T12:00:00Z").unwrap().timestamp() as u64);
    assert_eq! ( header.critical(), Some(vec!("exp")));
    
    let keyblock4 = key_block_factory.disassemble(&buffer).unwrap();

    assert_eq! ( keyblock4.get_secret(), symmetric_key_block.get_secret());
    assert_eq! ( keyblock4, symmetric_key_block);
   
}









// https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-pq-pqt/00
#[test]
fn test_draft_ietf_jose_hpke_hpke_10_mlkem1024_p384 ()
{
    let jtk = "\
    {\
     \"kty\": \"AKP\",\
     \"alg\": \"HPKE-10-KE\",\
     \"kid\": \"UVzPOxx3jthVCg56hBO353HIP_hObFaFrI-pf3maRr4\",\
     \"pub\": \"9ALOt9bAhXcL6nyuwPy-cqzMgPbADhIWe-g3IFA6fFUeidZ_SDun5zbISB\
       E1i5YKT9STKCBYVlCUZlAo8lnMtbc73bNy3DNkQvii6TptYNmPTXmwauN5qsUFM5\
       ouqjFtwBhQTFkVR1i5YuOynqhC4fp5Z3lcEesDFRQxhwGJlNgxiNGWkNKkeWBVEL\
       xU4yUPHUt366Z5_8eFxGxpRALKxrfNamuU5zeokAxmLAsVKZkwfIISxQV6EgQ0JC\
       gApfRXp1gaHWk_5hBrD6WKlwagDFWO9npfrhFtHHNCm5U_FdTNheampphf0LJpdO\
       LL2BGZWtqYn7xDuegxEJCBiWoBoEl4wpMcz4kqIDchWzTAvaCLtXvB0FOYlKqGY_\
       MosDMIfYRpfkxlTdKDxMxWC_YZdTQCW9aGZqu-gqw5RCmwkzUUxKrMW8lVWbRXHs\
       Ga1WQmMTJlTLGGRnBP54YwisvJp3tRvzy3y-JXDadAxeK5u9UJIMZLvgmAs9cC3x\
       t79YahZbo8FzIRCQIpUJsh7uC7VaG7f4KzgDZSEIaIqMRKY7uTUvasmiZbtoBMU_\
       GPrwZ0XmFNi3R5bua0ieBu0RWducQaqrlQAPYVfRkuFHkPsMmcFToVmQtq4YlhE3\
       hsSpdVIVs-PEGeKcciBDtJEIkJzxt2tsDPfagb7DlQQmqMsTg5d9K-2FYFUny6n3\
       sXL3wdffoM2kG_XLwmpPERyxOi2uq_rYYazOHBWPxCdPg-bBkWy4uLOqp81vSHx0\
       R-JpavAMEfs0dzLAFYo7a8BEpUcmNo4cciVsoOV7lUkqNskhXCtSeoSKw8zDxCo0\
       ye1cMGNuogZnKNCPhGUSo9igeAcGqkHofMS3B4SJcnHYMMD0QJ7eDE_Hh0cMsT54\
       aueuuJ8PauLHuT4mokG1s2exZP3uaXG1BmPMtpARyCJTNax2Qd1OVqqxukummV33\
       Ja8pdC2zULU_XATzZjBdiQZ6e3R3vLQgtH5vpvnzBHvbRHAbKJdQS_szVihbeUxg\
       EdGSwtcgHNQMMamedO3qmHYsRqc9lPo-W34_CUhyDHq6K8n0kgcxFBI-RmM_iE8R\
       IyfrulMyNPXdnJ1dJociljcSUyjpZIRgE5BCeS7sGp1ZJ6c8w7JhiSDEWTl2OUb9\
       GsbXNLo6PMrIBWkgl_A5EpMipqwgLQPHTCTmIJF0usHcYnMtECT7U1dPQVKgSvNu\
       saXldU5miARrvOn0osBnk_uzPBayCi8DU7chRXMnoMSQlhOmeNIwS6d9RM64HI0o\
       AcwAAFkYyV-pMvqRuz4Ax-EWlHubrGDvbMWTwMNpZOhzNhwDIslaggOoqHqZMego\
       zO4qkjcueLDPBBZTamjdeShbkQfvcSRix_fdphv6sdnXyN7Umr9kxA_3dLS4m0AF\
       uPBACn_Sohc-gLwRSHLueo3vut9VUbltNXTyQSHBzC_TgYVtCBPLKWlSvGhNw5eX\
       iARYI659l2ObeD-8JQFjwN1fEcesBjfXWJKOhJoYbC2dUO6fLKolxt72UU5ZWcdw\
       Yjq9W1WEO8z6C1s_QqaDOrKCtuLRCO03lcXLIkKHkwAaspTVw3nhB8_6kn1heCfj\
       afA1lds2dx-4zBechsq2E7l6GnobhnhUp0-HQXuGeTSiO4aamm0tou3-inXpNzuX\
       sR6CYPG2q1RYAlgWoLJAMijgTMRNxtvGSPg1d52qxDXBQIpJOTScQf3fONnHBb5G\
       ZHTmiQ-BW9zyhPM5KUEoZ07nx_beEhzrtMX8VZOJe5swcdalMC8MejzOYvLhh7jd\
       FYkeIbbgkxMBMZEkHHtfijFgC0T7qCLTkQAtXA6wKZLgjHwxsWDjsTDuuXglDFxx\
       hv_dJNUXLD6XQe4vkDxnEI3xFBzVmoZ6VsRmwKdZVo3WylBShYO1h8YBaT8iARj8\
       x6NekIPsaFFbs_KOhLR_ttA7ETiGCrn_U_E4UFjCqyGcZPEFvPc7YNcyMi60ujwI\
       h1pWQEIDG8I5qsZwMPRXY1MXY_ipyOVmE2sxUbhWGDrHgxl7Rm0swGBmY8JdBH_d\
       Z7IqQUmpfcFmsztkfIoV36-la8UmqjSN56xacvlWK6Wwj7RTcE5jkstUY_rBwX1k\
       BU8IITnA8irT2vsR028wS2lsVFIVcmlGloIbCU6Oazzm3MujqBobbHMKqXnv9Op4\
       37pCNlilyNtAXS_6ZEcLdUIe3wTTxAd5idwaPiZKy9o3KyjiWZ\",\
     \"priv\": \"uSDPZnwwnLpJ18lwAGHj75e-fGohW7zOWhAG-7DGLis\"\
    }";

    let jwe = "\
    {\
     \"protected\": \"eyJhbGciOiJIUEtFLTEwLUtFIiwia2lkIjoiVVZ6UE94eDNqdGhW\
       Q2c1NmhCTzM1M0hJUF9oT2JGYUZySS1wZjNtYVJyNCIsImVuYyI6IkEyNTZHQ00i\
       LCJlayI6Inp3aHhKWTNHNmlqSW82TDJCMk55b3lpT0JVY1FlVVE0bTYtZlFVTHR2\
       eGFHVDh5T0k2SWFsNUlaa2pxSnZIVlZ4NEgzY0cydXhxRFZ4dXVOQlotTjBuWW9P\
       SnotQnJjTnh0dnRUMHlldXo0dE44QmlIVm05R2dFNGtGR2JGTk1FeUNfbm1vbDZv\
       Y0xmY2NWMXJCUGxvQV8yZE1BVFpJNWJlWlFpTjlKTmw2UWktSmdZbHlHTHlFX0Nt\
       ZnhXWXhVRjBTVzlhS3NmaEpVUlJRVDVlb1FiMURNTm9sZi1EQlBlMkh2cWZxS25J\
       alU2T1JBb2ZSbThEdEJFOEFaTmZwRUJWTUZYTU9JcWFYVnV3OHdCWkhXVkRKQk5V\
       OU1NSUtlUFBqRW1UT3F3QVFCZmp1eC1ES1dYc0J4S2xmREFyYUV4UUtVUWI1LWVH\
       Sjk5RTRJLVFGd1dRSDdWYVFRRWgwQ1lXNkU4b3JFeXpzQXc0ZlIza2wzbGJyVmc0\
       Z1R1NnNpX2lnaXZYV05EOUNXU3BXNy1FSzE2amlQQUtlaEQ1c2w2eUt5RnZLc3R3\
       cUZVcWVidlBPb3EyTDRaWGxnX2VGcTdnYjluSkV5eUFvT0NPSEVJRmViQlVFOHg0\
       ODJLWXJuMTlsQlEwWGtEdmhXRjBIV1BYdFpWN05fZVBFX0J5dk5zMlpqY21uaHNJ\
       Sm5ESUZHbHkxeGlZcVVvX1RPbkhzdjhXQzc1QmhZbmRGYkZsa2lKOGVZU21QU2hk\
       NkR5aGhzdnc0amR6MzN0TWUxdmlVUnI2VVB3TjFueUQ2OE9hWkl0OW5NQ2dERVJX\
       aUZENmN2eWRZU0tUdVBqaXR0ODFWX1JsYnItXzB6M0h4Z2F4dUNxWWhwR05GOEto\
       RENPUUdVc01OcURUQzdqeGZYejRiWUZxS2ZldGxrTWdsUVRtaEpmaGdSUHpUNC15\
       dzMxR3RWb3ZaRENGQmZ1N0dkRVVsM01zcVdCckI5aG9GdEpfdkI3V0liZ3lVblBh\
       S1JqZ09SeFhkLTNmQzF1bC1fS3RaWS04aDJRYmtsMlBibWc2NEtjNktQN0FRcVo4\
       UHA4U1BTY1AyR1dWVUJjY2NZUHJ3ejJWVzhLSXRBRFhhb0ltSkZJN05OX2xzM3V1\
       RnA5SnhkcjBpQmJhV1RrbjNUa2lLanNxVmVBd3ViMktqZWRhcGNYT1BkNzhCeGVX\
       dFJxcHVPVUJHU1hyVEVjYkJLdUxaS0ROOWtPV3RZRVJ4VThlZzU4QWJqWkN3UE82\
       aDJNN1VDNlRhMTlWQXdLcXZNQ3ZFNXhyNTl6bmlzY3I5cmhfUzRFU0RtZVlSd0U3\
       ODVUNmRnVTdWSV8wdGg0NjJETDhxVVQtNWs0dlloVW9xbDZRUkg2SWdLNGtKb2FK\
       LUFoTEpkclFiRnczaU1KcUF3b0ZRbzF5MHduelVOUk9nU3hrSVJsd2ZaZnM5aDg3\
       aTVWRzhkQW1Yam50ZnZMbXU2WWd0Q3FsdlpQOWFpQ09jbHlPMnp0MlpZdmhqdVJu\
       T24wb0ZTVF9YNEdfZFlQSl9nbURLWFJlLXhDb19peV82eERVYmhfVExHc3EwNkpI\
       OHFBU3p6UWZRX1VONEVLN3FreEQ0S0lqaGQxQXZlX0NDNGtUWTF2UE9MR1NMX3Ns\
       YU9EdVBGbjM1d3pwU1Q3LUF1blRBdGZwbFBTNl84bXpjUGtudmZ1VUg5b1BMTVp0\
       RVk5UFlSNVBDdmh4ejF2WlVPaHAzdjFIX3B6N1gxTFQ3UWw4OHU2OEhOOF9VYUdi\
       MHpna2ViNGVOSW9ZZFdDdEFncDl4SUVwemJDSTU5UzZzTnN6UkZWQnVOOENLZm9j\
       eDM3dE83Z2Rzd25fMkFyQUpsTTN1TTZXM2hVTHFKSFl1TmRCa0cxTXphVjktZThu\
       MUduUk5rVGFycEIzeUIyd24zdi1ScDdmSzBBczJfSmFWdDFReFkwTTlDWWZsbV9B\
       YVlyRnBXMzcxb2pGTFlhZ2pLdXR5YzhyWENReElfWDBnVUgzSVBFc016ZGcwSm5z\
       Y08zN2dQLUVWc1kwYlU3bnVSanZWdE43Z0NtN2JYNTlnQ2FzZ0pRaTdBNU9DaDA1\
       N2gtSnZMVjllaGJnX1Fxb3h5VFJIQURGaGpXQ3o3aGt2Nk9tTE9TWVRjUFFwRUJB\
       cE10NkpLSVpYNktFRkhCTEI4RTZsSjRyYU9VQTlLRDU3akxpQmdZNGlXall5clg5\
       QkZhNFFteXJsZV9uaFh4aG9qZ3EwbVVGb0VKVURFQlZYSGFUTnhBQ3c1T2lJUmpu\
       MVItdThqakppVm9rYnhEa3pxdTBqVzFsX29xUW9WdVVRN2QzNWU4TndfcWppQzdM\
       NDBfUUdDTGJUMlRxdWJzR1VMNF84bDYxeUVHdFFVWEpzTnpNUVpwblI1V0xmMGhX\
       UjhjeXdiM1poZExQeHVjVEZXYzhZWG9zRHp0MEM3UUs1MjcyX2l6djdwb2pkWWdS\
       Y3k2MlNTS0RqYXBwTG9NbFlMWjVqS0g1bXlETlI5a1hiTktIWDcyajlYQURGTVhi\
       RV8wZko1bkljbTJ0VHlLT3FxSmdvR1ZqUnZlTE1YNUZQdVRST19iQVUybFlWdXhB\
       ZXUtM0tuVzJ3dTROUHRIbjNPWHUtM0NMbFZQSjczR0s3aXRmXzlhTjVzdmduVnFO\
       d20yX2lXc1NndlJldThiY1JHRms4NU0zRGJHVXdlN0ozYXFYQ3Q3aV9KdVdRU0Ji\
       WE1ieTRSSFFTbVpxSFBqV1ZERWQxaTBHWjJZV0EzaWlYY0U2a3FTUGRmWE5BVF9S\
       UEpocFRjUTJrbWFrOTV4NVMtMVdvSjJXQ0NWdWEyODVnNFZaQ0x2Wmd1QjNESzJR\
       UGVQRGRkdHoxOVVaVGdvWmpZdjA0V0hwTXhLN0lyZ3llS1IwV01FbjdjWDBiQ0Q4\
       OTJjeE5FZXRhYmJNZFlYQ2tEcyJ9\",\
     \"aad\": \"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\
     \"iv\": \"QhIHZiO-gUr7ZkJU\",\
     \"ciphertext\": \"9ct3eSqXU0voatHvMht3bpOxfTEsFNcxgPHqJykMbQYsRzdgD5w\
       N4KpdUZ8OzxwI65OB6ifP3ekDEwqOybu8W8jlPlW-5O_Rpn7anpoYDKDw_Na6_gE\
       IsdJi89L_9N_3gh8v4dM8n4feY_jVmuWf2JLNrLuIaghtginwHzVeSctFF_anTP6\
       toPOAql9Nm2v4UYJlNoi56oN4jZKYSZoQq8l4Bhiw2I7IlU33_bhUOu7U8AcaEJ3\
       bemHgGY9grjv9E7zVk6VSsWx2kdmCMHc7uPHoT0akt-pzUBmbmJXq86z5BrWdfwP\
       i-Z1IZ_h86rShfB3hF8FKjCQrpQCCiAO3gWO6UBa_Uyse4ma0K5uqBQol\",\
    \"tag\": \"H9VOy57gURPVe2hxW6pq0Q\",\
    \"encrypted_key\": \"FF9SOzjoJxyoocqLxl7zsPeX7982LMT7kDpWdliwzPAQh4sW\
       KE_8VGvncRwTGS41\"\
    }";


    let decryption_jwk = josekit::jwk::Jwk::from_bytes(jtk).unwrap();
    let decryption_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("priv").unwrap().as_str().unwrap()).unwrap();

    let encryption_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(decryption_jwk.parameter("pub").unwrap().as_str().unwrap()).unwrap();

        
    
    //let (decapsulation_key, encapsulation_key) = ml_kem::MlKem1024::from_seed(&[0x34u8; 64].into() );
      
    let d = HybridKemMlKem1024P384Sha3_256::from_bytes_decap(&decryption_raw.as_slice().try_into().unwrap());

    let decryptor = HPKE10MlKem768P384Aes256::decryptor_from_bytes(&decryption_raw.as_slice().try_into().unwrap());
    let encryptor = HPKE10MlKem768P384Aes256::try_encryptor_from_bytes(encryption_raw.as_slice().try_into().unwrap()).unwrap();

    let decrypter = JweHpkeDecrypter::<HPKE10MlKem768P384Aes256>::decrypter_from_key(decryptor);
    let encrypter = JweHpkeEncrypter::<HPKE10MlKem768P384Aes256>::encrypter_from_key(encryptor);

    let (buffer, header) = josekit::jwe::deserialize_json(jwe, &decrypter).unwrap();

    println! ( "inner={:02X?}", String::from_utf8(buffer.clone()));
    println! ( "header={:02X?}", header);

    assert_eq! ( buffer, "You can trust us to stick with you through thick and thin–to the bitter end. And you can trust us to keep any secret of yours–closer than you keep it yourself. But you cannot trust us to let you face trouble alone, and go off without a word. We are your friends, Frodo.".as_bytes());

    let mut header_set = JweHeaderSet::new();
    header_set.set_content_encryption("A256GCM", true);

    let jwe_context = JweContext::new();
    let re_encrypted = jwe_context.serialize_flattened_json(&buffer, Some(&header_set), None, None, &encrypter).unwrap();

    println! ( "inner={:02X?}", re_encrypted);

    // Decrypt
    let (re_decrypted, header) = josekit::jwe::deserialize_json(&re_encrypted, &decrypter).unwrap();

    println! ( "re-decrypted={:02X?}", String::from_utf8(re_decrypted.clone()));
    println! ( "header={:02X?}", header);


    // let key : JwkHPKE = serde_json::from_str(jtk).unwrap();
    // let jwe: Jwe = serde_json::from_str(jwe).unwrap();
    
    // let protected_header: ProtectedHeader = serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(&jwe.protected).unwrap()).unwrap();

    // println! ( "protected={:?}", String::from_utf8(BASE64_URL_SAFE_NO_PAD.decode(&jwe.protected).unwrap()));

    // assert_eq!(protected_header.alg.unwrap(), "HPKE-13-KE");
    // assert_eq!(protected_header.kid.unwrap(), key.kid);
    // let content_encryption_alg = protected_header.enc.unwrap();
    // assert_eq!(content_encryption_alg, "A256GCM");

    // let iv = jwe.iv; //&BASE64_URL_SAFE_NO_PAD.decode(payload_json["iv"].as_str().unwrap()).unwrap();
    // let tag = jwe.tag; //&BASE64_URL_SAFE_NO_PAD.decode(payload_json["tag"].as_str().unwrap()).unwrap();
    // let mut buffer = jwe.ciphertext.clone(); //BASE64_URL_SAFE_NO_PAD.decode(payload_json["ciphertext"].as_str().unwrap()).unwrap().clone();

    // let encapsulated_key = &protected_header.ek.unwrap();
    // let encrypted_key = &jwe.encrypted_key.unwrap(); //protected_header.alg; //&BASE64_URL_SAFE_NO_PAD.decode(payload_json["recipients"][0]["header"]["ek"].as_str().unwrap()).unwrap();
    // let recipient_extra_info = b"";

    // let aad = [jwe.protected.as_bytes(), b".", jwe.aad.unwrap().as_bytes()].concat();
    // let recipient_structure = [ b"JOSE-HPKE rcpt".as_slice(), b"\xFF", content_encryption_alg.as_bytes() , b"\xFF", recipient_extra_info].concat();
    
    // //let decapsulator = hpke::hpke_types::draft_ietf_jose_hpke_encrypt::HPKE7P256Aes256::decryptor_from_slice(&key.d).unwrap();
    // let decapsulator = HPKE13MlKem1024Aes256::decryptor_from_slice(&key.priv2).unwrap();
    // let cek = decapsulator.single_shot_open(GenericArray::from_slice(&encapsulated_key), &recipient_structure, Payload{msg: &encrypted_key, aad: &[] }, None).unwrap();

    // let decryptor = Aes256Gcm::new(&Array::try_from(cek.as_slice()).unwrap());
    // decryptor.decrypt_inout_detached(&iv.unwrap().as_slice().try_into().unwrap(), 
    //     &aad, InOutBuf::from(buffer.as_mut_slice()), 
    //     &tag.unwrap().as_slice().try_into().unwrap()).unwrap();

    
}