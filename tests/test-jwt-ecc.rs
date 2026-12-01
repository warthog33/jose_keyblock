use std::time::{SystemTime};

use aead::{KeyInit};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hex_literal::hex;
use josekit::{Value};
use josekit::jwe::{ECDH_ES, JweAlgorithm, JweContext, JweHeaderSet};
use josekit::jwk::{Jwk};
use josekit::jws::{JwsHeaderSet, alg::ecdsa::EcdsaJwsAlgorithm};
use json::object;
use asymmetric_keyblock::jwe::{EcdhEncrypter, Iso20038ContentEncryption};
use keyblock::{KeyAlgorithm, KeyBlockDAes256, KeyBlockFields, KeyExportability, KeyMode, KeyUsage};
use sha2::{Digest};

const RFC_7517_C_1_PLAINTEXT_RSA_PRIVATE_KEY: &str = r#"{
    "kty":"RSA",
    "kid":"juliet@capulet.lit",
    "use":"enc",
    "n":"t6Q8PWSi1dkJj9hTP8hNYFlvadM7DflW9mWepOJhJ66w7nyoK1gPNqFMSQRy
         O125Gp-TEkodhWr0iujjHVx7BcV0llS4w5ACGgPrcAd6ZcSR0-Iqom-QFcNP
         8Sjg086MwoqQU_LYywlAGZ21WSdS_PERyGFiNnj3QQlO8Yns5jCtLCRwLHL0
         Pb1fEv45AuRIuUfVcPySBWYnDyGxvjYGDSM-AqWS9zIQ2ZilgT-GqUmipg0X
         OC0Cc20rgLe2ymLHjpHciCKVAbY5-L32-lSeZO-Os6U15_aXrk9Gw8cPUaX1
         _I8sLGuSiVdt3C_Fn2PZ3Z8i744FPFGGcG1qs2Wz-Q",
    "e":"AQAB",
    "d":"GRtbIQmhOZtyszfgKdg4u_N-R_mZGU_9k7JQ_jn1DnfTuMdSNprTeaSTyWfS
         NkuaAwnOEbIQVy1IQbWVV25NY3ybc_IhUJtfri7bAXYEReWaCl3hdlPKXy9U
         vqPYGR0kIXTQRqns-dVJ7jahlI7LyckrpTmrM8dWBo4_PMaenNnPiQgO0xnu
         ToxutRZJfJvG4Ox4ka3GORQd9CsCZ2vsUDmsXOfUENOyMqADC6p1M3h33tsu
         rY15k9qMSpG9OX_IJAXmxzAh_tWiZOwk2K4yxH9tS3Lq1yX8C1EWmeRDkK2a
         hecG85-oLKQt5VEpWHKmjOi_gJSdSgqcN96X52esAQ",
    "p":"2rnSOV4hKSN8sS4CgcQHFbs08XboFDqKum3sc4h3GRxrTmQdl1ZK9uw-PIHf
         QP0FkxXVrx-WE-ZEbrqivH_2iCLUS7wAl6XvARt1KkIaUxPPSYB9yk31s0Q8
         UK96E3_OrADAYtAJs-M3JxCLfNgqh56HDnETTQhH3rCT5T3yJws",
    "q":"1u_RiFDP7LBYh3N4GXLT9OpSKYP0uQZyiaZwBtOCBNJgQxaj10RWjsZu0c6I
         edis4S7B_coSKB0Kj9PaPaBzg-IySRvvcQuPamQu66riMhjVtG6TlV8CLCYK
         rYl52ziqK0E_ym2QnkwsUX7eYTB7LbAHRK9GqocDE5B0f808I4s",
    "dp":"KkMTWqBUefVwZ2_Dbj1pPQqyHSHjj90L5x_MOzqYAJMcLMZtbUtwKqvVDq3
         tbEo3ZIcohbDtt6SbfmWzggabpQxNxuBpoOOf_a_HgMXK_lhqigI4y_kqS1w
         Y52IwjUn5rgRrJ-yYo1h41KR-vz2pYhEAeYrhttWtxVqLCRViD6c",
    "dq":"AvfS0-gRxvn0bwJoMSnFxYcK1WnuEjQFluMGfwGitQBWtfZ1Er7t1xDkbN9
         GQTB9yqpDoYaN06H7CFtrkxhJIBQaj6nkF5KKS3TQtQ5qCzkOkmxIe3KRbBy
         mXxkb5qwUpX5ELD5xFc6FeiafWYY63TmmEAu_lRFCOJ3xDea-ots",
    "qi":"lSQi-w9CpyUReMErP1RsBLk7wNtOvs5EQpPqmuMvqW57NBUczScEoPwmUqq
         abu9V0-Py4dQ57_bapoKRu1R90bvuFnU63SHWEFglZQvJDMeAvmj4sm-Fp0o
         Yu_neotgQ0hzbI5gry7ajdYy9-2lNx_76aBZoOUu9HCJ-UsfSOI8"
   }"#;

   const RFC_7517_C_1_OCTETS: [u8;1654] = [123, 34, 107, 116, 121, 34, 58, 34, 82, 83, 65, 34, 44, 34, 107,
   105, 100, 34, 58, 34, 106, 117, 108, 105, 101, 116, 64, 99, 97, 112,
   117, 108, 101, 116, 46, 108, 105, 116, 34, 44, 34, 117, 115, 101, 34,
   58, 34, 101, 110, 99, 34, 44, 34, 110, 34, 58, 34, 116, 54, 81, 56,
   80, 87, 83, 105, 49, 100, 107, 74, 106, 57, 104, 84, 80, 56, 104, 78,
   89, 70, 108, 118, 97, 100, 77, 55, 68, 102, 108, 87, 57, 109, 87,
   101, 112, 79, 74, 104, 74, 54, 54, 119, 55, 110, 121, 111, 75, 49,
   103, 80, 78, 113, 70, 77, 83, 81, 82, 121, 79, 49, 50, 53, 71, 112,
   45, 84, 69, 107, 111, 100, 104, 87, 114, 48, 105, 117, 106, 106, 72,
   86, 120, 55, 66, 99, 86, 48, 108, 108, 83, 52, 119, 53, 65, 67, 71,
   103, 80, 114, 99, 65, 100, 54, 90, 99, 83, 82, 48, 45, 73, 113, 111,
   109, 45, 81, 70, 99, 78, 80, 56, 83, 106, 103, 48, 56, 54, 77, 119,
   111, 113, 81, 85, 95, 76, 89, 121, 119, 108, 65, 71, 90, 50, 49, 87,
   83, 100, 83, 95, 80, 69, 82, 121, 71, 70, 105, 78, 110, 106, 51, 81,
   81, 108, 79, 56, 89, 110, 115, 53, 106, 67, 116, 76, 67, 82, 119, 76,
   72, 76, 48, 80, 98, 49, 102, 69, 118, 52, 53, 65, 117, 82, 73, 117,
   85, 102, 86, 99, 80, 121, 83, 66, 87, 89, 110, 68, 121, 71, 120, 118,
   106, 89, 71, 68, 83, 77, 45, 65, 113, 87, 83, 57, 122, 73, 81, 50,
   90, 105, 108, 103, 84, 45, 71, 113, 85, 109, 105, 112, 103, 48, 88,
   79, 67, 48, 67, 99, 50, 48, 114, 103, 76, 101, 50, 121, 109, 76, 72,
   106, 112, 72, 99, 105, 67, 75, 86, 65, 98, 89, 53, 45, 76, 51, 50,
   45, 108, 83, 101, 90, 79, 45, 79, 115, 54, 85, 49, 53, 95, 97, 88,
   114, 107, 57, 71, 119, 56, 99, 80, 85, 97, 88, 49, 95, 73, 56, 115,
   76, 71, 117, 83, 105, 86, 100, 116, 51, 67, 95, 70, 110, 50, 80, 90,
   51, 90, 56, 105, 55, 52, 52, 70, 80, 70, 71, 71, 99, 71, 49, 113,
   115, 50, 87, 122, 45, 81, 34, 44, 34, 101, 34, 58, 34, 65, 81, 65,
   66, 34, 44, 34, 100, 34, 58, 34, 71, 82, 116, 98, 73, 81, 109, 104,
   79, 90, 116, 121, 115, 122, 102, 103, 75, 100, 103, 52, 117, 95, 78,
   45, 82, 95, 109, 90, 71, 85, 95, 57, 107, 55, 74, 81, 95, 106, 110,
   49, 68, 110, 102, 84, 117, 77, 100, 83, 78, 112, 114, 84, 101, 97,
   83, 84, 121, 87, 102, 83, 78, 107, 117, 97, 65, 119, 110, 79, 69, 98,
   73, 81, 86, 121, 49, 73, 81, 98, 87, 86, 86, 50, 53, 78, 89, 51, 121,
   98, 99, 95, 73, 104, 85, 74, 116, 102, 114, 105, 55, 98, 65, 88, 89,
   69, 82, 101, 87, 97, 67, 108, 51, 104, 100, 108, 80, 75, 88, 121, 57,
   85, 118, 113, 80, 89, 71, 82, 48, 107, 73, 88, 84, 81, 82, 113, 110,
   115, 45, 100, 86, 74, 55, 106, 97, 104, 108, 73, 55, 76, 121, 99,
   107, 114, 112, 84, 109, 114, 77, 56, 100, 87, 66, 111, 52, 95, 80,
   77, 97, 101, 110, 78, 110, 80, 105, 81, 103, 79, 48, 120, 110, 117,
   84, 111, 120, 117, 116, 82, 90, 74, 102, 74, 118, 71, 52, 79, 120,
   52, 107, 97, 51, 71, 79, 82, 81, 100, 57, 67, 115, 67, 90, 50, 118,
   115, 85, 68, 109, 115, 88, 79, 102, 85, 69, 78, 79, 121, 77, 113, 65,
   68, 67, 54, 112, 49, 77, 51, 104, 51, 51, 116, 115, 117, 114, 89, 49,
   53, 107, 57, 113, 77, 83, 112, 71, 57, 79, 88, 95, 73, 74, 65, 88,
   109, 120, 122, 65, 104, 95, 116, 87, 105, 90, 79, 119, 107, 50, 75,
   52, 121, 120, 72, 57, 116, 83, 51, 76, 113, 49, 121, 88, 56, 67, 49,
   69, 87, 109, 101, 82, 68, 107, 75, 50, 97, 104, 101, 99, 71, 56, 53,
   45, 111, 76, 75, 81, 116, 53, 86, 69, 112, 87, 72, 75, 109, 106, 79,
   105, 95, 103, 74, 83, 100, 83, 103, 113, 99, 78, 57, 54, 88, 53, 50,
   101, 115, 65, 81, 34, 44, 34, 112, 34, 58, 34, 50, 114, 110, 83, 79,
   86, 52, 104, 75, 83, 78, 56, 115, 83, 52, 67, 103, 99, 81, 72, 70,
   98, 115, 48, 56, 88, 98, 111, 70, 68, 113, 75, 117, 109, 51, 115, 99,
   52, 104, 51, 71, 82, 120, 114, 84, 109, 81, 100, 108, 49, 90, 75, 57,
   117, 119, 45, 80, 73, 72, 102, 81, 80, 48, 70, 107, 120, 88, 86, 114,
   120, 45, 87, 69, 45, 90, 69, 98, 114, 113, 105, 118, 72, 95, 50, 105,
   67, 76, 85, 83, 55, 119, 65, 108, 54, 88, 118, 65, 82, 116, 49, 75,
   107, 73, 97, 85, 120, 80, 80, 83, 89, 66, 57, 121, 107, 51, 49, 115,
   48, 81, 56, 85, 75, 57, 54, 69, 51, 95, 79, 114, 65, 68, 65, 89, 116,
   65, 74, 115, 45, 77, 51, 74, 120, 67, 76, 102, 78, 103, 113, 104, 53,
   54, 72, 68, 110, 69, 84, 84, 81, 104, 72, 51, 114, 67, 84, 53, 84,
   51, 121, 74, 119, 115, 34, 44, 34, 113, 34, 58, 34, 49, 117, 95, 82,
   105, 70, 68, 80, 55, 76, 66, 89, 104, 51, 78, 52, 71, 88, 76, 84, 57,
   79, 112, 83, 75, 89, 80, 48, 117, 81, 90, 121, 105, 97, 90, 119, 66,
   116, 79, 67, 66, 78, 74, 103, 81, 120, 97, 106, 49, 48, 82, 87, 106,
   115, 90, 117, 48, 99, 54, 73, 101, 100, 105, 115, 52, 83, 55, 66, 95,
   99, 111, 83, 75, 66, 48, 75, 106, 57, 80, 97, 80, 97, 66, 122, 103,
   45, 73, 121, 83, 82, 118, 118, 99, 81, 117, 80, 97, 109, 81, 117, 54,
   54, 114, 105, 77, 104, 106, 86, 116, 71, 54, 84, 108, 86, 56, 67, 76,
   67, 89, 75, 114, 89, 108, 53, 50, 122, 105, 113, 75, 48, 69, 95, 121,
   109, 50, 81, 110, 107, 119, 115, 85, 88, 55, 101, 89, 84, 66, 55, 76,
   98, 65, 72, 82, 75, 57, 71, 113, 111, 99, 68, 69, 53, 66, 48, 102,
   56, 48, 56, 73, 52, 115, 34, 44, 34, 100, 112, 34, 58, 34, 75, 107,
   77, 84, 87, 113, 66, 85, 101, 102, 86, 119, 90, 50, 95, 68, 98, 106,
   49, 112, 80, 81, 113, 121, 72, 83, 72, 106, 106, 57, 48, 76, 53, 120,
   95, 77, 79, 122, 113, 89, 65, 74, 77, 99, 76, 77, 90, 116, 98, 85,
   116, 119, 75, 113, 118, 86, 68, 113, 51, 116, 98, 69, 111, 51, 90,
   73, 99, 111, 104, 98, 68, 116, 116, 54, 83, 98, 102, 109, 87, 122,
   103, 103, 97, 98, 112, 81, 120, 78, 120, 117, 66, 112, 111, 79, 79,
   102, 95, 97, 95, 72, 103, 77, 88, 75, 95, 108, 104, 113, 105, 103,
   73, 52, 121, 95, 107, 113, 83, 49, 119, 89, 53, 50, 73, 119, 106, 85,
   110, 53, 114, 103, 82, 114, 74, 45, 121, 89, 111, 49, 104, 52, 49,
   75, 82, 45, 118, 122, 50, 112, 89, 104, 69, 65, 101, 89, 114, 104,
   116, 116, 87, 116, 120, 86, 113, 76, 67, 82, 86, 105, 68, 54, 99, 34,
   44, 34, 100, 113, 34, 58, 34, 65, 118, 102, 83, 48, 45, 103, 82, 120,
   118, 110, 48, 98, 119, 74, 111, 77, 83, 110, 70, 120, 89, 99, 75, 49,
   87, 110, 117, 69, 106, 81, 70, 108, 117, 77, 71, 102, 119, 71, 105,
   116, 81, 66, 87, 116, 102, 90, 49, 69, 114, 55, 116, 49, 120, 68,
   107, 98, 78, 57, 71, 81, 84, 66, 57, 121, 113, 112, 68, 111, 89, 97,
   78, 48, 54, 72, 55, 67, 70, 116, 114, 107, 120, 104, 74, 73, 66, 81,
   97, 106, 54, 110, 107, 70, 53, 75, 75, 83, 51, 84, 81, 116, 81, 53,
   113, 67, 122, 107, 79, 107, 109, 120, 73, 101, 51, 75, 82, 98, 66,
   121, 109, 88, 120, 107, 98, 53, 113, 119, 85, 112, 88, 53, 69, 76,
   68, 53, 120, 70, 99, 54, 70, 101, 105, 97, 102, 87, 89, 89, 54, 51,
   84, 109, 109, 69, 65, 117, 95, 108, 82, 70, 67, 79, 74, 51, 120, 68,
   101, 97, 45, 111, 116, 115, 34, 44, 34, 113, 105, 34, 58, 34, 108,
   83, 81, 105, 45, 119, 57, 67, 112, 121, 85, 82, 101, 77, 69, 114, 80,
   49, 82, 115, 66, 76, 107, 55, 119, 78, 116, 79, 118, 115, 53, 69, 81,
   112, 80, 113, 109, 117, 77, 118, 113, 87, 53, 55, 78, 66, 85, 99,
   122, 83, 99, 69, 111, 80, 119, 109, 85, 113, 113, 97, 98, 117, 57,
   86, 48, 45, 80, 121, 52, 100, 81, 53, 55, 95, 98, 97, 112, 111, 75,
   82, 117, 49, 82, 57, 48, 98, 118, 117, 70, 110, 85, 54, 51, 83, 72,
   87, 69, 70, 103, 108, 90, 81, 118, 74, 68, 77, 101, 65, 118, 109,
   106, 52, 115, 109, 45, 70, 112, 48, 111, 89, 117, 95, 110, 101, 111,
   116, 103, 81, 48, 104, 122, 98, 73, 53, 103, 114, 121, 55, 97, 106,
   100, 89, 121, 57, 45, 50, 108, 78, 120, 95, 55, 54, 97, 66, 90, 111,
   79, 85, 117, 57, 72, 67, 74, 45, 85, 115, 102, 83, 79, 73, 56, 34,
   125];

const RFC_7517_C_2_JOSE_HEADER: &str = r#"{
    "alg":"PBES2-HS256+A128KW",
    "p2s":"2WCTcJZ1Rvd_CJuJripQ1w",
    "p2c":4096,
    "enc":"A128CBC-HS256",
    "cty":"jwk+json"
}"#;


const RFC_7517_C_2_JOSE_HEADER_ENCODED: &str = "\
    eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJwMnMiOiIyV0NUY0paMVJ2ZF9DSn\
    VKcmlwUTF3IiwicDJjIjo0MDk2LCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiY3R5Ijoi\
    andrK2pzb24ifQ";

const RFC_7517_C_3_CEK: [u8;32] = [111, 27, 25, 52, 66, 29, 20, 78, 92, 176, 56, 240, 65, 208, 82, 112,
161, 131, 36, 55, 202, 236, 185, 172, 129, 23, 153, 194, 195, 48,
253, 182];

const RFC_7517_C_4_PASSPHRASE: &str = "Thus from my lips, by yours, my sin is purged.";

const RFC_7517_C_4_SALT: [u8;35] = [80, 66, 69, 83, 50, 45, 72, 83, 50, 53, 54, 43, 65, 49, 50, 56, 75,
87, 0, 217, 96, 147, 112, 150, 117, 70, 247, 127, 8, 155, 137, 174,
42, 80, 215];

const RFC_7517_C_4_KEK: [u8;16] = [110, 171, 169, 92, 129, 92, 109, 117, 233, 242, 116, 233, 170, 14, 24, 75];

const RFC_7517_C_5_ENCRYPTED_CEK: [u8;40]= [78, 186, 151, 59, 11, 141, 81, 240, 213, 245, 83, 211, 53, 188, 134,
188, 66, 125, 36, 200, 222, 124, 5, 103, 249, 52, 117, 184, 140, 81,
246, 158, 161, 177, 20, 33, 245, 57, 59, 4];

const RFC_7517_C_5_ENCRYPTED_CEK_ENCODED: &str = "TrqXOwuNUfDV9VPTNbyGvEJ9JMjefAVn-TR1uIxR9p6hsRQh9Tk7BA";

const RFC_7517_C_6_IV: [u8;16] = [97, 239, 99, 214, 171, 54, 216, 57, 145, 72, 7, 93, 34, 31, 149, 156];
const RFC_7517_C_6_IV_ENCODED: &str = "Ye9j1qs22DmRSAddIh-VnA";

const RFC_7517_C_7_ADDITIONAL_AUTHENTICATED_DATA: [u8;109] = [123, 34, 97, 108, 103, 34, 58, 34, 80, 66, 69, 83, 50, 45, 72, 83,
50, 53, 54, 43, 65, 49, 50, 56, 75, 87, 34, 44, 34, 112, 50, 115, 34,
58, 34, 50, 87, 67, 84, 99, 74, 90, 49, 82, 118, 100, 95, 67, 74,
117, 74, 114, 105, 112, 81, 49, 119, 34, 44, 34, 112, 50, 99, 34, 58,
52, 48, 57, 54, 44, 34, 101, 110, 99, 34, 58, 34, 65, 49, 50, 56, 67,
66, 67, 45, 72, 83, 50, 53, 54, 34, 44, 34, 99, 116, 121, 34, 58, 34,
106, 119, 107, 43, 106, 115, 111, 110, 34, 125];

const RFC_7517_C_8_ENCRYPTED_CONTENT: [u8;1664] = [3, 8, 65, 242, 92, 107, 148, 168, 197, 159, 77, 139, 25, 97, 42,
131, 110, 199, 225, 56, 61, 127, 38, 64, 108, 91, 247, 167, 150, 98,
112, 122, 99, 235, 132, 50, 28, 46, 56, 170, 169, 89, 220, 145, 38,
157, 148, 224, 66, 140, 8, 169, 146, 117, 222, 54, 242, 28, 31, 11,
129, 227, 226, 169, 66, 117, 133, 254, 140, 216, 115, 203, 131, 60,
60, 47, 233, 132, 121, 13, 35, 188, 53, 19, 172, 77, 59, 54, 211,
158, 172, 25, 60, 111, 0, 80, 201, 158, 160, 210, 68, 55, 12, 67,
136, 130, 87, 216, 197, 95, 62, 20, 155, 205, 5, 140, 27, 168, 221,
65, 114, 78, 157, 254, 46, 206, 182, 52, 135, 87, 239, 3, 34, 186,
126, 220, 151, 17, 33, 237, 57, 96, 172, 183, 58, 45, 248, 103, 241,
142, 136, 7, 53, 16, 173, 181, 7, 93, 92, 252, 1, 53, 212, 242, 8,
255, 11, 239, 181, 24, 148, 136, 111, 24, 161, 244, 23, 106, 69, 157,
215, 243, 189, 240, 166, 169, 249, 72, 38, 201, 99, 223, 173, 229, 9,
222, 82, 79, 157, 176, 248, 85, 239, 121, 163, 1, 31, 48, 98, 206,
61, 249, 104, 216, 201, 227, 105, 48, 194, 193, 10, 36, 160, 159,
241, 166, 84, 54, 188, 211, 243, 242, 40, 46, 45, 193, 193, 160, 169,
101, 201, 1, 73, 47, 105, 142, 88, 28, 42, 132, 26, 61, 58, 63, 142,
243, 77, 26, 179, 153, 166, 46, 203, 208, 49, 55, 229, 34, 178, 4,
109, 180, 204, 204, 115, 1, 103, 193, 5, 91, 215, 214, 195, 1, 110,
208, 53, 144, 36, 105, 12, 54, 25, 129, 101, 15, 183, 150, 250, 147,
115, 227, 58, 250, 5, 128, 232, 63, 15, 14, 19, 141, 124, 253, 142,
137, 189, 135, 26, 44, 240, 27, 88, 132, 105, 127, 6, 71, 37, 41,
124, 187, 165, 140, 34, 200, 123, 80, 228, 24, 231, 176, 132, 171,
138, 145, 152, 116, 224, 50, 141, 51, 147, 91, 186, 7, 246, 106, 217,
148, 244, 227, 244, 45, 220, 121, 165, 224, 148, 181, 17, 181, 128,
197, 101, 237, 11, 169, 229, 149, 199, 78, 56, 15, 14, 190, 91, 216,
222, 247, 213, 74, 40, 8, 96, 20, 168, 119, 96, 26, 24, 52, 37, 82,
127, 57, 176, 147, 118, 59, 7, 224, 33, 117, 72, 155, 29, 82, 26,
215, 189, 140, 119, 28, 152, 118, 93, 222, 194, 192, 148, 115, 83,
253, 216, 212, 108, 88, 83, 175, 172, 220, 97, 79, 110, 42, 223, 170,
161, 34, 164, 144, 193, 76, 122, 92, 160, 41, 178, 175, 6, 35, 96,
113, 96, 158, 90, 129, 101, 26, 45, 70, 180, 189, 230, 15, 5, 247,
150, 209, 94, 171, 26, 13, 142, 212, 129, 1, 176, 5, 0, 112, 203,
174, 185, 119, 76, 233, 189, 54, 172, 189, 245, 223, 253, 205, 12,
88, 9, 126, 157, 225, 90, 40, 229, 191, 63, 30, 160, 224, 69, 3, 140,
109, 70, 89, 37, 213, 245, 194, 210, 180, 188, 63, 210, 139, 221, 2,
144, 200, 20, 177, 216, 29, 227, 242, 106, 12, 135, 142, 139, 144,
82, 225, 162, 171, 176, 108, 99, 6, 43, 193, 161, 116, 234, 216, 1,
242, 21, 124, 162, 98, 205, 124, 193, 38, 12, 242, 90, 101, 76, 204,
184, 124, 58, 180, 16, 240, 26, 76, 195, 250, 212, 191, 185, 191, 97,
198, 186, 73, 225, 75, 14, 90, 123, 121, 172, 101, 50, 160, 221, 141,
253, 205, 126, 77, 9, 87, 198, 110, 104, 182, 141, 120, 51, 25, 232,
3, 32, 80, 6, 156, 8, 18, 4, 135, 221, 142, 25, 135, 2, 129, 132,
115, 227, 74, 141, 28, 119, 11, 141, 117, 134, 198, 62, 150, 254, 97,
75, 197, 251, 99, 89, 204, 224, 226, 67, 83, 175, 89, 0, 81, 29, 38,
207, 89, 140, 255, 197, 177, 164, 128, 62, 116, 224, 180, 109, 169,
28, 2, 59, 176, 130, 252, 44, 178, 81, 24, 181, 176, 75, 44, 61, 91,
12, 37, 21, 255, 83, 130, 197, 16, 231, 60, 217, 56, 131, 118, 168,
202, 58, 52, 84, 124, 162, 185, 174, 162, 226, 242, 112, 68, 246,
202, 16, 208, 52, 154, 58, 129, 80, 102, 33, 171, 6, 186, 177, 14,
195, 88, 136, 6, 0, 155, 28, 100, 162, 207, 162, 222, 117, 248, 170,
208, 114, 87, 31, 57, 176, 33, 57, 83, 253, 12, 168, 110, 194, 59,
22, 86, 48, 227, 196, 22, 176, 218, 122, 149, 21, 249, 195, 178, 174,
250, 20, 34, 120, 60, 139, 201, 99, 40, 18, 177, 17, 54, 54, 6, 3,
222, 128, 160, 88, 11, 27, 0, 81, 192, 36, 41, 169, 146, 8, 47, 64,
136, 28, 64, 209, 67, 135, 202, 20, 234, 182, 91, 204, 146, 195, 187,
0, 72, 77, 11, 111, 152, 204, 252, 177, 212, 89, 33, 50, 132, 184,
44, 183, 186, 19, 250, 69, 176, 201, 102, 140, 14, 143, 212, 212,
160, 123, 208, 185, 27, 155, 68, 77, 133, 198, 2, 126, 155, 215, 22,
91, 30, 217, 176, 172, 244, 156, 174, 143, 75, 90, 21, 102, 1, 160,
59, 253, 188, 88, 57, 185, 197, 83, 24, 22, 180, 174, 47, 207, 52, 1,
141, 146, 119, 233, 68, 228, 224, 228, 193, 248, 155, 202, 90, 7,
213, 88, 33, 108, 107, 14, 86, 8, 120, 250, 58, 142, 35, 164, 238,
221, 219, 35, 123, 88, 199, 192, 143, 104, 83, 17, 166, 243, 247, 11,
166, 67, 68, 204, 132, 23, 110, 103, 228, 14, 55, 122, 88, 57, 180,
178, 237, 52, 130, 214, 245, 102, 123, 67, 73, 175, 1, 127, 112, 148,
94, 132, 164, 197, 153, 217, 87, 25, 89, 93, 63, 22, 66, 166, 90,
251, 101, 10, 145, 66, 17, 124, 36, 255, 165, 226, 97, 16, 86, 112,
154, 88, 105, 253, 56, 209, 229, 122, 103, 51, 24, 228, 190, 3, 236,
48, 182, 121, 176, 140, 128, 117, 87, 251, 224, 37, 23, 248, 21, 218,
85, 251, 136, 84, 147, 143, 144, 46, 155, 183, 251, 89, 86, 23, 26,
237, 100, 167, 32, 130, 173, 237, 89, 55, 110, 70, 142, 127, 65, 230,
208, 109, 69, 19, 253, 84, 130, 130, 193, 92, 58, 108, 150, 42, 136,
249, 234, 86, 241, 182, 19, 117, 246, 26, 181, 92, 101, 155, 44, 103,
235, 173, 30, 140, 90, 29, 183, 190, 77, 53, 206, 127, 5, 87, 8, 187,
184, 92, 4, 157, 22, 18, 105, 251, 39, 88, 182, 181, 103, 148, 233,
6, 63, 70, 188, 7, 101, 216, 127, 77, 31, 12, 233, 7, 147, 106, 30,
150, 77, 145, 13, 205, 48, 56, 245, 220, 89, 252, 127, 51, 180, 36,
31, 55, 18, 214, 230, 254, 217, 197, 65, 247, 27, 215, 117, 247, 108,
157, 121, 11, 63, 150, 195, 83, 6, 134, 242, 41, 24, 105, 204, 5, 63,
192, 14, 159, 113, 72, 140, 128, 51, 215, 80, 215, 39, 149, 94, 79,
128, 34, 5, 129, 82, 83, 121, 187, 37, 146, 27, 32, 177, 167, 71, 9,
195, 30, 199, 196, 205, 252, 207, 69, 8, 120, 27, 190, 51, 43, 75,
249, 234, 167, 116, 206, 203, 199, 43, 108, 87, 48, 155, 140, 228,
210, 85, 25, 161, 96, 67, 8, 205, 64, 39, 75, 88, 44, 238, 227, 16,
0, 100, 93, 129, 18, 4, 149, 50, 68, 72, 99, 35, 111, 254, 27, 102,
175, 108, 233, 87, 181, 44, 169, 18, 139, 79, 208, 14, 202, 192, 5,
162, 222, 231, 149, 24, 211, 49, 120, 101, 39, 206, 87, 147, 204,
200, 251, 104, 115, 5, 127, 117, 195, 79, 151, 18, 224, 52, 0, 245,
4, 85, 255, 103, 217, 0, 116, 198, 80, 91, 167, 192, 154, 199, 197,
149, 237, 51, 2, 131, 30, 226, 95, 105, 48, 68, 135, 208, 144, 120,
176, 145, 157, 8, 171, 80, 94, 61, 92, 92, 220, 157, 13, 138, 51, 23,
185, 124, 31, 77, 1, 87, 241, 43, 239, 55, 122, 86, 210, 48, 208,
204, 112, 144, 80, 147, 106, 219, 47, 253, 31, 134, 176, 16, 135,
219, 95, 17, 129, 83, 236, 125, 136, 112, 86, 228, 252, 71, 129, 218,
174, 156, 236, 12, 27, 159, 11, 138, 252, 253, 207, 31, 115, 214,
118, 239, 203, 16, 211, 205, 99, 22, 51, 163, 107, 162, 246, 199, 67,
127, 34, 108, 197, 53, 117, 58, 199, 3, 190, 74, 70, 190, 65, 235,
175, 97, 157, 215, 252, 189, 245, 100, 229, 248, 46, 90, 126, 237, 4,
159, 128, 58, 7, 156, 236, 69, 191, 85, 240, 179, 224, 249, 152, 49,
195, 223, 60, 78, 186, 157, 155, 217, 58, 105, 116, 164, 217, 111,
215, 150, 218, 252, 84, 86, 248, 140, 240, 226, 61, 106, 208, 95, 60,
163, 6, 0, 235, 253, 162, 96, 62, 234, 251, 249, 35, 21, 7, 211, 233,
86, 50, 33, 203, 67, 248, 60, 190, 123, 48, 167, 226, 90, 191, 71,
56, 183, 165, 17, 85, 76, 238, 140, 211, 168, 53, 223, 194, 4, 97,
149, 156, 120, 137, 76, 33, 229, 243, 194, 208, 198, 202, 139, 28,
114, 46, 224, 92, 254, 83, 100, 134, 158, 92, 70, 78, 61, 62, 138,
24, 173, 216, 66, 198, 70, 254, 47, 59, 193, 53, 6, 139, 19, 153,
253, 28, 199, 122, 160, 27, 67, 234, 209, 227, 139, 4, 50, 7, 178,
183, 89, 252, 32, 128, 137, 55, 52, 29, 89, 12, 111, 42, 181, 51,
170, 132, 132, 207, 170, 228, 254, 178, 213, 0, 136, 175, 8];

const RFC_7517_C_8_ENCRYPTED_CONTENT_AUTH_TAG: [u8;16] = [208, 113, 102, 132, 236, 236, 67, 223, 39, 53, 98, 99, 32, 121, 17,
236];

const RFC_7517_C_9_COMPLETE_JWK: &str = "\
        eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJwMnMiOiIyV0NUY0paMVJ2ZF9DSn\
        VKcmlwUTF3IiwicDJjIjo0MDk2LCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiY3R5Ijoi\
        andrK2pzb24ifQ.\
        TrqXOwuNUfDV9VPTNbyGvEJ9JMjefAVn-TR1uIxR9p6hsRQh9Tk7BA.\
        Ye9j1qs22DmRSAddIh-VnA.\
        AwhB8lxrlKjFn02LGWEqg27H4Tg9fyZAbFv3p5ZicHpj64QyHC44qqlZ3JEmnZTgQo\
        wIqZJ13jbyHB8LgePiqUJ1hf6M2HPLgzw8L-mEeQ0jvDUTrE07NtOerBk8bwBQyZ6g\
        0kQ3DEOIglfYxV8-FJvNBYwbqN1Bck6d_i7OtjSHV-8DIrp-3JcRIe05YKy3Oi34Z_\
        GOiAc1EK21B11c_AE11PII_wvvtRiUiG8YofQXakWd1_O98Kap-UgmyWPfreUJ3lJP\
        nbD4Ve95owEfMGLOPflo2MnjaTDCwQokoJ_xplQ2vNPz8iguLcHBoKllyQFJL2mOWB\
        wqhBo9Oj-O800as5mmLsvQMTflIrIEbbTMzHMBZ8EFW9fWwwFu0DWQJGkMNhmBZQ-3\
        lvqTc-M6-gWA6D8PDhONfP2Oib2HGizwG1iEaX8GRyUpfLuljCLIe1DkGOewhKuKkZ\
        h04DKNM5Nbugf2atmU9OP0Ldx5peCUtRG1gMVl7Qup5ZXHTjgPDr5b2N731UooCGAU\
        qHdgGhg0JVJ_ObCTdjsH4CF1SJsdUhrXvYx3HJh2Xd7CwJRzU_3Y1GxYU6-s3GFPbi\
        rfqqEipJDBTHpcoCmyrwYjYHFgnlqBZRotRrS95g8F95bRXqsaDY7UgQGwBQBwy665\
        d0zpvTasvfXf_c0MWAl-neFaKOW_Px6g4EUDjG1GWSXV9cLStLw_0ovdApDIFLHYHe\
        PyagyHjouQUuGiq7BsYwYrwaF06tgB8hV8omLNfMEmDPJaZUzMuHw6tBDwGkzD-tS_\
        ub9hxrpJ4UsOWnt5rGUyoN2N_c1-TQlXxm5oto14MxnoAyBQBpwIEgSH3Y4ZhwKBhH\
        PjSo0cdwuNdYbGPpb-YUvF-2NZzODiQ1OvWQBRHSbPWYz_xbGkgD504LRtqRwCO7CC\
        _CyyURi1sEssPVsMJRX_U4LFEOc82TiDdqjKOjRUfKK5rqLi8nBE9soQ0DSaOoFQZi\
        GrBrqxDsNYiAYAmxxkos-i3nX4qtByVx85sCE5U_0MqG7COxZWMOPEFrDaepUV-cOy\
        rvoUIng8i8ljKBKxETY2BgPegKBYCxsAUcAkKamSCC9AiBxA0UOHyhTqtlvMksO7AE\
        hNC2-YzPyx1FkhMoS4LLe6E_pFsMlmjA6P1NSge9C5G5tETYXGAn6b1xZbHtmwrPSc\
        ro9LWhVmAaA7_bxYObnFUxgWtK4vzzQBjZJ36UTk4OTB-JvKWgfVWCFsaw5WCHj6Oo\
        4jpO7d2yN7WMfAj2hTEabz9wumQ0TMhBduZ-QON3pYObSy7TSC1vVme0NJrwF_cJRe\
        hKTFmdlXGVldPxZCplr7ZQqRQhF8JP-l4mEQVnCaWGn9ONHlemczGOS-A-wwtnmwjI\
        B1V_vgJRf4FdpV-4hUk4-QLpu3-1lWFxrtZKcggq3tWTduRo5_QebQbUUT_VSCgsFc\
        OmyWKoj56lbxthN19hq1XGWbLGfrrR6MWh23vk01zn8FVwi7uFwEnRYSafsnWLa1Z5\
        TpBj9GvAdl2H9NHwzpB5NqHpZNkQ3NMDj13Fn8fzO0JB83Etbm_tnFQfcb13X3bJ15\
        Cz-Ww1MGhvIpGGnMBT_ADp9xSIyAM9dQ1yeVXk-AIgWBUlN5uyWSGyCxp0cJwx7HxM\
        38z0UIeBu-MytL-eqndM7LxytsVzCbjOTSVRmhYEMIzUAnS1gs7uMQAGRdgRIElTJE\
        SGMjb_4bZq9s6Ve1LKkSi0_QDsrABaLe55UY0zF4ZSfOV5PMyPtocwV_dcNPlxLgNA\
        D1BFX_Z9kAdMZQW6fAmsfFle0zAoMe4l9pMESH0JB4sJGdCKtQXj1cXNydDYozF7l8\
        H00BV_Er7zd6VtIw0MxwkFCTatsv_R-GsBCH218RgVPsfYhwVuT8R4HarpzsDBufC4\
        r8_c8fc9Z278sQ081jFjOja6L2x0N_ImzFNXU6xwO-Ska-QeuvYZ3X_L31ZOX4Llp-\
        7QSfgDoHnOxFv1Xws-D5mDHD3zxOup2b2TppdKTZb9eW2vxUVviM8OI9atBfPKMGAO\
        v9omA-6vv5IxUH0-lWMiHLQ_g8vnswp-Jav0c4t6URVUzujNOoNd_CBGGVnHiJTCHl\
        88LQxsqLHHIu4Fz-U2SGnlxGTj0-ihit2ELGRv4vO8E1BosTmf0cx3qgG0Pq0eOLBD\
        IHsrdZ_CCAiTc0HVkMbyq1M6qEhM-q5P6y1QCIrwg.\
        0HFmhOzsQ98nNWJjIHkR7A";


#[test]
fn validate_sample () {
    let whitespaceremoved = RFC_7517_C_1_PLAINTEXT_RSA_PRIVATE_KEY.split_whitespace().collect::<String>();
    assert_eq! ( whitespaceremoved.as_bytes(), RFC_7517_C_1_OCTETS);

    let whitespaceremoved2: String = RFC_7517_C_2_JOSE_HEADER.split_whitespace().collect();
    assert_eq! ( base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&whitespaceremoved2), RFC_7517_C_2_JOSE_HEADER_ENCODED);

    let mut ctx = openssl::cipher_ctx::CipherCtx::new().unwrap();
    ctx.set_flags(openssl::cipher_ctx::CipherCtxFlags::FLAG_WRAP_ALLOW);
    ctx.encrypt_init(Some(openssl::cipher::Cipher::aes_128_wrap()), Some(&RFC_7517_C_4_KEK), None).unwrap();

    //let mut output = [0u8;6400];
    let mut encrypted_cek = Vec::<u8>::new();
    ctx.cipher_update_vec(&RFC_7517_C_3_CEK, &mut encrypted_cek).unwrap();
    ctx.cipher_final_vec(&mut encrypted_cek).unwrap();

    let mut kek = [0u8;16];
    openssl::pkcs5::pbkdf2_hmac(RFC_7517_C_4_PASSPHRASE.as_bytes(), &RFC_7517_C_4_SALT, 4096, openssl::hash::MessageDigest::sha256(), &mut kek).unwrap();

    assert_eq! ( &kek, &RFC_7517_C_4_KEK );
    assert_eq! ( &encrypted_cek, &RFC_7517_C_5_ENCRYPTED_CEK);
    assert_eq! ( base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&encrypted_cek), RFC_7517_C_5_ENCRYPTED_CEK_ENCODED);
    assert_eq! ( base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&RFC_7517_C_6_IV), RFC_7517_C_6_IV_ENCODED);
    assert_eq! ( whitespaceremoved2.as_bytes(), RFC_7517_C_7_ADDITIONAL_AUTHENTICATED_DATA);

    let mut ctx2 = openssl::cipher_ctx::CipherCtx::new().unwrap();
    //ctx2.set_padding(true);
    let mut encrypted = Vec::<u8>::new();
    ctx2.encrypt_init ( Some(openssl::cipher::Cipher::aes_128_cbc()), Some(&RFC_7517_C_3_CEK.as_slice()[16..32]), Some(&RFC_7517_C_6_IV) ).unwrap();
    ctx2.cipher_update_vec(&RFC_7517_C_1_OCTETS, &mut encrypted).unwrap();
    ctx2.cipher_final_vec(&mut encrypted).unwrap();

    assert_eq! ( &encrypted, &RFC_7517_C_8_ENCRYPTED_CONTENT);

    
    // let mut ctx3 = openssl::cipher_ctx::CipherCtx::new().unwrap();
    // ctx3.decrypt_init(Some(openssl::cipher::Cipher::aes_128_cbc(),), Some(&RFC_7517_C_3_CEK[16..32]), Some(&RFC_7517_C_6_IV)).unwrap();
    // let output_len3 = ctx3.cipher_update(&RFC_7517_C_8_ENCRYPTED_CONTENT, Some(&mut output)).unwrap();

    // println! ( "{:?}\n{:?}", &output[output_len3-16..output_len3], &RFC_7517_C_1_OCTETS[output_len3-16..]);


    let hmac_key = openssl::pkey::PKey::hmac(&RFC_7517_C_3_CEK[0..16]).unwrap();
    let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &hmac_key).unwrap();
    signer.update(&RFC_7517_C_2_JOSE_HEADER_ENCODED.as_bytes()).unwrap();
    signer.update(&RFC_7517_C_6_IV).unwrap();
    signer.update(&RFC_7517_C_8_ENCRYPTED_CONTENT).unwrap();
    signer.update( &(RFC_7517_C_2_JOSE_HEADER_ENCODED.len()<<3 as u64).to_be_bytes()).unwrap();
    
    let hmac = &signer.sign_to_vec().unwrap()[0..16];
    assert_eq! ( hmac, RFC_7517_C_8_ENCRYPTED_CONTENT_AUTH_TAG);

    let header_base64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(whitespaceremoved2.as_bytes());
    let encrypted_cek_base64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&encrypted_cek);
    let iv_base64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(RFC_7517_C_6_IV);
    let encrypted_base64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&encrypted);
    
    let auth_tag_base64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hmac);
    let encoded = header_base64 + "." + &encrypted_cek_base64 + "." + &iv_base64 + "." + &encrypted_base64 + "." + &auth_tag_base64;


    assert! ( encoded == RFC_7517_C_9_COMPLETE_JWK);


}


#[test]
fn test_with_josekit () {
    
    let decrypter = josekit::jwe::alg::pbes2_hmac_aeskw::Pbes2HmacAeskwJweAlgorithm::Pbes2Hs256A128kw.decrypter_from_bytes(RFC_7517_C_4_PASSPHRASE.as_bytes()).unwrap();
    //let decrypter2 = josekit::jwe::alg::aeskw::AeskwJweAlgorithm::A128kw.decrypter_from_bytes(RFC_7517_C_4_KEK).unwrap();


    let (jwt_payload, jwe_header) = josekit::jwt::decode_with_decrypter(RFC_7517_C_9_COMPLETE_JWK, &decrypter).unwrap();

    assert! ( jwe_header.algorithm() == Some(josekit::jwe::PBES2_HS256_A128KW.name()));
    assert! ( jwe_header.content_type() == Some("jwk+json"));
    assert! ( jwe_header.content_encryption() == Some("A128CBC-HS256"));
    assert! ( jwe_header.key_id() == None);

    assert! ( jwt_payload.claim("kty") == Some(&serde_json::json!("RSA")));
    assert! ( jwt_payload.claim("kid") == Some(&serde_json::json!("juliet@capulet.lit")));
    assert! ( jwt_payload.claim("use") == Some(&serde_json::json!("enc")));
    
    let ( generic_payload, jwe_header2 ) = josekit::jwe::deserialize_compact(RFC_7517_C_9_COMPLETE_JWK, &decrypter).unwrap();
    assert! ( jwe_header2.algorithm() == Some(josekit::jwe::PBES2_HS256_A128KW.name()));
    assert! ( jwe_header2.content_type() == Some("jwk+json"));
    assert! ( jwe_header2.content_encryption() == Some("A128CBC-HS256"));
    assert! ( jwe_header2.key_id() == None);

    let jwk = josekit::jwk::Jwk::from_bytes(generic_payload).unwrap();
    assert! ( jwk.key_type() == "RSA");
    assert! ( jwk.key_id() == Some("juliet@capulet.lit"));
    assert! ( jwk.key_use() == Some("enc"));
    assert! ( jwk.parameter("e") == Some(&serde_json::json!("AQAB")));

    assert! ( jwk == josekit::jwk::Jwk::from_map(jwt_payload).unwrap());
}

#[test]
fn test_generate_josekit () {

    // Build an encrypted JWK
    let encrypter = josekit::jwe::alg::aeskw::AeskwJweAlgorithm::A128kw.encrypter_from_bytes([1u8;16]).unwrap();
    let mut jwk2 = josekit::jwk::Jwk::generate_ec_key(josekit::jwk::alg::ec::EcCurve::P256).unwrap();
    jwk2.set_key_use("enc");
    let jwt2_payload = josekit::jwt::JwtPayload::from_map(jwk2).unwrap();
    
    let mut jwe2_header = josekit::jwe::JweHeader::new();
    jwe2_header.set_content_type("jwk+json");
    jwe2_header.set_content_encryption("A128GCM"); 

    let compact_jwe = josekit::jwt::encode_with_encrypter(&jwt2_payload, &jwe2_header, &encrypter).unwrap();

    println! ( "{:?}", compact_jwe);


    let decrypter = josekit::jwe::alg::aeskw::AeskwJweAlgorithm::A128kw.decrypter_from_bytes([1u8;16]).unwrap();
    let ( generic_payload, jwe_header2 ) = josekit::jwe::deserialize_compact(&compact_jwe, &decrypter).unwrap();
    assert! ( jwe_header2.algorithm() == Some(josekit::jwe::A128KW.name()));
    assert! ( jwe_header2.content_type() == Some("jwk+json"));
    assert! ( jwe_header2.content_encryption() == Some("A128GCM"));
    assert! ( jwe_header2.key_id() == None);

    let jwk = josekit::jwk::Jwk::from_bytes(generic_payload).unwrap();
    assert! ( jwk.key_type() == "EC");
    assert! ( jwk.key_id() == None);
    assert! ( jwk.key_use() == Some("enc"));
    
    println! ( "{:?}", jwk);
    assert! ( jwk.parameter("crv") == Some(&serde_json::json!("P-256"))); 


}








fn calc_key_id ( jwk: &Jwk) -> String
{
    let input_json = object! {
        "crv":jwk.parameter("crv").unwrap().as_str(),
        "kty":jwk.key_type(), 
        "x":jwk.parameter("x").unwrap().as_str(),
        "y":jwk.parameter("y").unwrap().as_str(),
    };
    println! ( "{input_json}");
    let hash = sha2::Sha256::digest(input_json.to_string());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&hash)
}

#[test]
fn test_offline_ake_ecc ()
{
    use p521::elliptic_curve::sec1::ToSec1Point;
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

    //let signing_key = p521::SecretKey::from_slice(&[0x01; 66]).unwrap();
    let signing_key = p521::SecretKey::from_slice(&[0xA1; 65]).unwrap();
    let verification_key = signing_key.public_key();

    let mut verification_jwk = Jwk::new("EC");
    verification_jwk.set_curve("P-521");
    verification_jwk.set_key_use("sig");
    verification_jwk.set_parameter("x", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verification_key.to_sec1_point(false).x().unwrap())))).unwrap();
    verification_jwk.set_parameter("y", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verification_key.to_sec1_point(false).y().unwrap())))).unwrap(); 
    let signature_kid = calc_key_id(&verification_jwk);
    verification_jwk.set_key_id(signature_kid.clone());
    let verifier = EcdsaJwsAlgorithm::Es512.verifier_from_jwk(&verification_jwk).unwrap();
    
    let mut signing_jwk = Jwk::new("EC");
    signing_jwk.set_curve("P-521");
    signing_jwk.set_key_use("sig");
    signing_jwk.set_parameter("d", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing_key.to_bytes())))).unwrap();
    signing_jwk.set_key_id(signature_kid);
    let signer = EcdsaJwsAlgorithm::Es512.signer_from_jwk(&signing_jwk).unwrap();

    println! ( "signing_jwk={}", signing_jwk.to_string());
    println! ( "verification_jwk={}", verification_jwk.to_string());


    let decapsulation_key = p521::SecretKey::from_slice(&[0xA2; 65]).unwrap();
    let encapsulation_key = decapsulation_key.public_key();
    
    let mut encapsulation_jwk = Jwk::new("EC");
    encapsulation_jwk.set_curve("P-521");
    encapsulation_jwk.set_key_use("enc");
    encapsulation_jwk.set_parameter("x", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(encapsulation_key.to_sec1_point(false).x().unwrap())))).unwrap();
    encapsulation_jwk.set_parameter("y", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(encapsulation_key.to_sec1_point(false).y().unwrap())))).unwrap();

    //let encapsulation_key = r#"{"kty": "EC", "crv": "P-521", "x": "ACbS_v8xmPZPoXLPYDh81cdJbO1_vDrxtZevl3tbVgpU7lVnJG00fmpRQlHjCuQWZMUgJ55TvX5yhP1VNvokEr3a", "y": "ACki_ZzrCPgI85RoN3FYCu8h2vV2NJaw3-N8SS5TObSEg17n3mzHS1zxkygAKmsJNFrVkv_0ggc27IWtI714bXT3"}"#;
    //let mut encapsulation_jwk = Jwk::from_bytes(encapsulation_key.as_bytes()).unwrap();
    encapsulation_jwk.set_key_id(calc_key_id(&encapsulation_jwk));
    let encrypter = EcdhEncrypter::<p521::NistP521>::encrypter_from_jwk(&encapsulation_jwk);
    //let encrypter = EcdhEsJweEncrypter::(&encapsulation_jwk);

    
    //let decapsulation_key = r#"{"kty": "EC", "crv": "P-521", "d": "AcyNSYVZbapzMENLcbSS11xc6NytVPNvun-hrWmevtDM7Lgg38Y0aImqqBMlOnNtiKKgu1HacbXhiWzS4fvhFclQ"}"#;
    //let mut decapsulation_jwk = Jwk::from_bytes(decapsulation_key.as_bytes()).unwrap();
    let mut decapsulation_jwk = Jwk::new("EC");
    decapsulation_jwk.set_curve("P-521");
    decapsulation_jwk.set_key_use("enc");
    decapsulation_jwk.set_parameter("d", Some(Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(decapsulation_key.to_bytes())))).unwrap();
    decapsulation_jwk.set_key_id(calc_key_id(&encapsulation_jwk));
    let decryptor = ECDH_ES.decrypter_from_jwk(&decapsulation_jwk).unwrap();

    println! ( "encapsulation_jwk={}", encapsulation_jwk.to_string());
    println! ( "decapsulation_jwk={}", decapsulation_jwk.to_string());



    let mut key_block_factory =  KeyBlockDAes256::new(&[0u8;32].try_into().unwrap());
    
    // let mut header = JweHeader::new();
    // header.set_content_encryption("ISO20038-A256");
    let mut header_set = JweHeaderSet::new();
    header_set.set_content_encryption("ISO20038-A256", true);
    header_set.set_algorithm("ECDH-ES", true);
    header_set.set_key_id(encapsulation_jwk.key_id().unwrap(), true);
    header_set.set_critical(&vec!("exp"));
    let expiration : SystemTime = chrono::DateTime::parse_from_rfc3339("2027-06-30T12:00:00Z").unwrap().into();
    header_set.set_claim("exp", Some(Value::Number(serde_json::Number::from(expiration.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()))), true).unwrap();
    
    //header.set_jwk(encapsulation_jwk);
    
    let mut jwe_context = JweContext::new();
    jwe_context.add_content_encryption(Box::new(Iso20038ContentEncryption::new()));
       
    let payload = key_block_factory.assemble(&mut symmetric_key_block);
    let inner = jwe_context.serialize_flattened_json(payload.as_slice(), Some(&header_set), None, None, &encrypter).unwrap();

    // This library leaves the iv and tag objects present, even though they're empty - remove completely as per the RFC 7516 spec
    let mut inner2 = json::parse(&inner).unwrap();
    inner2.remove("iv");
    inner2.remove("tag");
    let inner = inner2.to_string();

    println! ( "inner_json={}", inner);
    println! ( "inner_protected={}", String::from_utf8(URL_SAFE_NO_PAD.decode(inner2["protected"].as_str().unwrap()).unwrap()).unwrap());

    let outer = josekit::jws::serialize_flattened_json(inner.as_bytes(), &JwsHeaderSet::new(), &signer).unwrap();
    println! ( "\nouter={}", outer);

    let (inner4, header) = josekit::jws::deserialize_json(outer, &verifier).unwrap();
    assert_eq! ( header.to_string(), r#"{"alg":"ES512","kid":"nZzg2lGy4YyBMvZCdBeUEDakl68L8rfAar1yCHkp0fI"}"#);
    assert_eq! ( inner4, inner2.to_string().as_bytes() );
        
    jwe_context.add_acceptable_critical("exp");
    let (disassembled, header) = jwe_context.deserialize_json(&inner4, &decryptor).unwrap();
    assert_eq! ( header.claim("enc"), Some(&josekit::Value::String("ISO20038-A256".to_string())));
    let expiration_retrieved = header.claim("exp").unwrap().as_u64().unwrap();
    assert_eq! ( expiration_retrieved, chrono::DateTime::parse_from_rfc3339("2027-06-30T12:00:00Z").unwrap().timestamp() as u64);
    assert_eq! ( header.critical(), Some(vec!("exp")));

    let keyblock4 = key_block_factory.disassemble(&disassembled).unwrap();

    assert_eq! ( keyblock4.get_secret(), symmetric_key_block.get_secret());
    assert_eq! ( keyblock4, symmetric_key_block);
     

    let challenge = hex!("e17b02f5");
    let mut response_hash = sha2::Sha256::new();
    response_hash.update(&challenge);
    response_hash.update(&URL_SAFE_NO_PAD.decode(&encapsulation_jwk.key_id().unwrap()).unwrap());
    response_hash.update(&URL_SAFE_NO_PAD.decode(signing_jwk.key_id().unwrap()).unwrap());
    
    let response_array = response_hash.finalize();
    let response = &response_array[..4];

    println! ( "challenge={:02X?},\nresponse={:02X?}", challenge, response);

}






