# Param

The `Param` class contains constants with names of the OpenSSL parameters. They can be used as keys
of the parameter arrays in [`KDF`](kdf.md), [`MAC`](mac.md) and [keys](../guide/keys.md). It has no
methods and it cannot be instantiated.

The constants are only strings so the name can be also used directly. It is necessary for the
parameters that are specific for some provider or algorithm and have no constant. The extension does
not have a list of allowed parameters. It always depends on the used OpenSSL version and algorithm.

```php
use Crypto\KDF;
use Crypto\Param;

$kdf = new KDF('HKDF', [Param::DIGEST => 'sha256', Param::MODE => Param::MODE_EXPAND_ONLY]);
// it is the same as
$kdf = new KDF('HKDF', ['digest' => 'sha256', 'mode' => 'EXPAND_ONLY']);
```

## Common

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `DIGEST` | `digest` | hash algorithm |
| `CIPHER` | `cipher` | cipher algorithm |
| `PROPERTIES` | `properties` | property query for fetching of the algorithms used internally |
| `SIZE` | `size` | size of the MAC in bytes |
| `SEED` | `seed` | seed (e.g. for generating of the ML-KEM key) |

## KDF

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `KEY` | `key` | input key |
| `PASSWORD` | `pass` | password |
| `SALT` | `salt` | salt |
| `INFO` | `info` | context information |
| `ITER` | `iter` | number of iterations |
| `SECRET` | `secret` | secret value |
| `UKM` | `ukm` | user keying material |
| `MODE` | `mode` | mode of the algorithm (the values are `MODE_*`) |
| `SCRYPT_N` | `n` | scrypt CPU and memory cost |
| `SCRYPT_R` | `r` | scrypt block size |
| `SCRYPT_P` | `p` | scrypt parallelization |
| `SCRYPT_MAXMEM` | `maxmem_bytes` | scrypt memory limit in bytes |
| `ARGON2_AD` | `ad` | Argon2 associated data |
| `ARGON2_LANES` | `lanes` | number of Argon2 lanes |
| `ARGON2_MEMCOST` | `memcost` | Argon2 memory cost in KiB |
| `THREADS` | `threads` | number of threads |

The values of `MODE` for HKDF are `MODE_EXTRACT_AND_EXPAND`, `MODE_EXTRACT_ONLY`
and `MODE_EXPAND_ONLY`.

## MAC

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `IV` | `iv` | initialization vector |
| `CUSTOM` | `custom` | customization string |
| `XOF` | `xof` | whether to use the extendable output function |

## Keys

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `PUB` | `pub` | public key |
| `PRIV` | `priv` | private key |
| `ENCODED_PUB_KEY` | `encoded-pub-key` | public key encoded for sending to the other side |
| `BITS` | `bits` | size of the key in bits |
| `GROUP` | `group` | name of the group or curve |
| `DHKEM_IKM` | `dhkem-ikm` | input keying material for deterministic generating of the key (OpenSSL 3.2+) |

## RSA keys

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `RSA_N` | `n` | modulus |
| `RSA_E` | `e` | public exponent |
| `RSA_D` | `d` | private exponent |
| `RSA_FACTOR1` | `rsa-factor1` | the first prime |
| `RSA_FACTOR2` | `rsa-factor2` | the second prime |
| `RSA_EXPONENT1` | `rsa-exponent1` | exponent for the first prime |
| `RSA_EXPONENT2` | `rsa-exponent2` | exponent for the second prime |
| `RSA_COEFFICIENT1` | `rsa-coefficient1` | CRT coefficient |
| `RSA_PRIMES` | `primes` | number of primes |
| `MGF1_DIGEST` | `mgf1-digest` | MGF1 hash algorithm |
| `SALTLEN` | `saltlen` | minimal length of the PSS salt |

## EC keys

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `EC_PUB_X` | `qx` | x coordinate of the public key |
| `EC_PUB_Y` | `qy` | y coordinate of the public key |
| `EC_ENCODING` | `encoding` | encoding of the curve (`named_curve` or `explicit`) |
| `EC_POINT_FORMAT` | `point-format` | format of the public key (`uncompressed`, `compressed` or `hybrid`) |

The public key (`pub`) is returned in the format that is set by `point-format`. OpenSSL before 3.0.8
always returns it compressed. All formats are accepted when the key is created.

## DH and DSA keys

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `FFC_P` | `p` | prime modulus |
| `FFC_Q` | `q` | subgroup order |
| `FFC_G` | `g` | generator |
| `FFC_PBITS` | `pbits` | size of the prime modulus in bits |
| `FFC_QBITS` | `qbits` | size of the subgroup order in bits |
| `FFC_TYPE` | `type` | type of generating (e.g. `fips186_4`) |
| `DH_GENERATOR` | `safeprime-generator` | DH generator (e.g. 2) |
| `DH_PRIV_LEN` | `priv_len` | length of the DH private key in bits |

## Deriving of the shared secret

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `DH_PAD` | `pad` | whether to pad the DH secret to the size of the key |
| `ECDH_COFACTOR_MODE` | `ecdh-cofactor-mode` | cofactor mode of the EC key |
| `KDF_TYPE` | `kdf-type` | KDF that is applied to the secret (the values are `KDF_TYPE_*`) |
| `KDF_DIGEST` | `kdf-digest` | hash algorithm for the KDF |
| `KDF_DIGEST_PROPS` | `kdf-digest-props` | property query for fetching of the KDF hash algorithm |
| `KDF_OUTLEN` | `kdf-outlen` | length of the result in bytes |
| `KDF_UKM` | `kdf-ukm` | user keying material (shared info) |
| `KDF_CEK_ALG` | `cekalg` | algorithm of the key that is derived by the X9.42 KDF |

The values of `KDF_TYPE` are `KDF_TYPE_X963` (`X963KDF`) for EC and `KDF_TYPE_X942` (`X942KDF-ASN1`)
for DH.

## Encapsulation of the shared secret

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `KEM_OPERATION` | `operation` | type of the encapsulation (the values are `KEM_OPERATION_*`) |
| `KEM_IKME` | `ikme` | input for generating of the ephemeral key. It is only for tests with fixed values. |

The values of `KEM_OPERATION` are `KEM_OPERATION_RSASVE` (`RSASVE`) for RSA and
`KEM_OPERATION_DHKEM` (`DHKEM`) for EC, X25519 and X448. They are also the defaults.

## Signatures

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `PAD_MODE` | `pad-mode` | RSA padding (the values are `PAD_MODE_*`) |
| `MGF1_PROPERTIES` | `mgf1-properties` | property query for fetching of the MGF1 hash algorithm |
| `NONCE_TYPE` | `nonce-type` | type of the EC nonce: `0` for random and `1` for deterministic (RFC 6979) |
| `SM2_DIST_ID` | `distid` | distinguishing identifier for SM2 |
| `EDDSA_INSTANCE` | `instance` | instance of EdDSA (the values are `EDDSA_INSTANCE_*`) |
| `CONTEXT_STRING` | `context-string` | context for EdDSA, ML-DSA and SLH-DSA |
| `DETERMINISTIC` | `deterministic` | whether the ML-DSA or SLH-DSA signature is always the same |
| `MESSAGE_ENCODING` | `message-encoding` | `0` if the ML-DSA or SLH-DSA data are already encoded |
| `MU` | `mu` | whether the ML-DSA data are the external mu value |
| `TEST_ENTROPY` | `test-entropy` | input that replaces the random data. It is only for tests with fixed values. |

The salt length (`SALTLEN`) and MGF1 hash algorithm (`MGF1_DIGEST`) for the PSS padding are the same
as for generating of the RSA-PSS key but the salt length has to be `string`.

The values are

- `PAD_MODE` - `PAD_MODE_PKCS1` (`pkcs1`) and `PAD_MODE_PSS` (`pss`)
- `SALTLEN` - `SALTLEN_DIGEST` (`digest`), `SALTLEN_MAX` (`max`), `SALTLEN_AUTO` (`auto`) and
  `SALTLEN_AUTO_DIGEST_MAX` (`auto-digestmax`) which is available since OpenSSL 3.1
- `EDDSA_INSTANCE` - `EDDSA_INSTANCE_ED25519CTX` (`Ed25519ctx`), `EDDSA_INSTANCE_ED25519PH`
  (`Ed25519ph`) and `EDDSA_INSTANCE_ED448PH` (`Ed448ph`)

## Encryption

| Constant | Parameter | Description |
|----------|-----------|-------------|
| `OAEP_LABEL` | `oaep-label` | label for the OAEP padding |
| `OAEP_DIGEST_PROPS` | `digest-props` | property query for fetching of the OAEP hash algorithm |
| `IMPLICIT_REJECTION` | `implicit-rejection` | whether decryption returns random data if the PKCS#1 v1.5 padding is invalid |

The padding (`PAD_MODE`) is `PAD_MODE_OAEP` (`oaep`), `PAD_MODE_PKCS1` (`pkcs1`) or `PAD_MODE_NONE`
(`none`). The hash algorithm for OAEP is `DIGEST` and its MGF1 hash algorithm is `MGF1_DIGEST`.
