# PrivateKey

The `PrivateKey` class represents a private key that also contains the public key. It is final and
it extends [`PKey`](pkey.md) so the object has also all its methods.

The objects are created by static methods. They never change and they can be cloned but not
serialized. See [Keys](../guide/keys.md) for the description of algorithms, parameters and loading.
All errors are reported using `PKeyException`.

| Method | Description |
|---|---|
| [`PrivateKey::generate`](#privatekeygenerate) | Generates a new private key. |
| [`PrivateKey::load`](#privatekeyload) | Loads a private key. |
| [`PrivateKey::fromString`](#privatekeyfromstring) | Creates a private key from the string. |
| [`PrivateKey::fromParams`](#privatekeyfromparams) | Creates a private key from the parameters. |
| [`PrivateKey::getPublicKey`](#privatekeygetpublickey) | Returns a public key. |
| [`PrivateKey::derive`](#privatekeyderive) | Derives a shared secret. |
| [`PrivateKey::decapsulate`](#privatekeydecapsulate) | Decapsulates a shared secret. |
| [`PrivateKey::decrypt`](#privatekeydecrypt) | Decrypts data. |
| [`PrivateKey::sign`](#privatekeysign) | Signs data. |
| [`PrivateKey::toPEM`](#privatekeytopem) | Exports the private key to PEM. |
| [`PrivateKey::toDER`](#privatekeytoder) | Exports the private key to DER. |

## PrivateKey::generate

Generates a new private key.

```php
public static PrivateKey::generate(
    string $algorithm,
    #[\SensitiveParameter] array $params = [],
    ?string $properties = null
): PrivateKey
```

The method generates a private key using the supplied [parameters](../guide/keys.md#algorithms).

### Parameters

- `$algorithm` - the key algorithm name (e.g. `EC`)
- `$params` - the [parameters](../guide/keys.md#parameters) for generating
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The generated key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PKEY_ALGORITHM_NOT_FOUND` - the key algorithm is not found
- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null
  byte
- `PKeyException::GENERATE_FAILED` - the generating failed which usually means that some required
  parameter is missing or that its value is invalid

### Examples

```php
$rsa = \Crypto\PrivateKey::generate('RSA', ['bits' => 3072]);
$ec = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$ed25519 = \Crypto\PrivateKey::generate('ED25519');
```

## PrivateKey::load

Loads a private key.

```php
public static PrivateKey::load(
    string $uri,
    #[\SensitiveParameter] string|callable|null $passphrase = null,
    ?string $properties = null
): PrivateKey
```

The method [loads](../guide/keys.md#loading) the private key from the file or from other location
supported by OpenSSL.

### Parameters

- `$uri` - path or URI of the [location](../guide/keys.md#loading)
- `$passphrase` - passphrase or a callback without parameters that returns it. A string is always
  used as the passphrase even if it is a name of a function. The callback is called only if the key
  is encrypted.
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The loaded key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::FILE_NOT_ALLOWED` - the file is not allowed by `open_basedir`
- `PKeyException::LOAD_FAILED` - the location cannot be opened or read
- `PKeyException::KEY_NOT_FOUND` - there is no private key
- `PKeyException::PASSPHRASE_REQUIRED` - the key is encrypted and the passphrase is not set
- `PKeyException::PASSPHRASE_INVALID` - the passphrase or the value returned by the callback is not
  a string or it is longer than 1024 bytes
- `PKeyException::KEY_DECRYPTION_FAILED` - the passphrase is wrong or the data are invalid

The wrong passphrase results in `KEY_NOT_FOUND` in rare cases (about 1 of 256 keys) because the
usual encryption of keys does not allow to recognize it reliably.

### Examples

```php
$key = \Crypto\PrivateKey::load('/path/to/key.pem');
$key = \Crypto\PrivateKey::load('/path/to/encrypted.pem', 'secret');
$key = \Crypto\PrivateKey::load('/path/to/encrypted.pem', function() {
    return getenv('KEY_PASSPHRASE');
});
```

## PrivateKey::fromString

Creates a private key from the string.

```php
public static PrivateKey::fromString(
    #[\SensitiveParameter] string $data,
    #[\SensitiveParameter] string|callable|null $passphrase = null,
    ?string $properties = null
): PrivateKey
```

The method [loads](../guide/keys.md#loading) the private key from the string in any supported
format.

### Parameters

- `$data` - the data with the key
- `$passphrase` - passphrase or a callback without parameters that returns it. A string is always
  used as the passphrase even if it is a name of a function. The callback is called only if the key
  is encrypted.
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The loaded key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::DATA_LENGTH_HIGH` - the data length exceeds C INT_MAX
- `PKeyException::LOAD_FAILED` - the data cannot be processed (e.g. no provider matches the
  properties)
- `PKeyException::KEY_NOT_FOUND` - there is no private key in the data
- `PKeyException::PASSPHRASE_REQUIRED` - the key is encrypted and the passphrase is not set
- `PKeyException::PASSPHRASE_INVALID` - the passphrase or the value returned by the callback is not
  a string or it is longer than 1024 bytes
- `PKeyException::KEY_DECRYPTION_FAILED` - the passphrase is wrong or the data are invalid

The wrong passphrase results in `KEY_NOT_FOUND` in rare cases (about 1 of 256 keys) because the
usual encryption of keys does not allow to recognize it reliably.

### Examples

```php
$key = \Crypto\PrivateKey::fromString($data, 'secret');
```

## PrivateKey::fromParams

Creates a private key from the parameters.

```php
public static PrivateKey::fromParams(
    string $algorithm,
    #[\SensitiveParameter] array $params,
    ?string $properties = null
): PrivateKey
```

The method creates the key from the [parameters](../guide/keys.md#parameters) that are the same as
the ones returned by [`PKey::getParams`](pkey.md#pkeygetparams).

OpenSSL computes the missing public key for `X25519`, `X448`, `ED25519` and `ED448`. The public key
of the `EC` key is computed only by OpenSSL 4.0 and higher so `pub` should be always set. The method
does not check if the private and public key match. It can be done by
[`PKey::check`](pkey.md#pkeycheck).

### Parameters

- `$algorithm` - the key algorithm name
- `$params` - the key parameters
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The created key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PKEY_ALGORITHM_NOT_FOUND` - the key algorithm is not found
- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null
  byte
- `PKeyException::IMPORT_FAILED` - some required parameter is missing or its value is invalid
- `PKeyException::PRIVATE_KEY_MISSING` - the parameters contain only the public key

### Examples

```php
$key = \Crypto\PrivateKey::fromParams('X25519', ['priv' => $raw_private_key]);
$key = \Crypto\PrivateKey::fromParams('EC', [
    'group' => 'P-256',
    'priv' => $private_value,
    'pub' => $encoded_point,
]);
```

## PrivateKey::getPublicKey

Returns a public key.

```php
public PrivateKey::getPublicKey(): PublicKey
```

The method returns a new object that contains only the public part of the key.

### Parameters

This method has no parameters.

### Return value

The public key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PUBLIC_KEY_MISSING` - the private key was created without the public key
- `PKeyException::EXPORT_FAILED` - the public key cannot be exported

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
file_put_contents('/path/to/public.pem', $key->getPublicKey()->toPEM());
```

## PrivateKey::derive

Derives a shared secret.

```php
public PrivateKey::derive(PublicKey $peer, array $params = []): string
```

The method derives the shared secret from the private key and the public key of the other side. The
other side gets the same secret if it uses its private key and the public key of this side. It is
supported by the `X25519`, `X448`, `EC`, `DH` and `DHX` keys. Both keys must have the same algorithm
and group.

**The result is the raw shared secret that should not be used directly as a key.** The key should be
derived from it using [`KDF`](kdf.md) (e.g. HKDF). The secret also does not prove who is the other
side so its public key has to be authenticated in some other way.

The parameters depend on the algorithm. `X25519` and `X448` have no parameters. The other ones
support

- `pad` - whether to pad the DH secret to the size of the key. **It is disabled by default so the
  length of the DH secret is not always the same** (about 1 of 256 secrets is shorter). It should be
  usually enabled.
- `ecdh-cofactor-mode` - cofactor mode of the EC key (`1` to enable, `0` to disable and `-1` to use
  the setting of the key)
- `kdf-type` - KDF that is applied to the secret. It is `X963KDF` for EC and `X942KDF-ASN1` for DH.
- `kdf-digest` - hash algorithm for the KDF
- `kdf-outlen` - length of the result in bytes
- `kdf-ukm` - user keying material (shared info)
- `cekalg` - algorithm of the key that is derived by `X942KDF-ASN1` (e.g. `AES-256-WRAP`)

**The `kdf-*` parameters are ignored by OpenSSL if `kdf-type` is not set** so the result is the raw
secret in such case.

### Parameters

- `$peer` - public key of the other side
- `$params` - the [parameters](../guide/keys.md#parameters)

### Return value

The shared secret or the key if the KDF is used.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support deriving (e.g. RSA)
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the KDF) contains a null byte
- `PKeyException::PEER_KEY_INVALID` - the public key is invalid or it has a different algorithm or
  group
- `PKeyException::DERIVE_FAILED` - the parameters are invalid (e.g. unknown hash algorithm or
  missing `kdf-outlen`) or the secret cannot be derived from the public key

### Examples

```php
use Crypto\KDF;
use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

$key = PrivateKey::generate('X25519');
// send the public key to the other side and receive its public key
$pub = $key->getParam(Param::PUB);
$peer = PublicKey::fromParams('X25519', [Param::PUB => $peer_pub]);

$secret = $key->derive($peer);
$hkdf = new KDF('HKDF', [Param::DIGEST => 'sha256', Param::INFO => 'my protocol']);
$encryption_key = $hkdf->derive(32, [Param::KEY => $secret]);

// EC with X9.63 KDF
$key = PrivateKey::generate('EC', [Param::GROUP => 'P-256']);
$encryption_key = $key->derive($ec_peer, [
    Param::KDF_TYPE => Param::KDF_TYPE_X963,
    Param::KDF_DIGEST => 'sha256',
    Param::KDF_OUTLEN => 32,
    Param::KDF_UKM => 'shared info',
]);
```

## PrivateKey::decapsulate

Decapsulates a shared secret.

```php
public PrivateKey::decapsulate(
    string $ciphertext,
    #[\SensitiveParameter] array $params = []
): string
```

The method returns the shared secret that was encapsulated by
[`PublicKey::encapsulate`](publickey.md#publickeyencapsulate) using the public key that belongs to
this private key. The supported algorithms and parameters are described there.

**The returned value does not prove that the ciphertext is correct.** A changed ciphertext usually
results in a different secret and not in an exception. This is always the case for ML-KEM if the
length of the ciphertext is right. The difference is found out when the key derived from the secret
is used for authenticated decryption or MAC.

### Parameters

- `$ciphertext` - the ciphertext from `Encapsulation`
- `$params` - the [parameters](../guide/keys.md#parameters)

### Return value

The shared secret.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm or the curve does not support
  decapsulation
- `PKeyException::PUBLIC_KEY_MISSING` - the private key does not contain the public key that is
  needed for EC
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the `operation` contains a null byte
- `PKeyException::DECAPSULATE_FAILED` - the parameters or the ciphertext are invalid (e.g. it has a
  wrong length)

### Examples

```php
$key = \Crypto\PrivateKey::generate('RSA');
$encapsulation = $key->getPublicKey()->encapsulate();

$secret = $key->decapsulate($encapsulation->ciphertext);
var_dump($secret === $encapsulation->sharedSecret); // bool(true)
```

## PrivateKey::decrypt

Decrypts data.

```php
public PrivateKey::decrypt(string $data, array $params = []): string
```

The method decrypts the data that were encrypted by
[`PublicKey::encrypt`](publickey.md#publickeyencrypt) using the public key that belongs to this
private key. The supported algorithms and parameters are described there. The parameters have to be
the same as for encryption.

**The RSA decryption with the PKCS#1 v1.5 padding, which is the default, must not be used for data
from an untrusted source if it can be found out whether it failed.** It allows decrypting of other
data (the Bleichenbacher attack). OpenSSL 3.2 and higher protects from it by the implicit rejection.
It means that the result is random data and not an exception if the padding is invalid. OpenSSL 3.0
and 3.1 might not support it. The OAEP padding should be used if it is possible.

### Parameters

- `$data` - the encrypted data
- `$params` - the [parameters](../guide/keys.md#parameters)

### Return value

The decrypted data.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support decryption (e.g. EC)
- `PKeyException::DATA_LENGTH_HIGH` - the data are too long
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::DECRYPT_FAILED` - the parameters or data are invalid or the data were encrypted
  for other key

### Examples

```php
use Crypto\Param;
use Crypto\PrivateKey;

$key = PrivateKey::generate('RSA', [Param::BITS => 3072]);
$params = [Param::PAD_MODE => Param::PAD_MODE_OAEP, Param::DIGEST => 'sha256'];
$encrypted = $key->getPublicKey()->encrypt('data', $params);

echo $key->decrypt($encrypted, $params); // data
```

## PrivateKey::sign

Signs data.

```php
public PrivateKey::sign(
    string $data,
    ?string $digest = null,
    #[\SensitiveParameter] array $params = []
): string
```

The method returns the signature of the data. It can be verified using
[`PublicKey::verify`](publickey.md#publickeyverify) with the same digest and
parameters. It is supported by the following algorithms.

| Algorithm | Digest | Default digest | Parameters |
|-----------|--------|----------------|------------|
| `RSA` | optional | `SHA256` | `pad-mode`, `saltlen`, `mgf1-digest`, `mgf1-properties` |
| `RSA-PSS` | optional | `SHA256` or the digest of the key | the same as `RSA` |
| `EC` | optional | `SHA256` | `nonce-type` (OpenSSL 3.4+) |
| `DSA` | optional | `SHA256` | |
| `SM2` | only `SM3` | `SM3` | `distid` |
| `ED25519`, `ED448` | not supported | | `instance`, `context-string` (OpenSSL 3.2+) |
| `ML-DSA-*` | not supported | | `context-string`, `deterministic`, `message-encoding`, `mu`, `test-entropy` |
| `SLH-DSA-*` | not supported | | `context-string`, `deterministic`, `message-encoding`, `test-entropy` |

The data are always the whole message and not its hash (except ML-DSA with `mu`). The algorithms
without support for the digest process the message on their own so the `digest` has to be `null`.

The parameters are

- `pad-mode` - RSA padding which is `pkcs1` (PKCS#1 v1.5, default) or `pss`. The `RSA-PSS` keys
  always use `pss`. **OpenSSL ignores an unknown value and uses the default padding** so it is
  better to use the `Param::PAD_MODE_*` constants.
- `saltlen` - length of the PSS salt. It has to be `string` with the number or `digest` (the size of
  the digest), `max` (the maximal length) and `auto`. It can be set only together with `pad-mode` if
  the key is `RSA`. The default for signing depends on the OpenSSL version so it should be set. The
  most protocols (e.g. TLS 1.3) require `digest`. Verification accepts any length by default.
- `mgf1-digest` - hash algorithm for the PSS mask. It is the same as `digest` by default.
- `nonce-type` - `1` for the deterministic nonce (RFC 6979) and `0` for the random one (default)
- `instance` - `Ed25519ctx` and `Ed25519ph` for `ED25519` and `Ed448ph` for `ED448`
- `context-string` - context that has to be the same for verification. Its maximal length is 255. It
  needs `instance` if the key is `ED25519`.
- `deterministic` - whether the signature of the same data is always the same. It is random by
  default.

The remaining parameters are described in the OpenSSL documentation of the algorithm (e.g.
[EVP_SIGNATURE-ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)).

The signature of `EC`, `DSA` and `SM2` is in the DER format and its length is not always the same.

### Parameters

- `$data` - the data to sign
- `$digest` - the hash algorithm or `null` for the default one
- `$params` - the [parameters](../guide/keys.md#parameters)

### Return value

The binary signature.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support signing (e.g. X25519)
- `PKeyException::DIGEST_NOT_SUPPORTED` - the digest does not exist or it cannot be used with the
  key
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::SIGN_FAILED` - the parameters are invalid or the data cannot be signed (e.g. the
  RSA key is too small for the digest)

### Examples

```php
use Crypto\Param;
use Crypto\PrivateKey;

$key = PrivateKey::generate('ED25519');
$signature = $key->sign('data');
var_dump($key->getPublicKey()->verify('data', $signature)); // bool(true)

// RSA with PSS padding
$key = PrivateKey::generate('RSA', [Param::BITS => 3072]);
$params = [
    Param::PAD_MODE => Param::PAD_MODE_PSS,
    Param::SALTLEN => Param::SALTLEN_DIGEST,
];
$signature = $key->sign('data', 'sha256', $params);
var_dump($key->getPublicKey()->verify('data', $signature, 'sha256', $params)); // bool(true)
```

## PrivateKey::toPEM

Exports the private key to PEM.

```php
public PrivateKey::toPEM(
    #[\SensitiveParameter] ?string $passphrase = null,
    array $options = []
): string
```

The method returns the private key in the PEM format. **The key is encrypted only if the passphrase
is set.**

The options are

- `structure` - the output structure. It is `PrivateKeyInfo` (PKCS#8) by default. It can be changed
  to `type-specific` for RSA (PKCS#1), EC (SEC1) and DSA keys.
- `cipher` - the cipher used for encryption. It is `AES-256-CBC` by default.

**The encryption does not protect a weak passphrase.** OpenSSL derives the key using PBKDF2 with
only 2048 iterations and it is not possible to change it.

### Parameters

- `$passphrase` - passphrase for encryption of the key
- `$options` - the export options

### Return value

The key in the PEM format.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null
  byte
- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. the structure is not supported
  by the algorithm)
- `PKeyException::PASSPHRASE_REQUIRED` - the `cipher` is set without the passphrase
- `PKeyException::ENCRYPTION_NOT_SUPPORTED` - the structure cannot be encrypted

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$pem = $key->toPEM();
$encrypted_pem = $key->toPEM('long random passphrase');
```

## PrivateKey::toDER

Exports the private key to DER.

```php
public PrivateKey::toDER(
    #[\SensitiveParameter] ?string $passphrase = null,
    array $options = []
): string
```

The method returns the private key in the DER format. The parameters are the same as for
[`PrivateKey::toPEM`](#privatekeytopem) but the `type-specific` structure
cannot be encrypted.

### Parameters

- `$passphrase` - passphrase for encryption of the key
- `$options` - the export options

### Return value

The key in the DER format.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null
  byte
- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. the structure is not supported
  by the algorithm)
- `PKeyException::PASSPHRASE_REQUIRED` - the `cipher` is set without the passphrase
- `PKeyException::ENCRYPTION_NOT_SUPPORTED` - the structure cannot be encrypted

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$der = $key->toDER();
```
