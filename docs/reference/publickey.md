# PublicKey

The `PublicKey` class represents a public key. It is final and it extends [`PKey`](pkey.md) so
the object has also all its methods.

The objects are created by static methods or by
[`PrivateKey::getPublicKey`](privatekey.md#privatekeygetpublickey). They never change and they can
be cloned but not serialized. See [Keys](../guide/keys.md) for the description of algorithms,
parameters and loading. All errors are reported using `PKeyException`.

| Method | Description |
|---|---|
| [`PublicKey::load`](#publickeyload) | Loads a public key. |
| [`PublicKey::fromString`](#publickeyfromstring) | Creates a public key from the string. |
| [`PublicKey::fromParams`](#publickeyfromparams) | Creates a public key from the parameters. |
| [`PublicKey::encapsulate`](#publickeyencapsulate) | Creates a shared secret and encapsulates it. |
| [`PublicKey::encrypt`](#publickeyencrypt) | Encrypts data. |
| [`PublicKey::verify`](#publickeyverify) | Verifies a signature. |
| [`PublicKey::toPEM`](#publickeytopem) | Exports the public key to PEM. |
| [`PublicKey::toDER`](#publickeytoder) | Exports the public key to DER. |

## PublicKey::load

Loads a public key.

```php
public static PublicKey::load(string $uri, ?string $properties = null): PublicKey
```

The method [loads](../guide/keys.md#loading) the public key from the file or from other location
supported by OpenSSL.

### Parameters

- `$uri` - path or URI of the [location](../guide/keys.md#loading)
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The loaded key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::FILE_NOT_ALLOWED` - the file is not allowed by `open_basedir`
- `PKeyException::LOAD_FAILED` - the location cannot be opened or read
- `PKeyException::KEY_NOT_FOUND` - there is no public key

### Examples

```php
$key = \Crypto\PublicKey::load('/path/to/public.pem');
```

## PublicKey::fromString

Creates a public key from the string.

```php
public static PublicKey::fromString(string $data, ?string $properties = null): PublicKey
```

The method [loads](../guide/keys.md#loading) the public key from the string in any supported format.

### Parameters

- `$data` - the data with the key
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The loaded key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::DATA_LENGTH_HIGH` - the data length exceeds C INT_MAX
- `PKeyException::LOAD_FAILED` - the data cannot be processed (e.g. no provider matches the
  properties)
- `PKeyException::KEY_NOT_FOUND` - there is no public key in the data

### Examples

```php
$key = \Crypto\PublicKey::fromString($data);
```

## PublicKey::fromParams

Creates a public key from the parameters.

```php
public static PublicKey::fromParams(
    string $algorithm,
    array $params,
    ?string $properties = null
): PublicKey
```

The method creates the key from the [parameters](../guide/keys.md#parameters) that are the same as
the ones returned by [`PKey::getParams`](pkey.md#pkeygetparams) for the public key.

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
- `PKeyException::PUBLIC_KEY_MISSING` - the parameters do not contain the public key

### Examples

```php
$key = \Crypto\PublicKey::fromParams('X25519', ['pub' => $raw_public_key]);
```

## PublicKey::encapsulate

Creates a shared secret and encapsulates it.

```php
public PublicKey::encapsulate(#[\SensitiveParameter] array $params = []): Encapsulation
```

The method creates a new random secret and encapsulates it using the public key. The result contains
the secret and its ciphertext. The ciphertext is sent to the owner of the private key who gets the
same secret using [`PrivateKey::decapsulate`](privatekey.md#privatekeydecapsulate). It is supported
by the following algorithms.

| Algorithm | Operation | OpenSSL |
|-----------|-----------|---------|
| `RSA` | `RSASVE` | 3.0 |
| `X25519`, `X448`, `EC` (`P-256`, `P-384` and `P-521`) | `DHKEM` | 3.2 |
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | | 3.5 |
| `X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | | 3.5 |

The `DHKEM` operation is defined in RFC 9180 (HPKE).

**The secret should not be used directly as a key if the algorithm is `RSA`.** It is a random number
that has the same size as the key so the key should be derived from it using [`KDF`](kdf.md) (e.g.
HKDF). It is also recommended for other algorithms because it allows binding of the key to the
protocol and deriving of more keys. The secret does not prove who encapsulated it.

The parameters are

- `operation` - type of the encapsulation (`RSASVE` or `DHKEM`). It is supported only by the
  algorithms that have the operation in the table and it does not have to be set because each of
  them has just one. The default is set by the extension if the used OpenSSL is older than 3.5 and
  does not have any.
- `ikme` - input that replaces the random data so the result is always the same. It is not supported
  by RSA and by the algorithms that combine ML-KEM with X25519, X448 or EC. **It is only for tests
  with fixed values and it must never be used for anything else because who knows it can get the
  secret.**

### Parameters

- `$params` - the [parameters](../guide/keys.md#parameters)

### Return value

The [`Encapsulation`](encapsulation.md) object with the shared secret and its ciphertext.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm or the curve does not support
  encapsulation
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the `operation` contains a null byte
- `PKeyException::ENCAPSULATE_FAILED` - the parameters or the public key are invalid

### Examples

```php
use Crypto\KDF;
use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

// the receiver generates the key and publishes its public key
$key = PrivateKey::generate('RSA', [Param::BITS => 3072]);
$pem = $key->getPublicKey()->toPEM();

// the sender creates the secret and sends the ciphertext
$encapsulation = PublicKey::fromString($pem)->encapsulate();
$ciphertext = $encapsulation->ciphertext;

// both sides derive the same key
$hkdf = new KDF('HKDF', [Param::DIGEST => 'sha256', Param::INFO => 'my protocol']);
$sender_key = $hkdf->derive(32, [Param::KEY => $encapsulation->sharedSecret]);
$receiver_key = $hkdf->derive(32, [Param::KEY => $key->decapsulate($ciphertext)]);
var_dump($sender_key === $receiver_key); // bool(true)
```

## PublicKey::encrypt

Encrypts data.

```php
public PublicKey::encrypt(#[\SensitiveParameter] string $data, array $params = []): string
```

The method encrypts the data for the owner of the private key who decrypts them using
[`PrivateKey::decrypt`](privatekey.md#privatekeydecrypt). It is supported by the `RSA` and `SM2`
keys. The other ones can use [`PublicKey::encapsulate`](#publickeyencapsulate) or
[`PrivateKey::derive`](privatekey.md#privatekeyderive).

RSA can encrypt only short data. The maximal length is the size of the key in bytes without 11 bytes
for the `pkcs1` padding and without 2 bytes and two lengths of the digest for the `oaep` padding
(e.g. 190 bytes for the 2048 bit key and SHA-256). Longer data should be encrypted using
[`Cipher`](cipher.md) with a random key that is encrypted by this method.

**The default padding for RSA is PKCS#1 v1.5 which should not be used in new applications.** The
OAEP padding should be selected using `pad-mode`. The other OAEP parameters are ignored by OpenSSL
if it is not selected.

The parameters for `RSA` are

- `pad-mode` - padding which is `pkcs1` (default), `oaep` or `none`. The last one needs data of the
  same size as the key and it is not secure on its own.
- `digest` - hash algorithm for OAEP. **The default is `SHA1`** so it is better to set it (e.g. to
  `sha256`).
- `mgf1-digest` - hash algorithm for the OAEP mask. It is the same as `digest` by default.
- `oaep-label` - label that has to be the same for decryption. It is empty by default.
- `digest-props`, `mgf1-properties` - property queries for fetching of the hash algorithms
- `implicit-rejection` - whether decryption returns random data if the `pkcs1` padding is invalid.
  It is enabled by default and it should not be disabled. It is supported since OpenSSL 3.2.

The only useful parameter for `SM2` is `digest` (default `SM3`). The data cannot be empty.

### Parameters

- `$data` - the data to encrypt
- `$params` - the [parameters](../guide/keys.md#parameters)

### Return value

The encrypted data.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support encryption (e.g. EC)
- `PKeyException::DATA_LENGTH_HIGH` - the data length is higher than the maximal integer in C
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::ENCRYPT_FAILED` - the parameters are invalid or the data are too long for the key

### Examples

```php
use Crypto\Cipher;
use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\Rand;

$private_key = PrivateKey::generate('RSA', [Param::BITS => 3072]);
$public_key = $private_key->getPublicKey();

// encrypt longer data using a random key
$key = Rand::generate(32);
$iv = Rand::generate(12);
$cipher = new Cipher('aes-256-gcm');
$encrypted_data = $cipher->encrypt('long data', $key, $iv);
$tag = $cipher->getTag();

// and the key using RSA
$params = [Param::PAD_MODE => Param::PAD_MODE_OAEP, Param::DIGEST => 'sha256'];
$encrypted_key = $public_key->encrypt($key, $params);

$cipher = new Cipher('aes-256-gcm');
$cipher->setTag($tag);
echo $cipher->decrypt($encrypted_data, $private_key->decrypt($encrypted_key, $params), $iv); // long data
```

## PublicKey::verify

Verifies a signature.

```php
public PublicKey::verify(
    string $data,
    string $signature,
    ?string $digest = null,
    array $params = []
): bool
```

The method checks the signature that was created by
[`PrivateKey::sign`](privatekey.md#privatekeysign). The supported algorithms and parameters are
described there. The digest and parameters have to be the same as for signing. They must not be
taken from the sender of the data without checking that they are allowed.

The result is always `false` if the signature is not valid. It does not matter whether it belongs to
other data or key or whether it has a wrong format or length. The exception is thrown only if the
digest or parameters cannot be used so the verification is not started at all.

### Parameters

- `$data` - the signed data
- `$signature` - the binary signature
- `$digest` - the hash algorithm or `null` for the default one
- `$params` - the [parameters](../guide/keys.md#parameters)

### Return value

`true` if the signature is valid, otherwise `false`.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support verifying (e.g. X25519)
- `PKeyException::DIGEST_NOT_SUPPORTED` - the digest does not exist or it cannot be used with the
  key
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::VERIFY_FAILED` - the parameters are invalid

### Examples

```php
use Crypto\PrivateKey;
use Crypto\PublicKey;

$key = PrivateKey::generate('EC', ['group' => 'P-256']);
$signature = $key->sign('data', 'sha256');
$pem = $key->getPublicKey()->toPEM();

$public_key = PublicKey::fromString($pem);
var_dump($public_key->verify('data', $signature, 'sha256')); // bool(true)
var_dump($public_key->verify('other data', $signature, 'sha256')); // bool(false)
```

## PublicKey::toPEM

Exports the public key to PEM.

```php
public PublicKey::toPEM(array $options = []): string
```

The method returns the public key in the PEM format. The only option is `structure` that is
`SubjectPublicKeyInfo` by default. It can be changed to `type-specific` for RSA keys (PKCS#1).

### Parameters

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

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$pem = $key->getPublicKey()->toPEM();
```

## PublicKey::toDER

Exports the public key to DER.

```php
public PublicKey::toDER(array $options = []): string
```

The method returns the public key in the DER format. The only option is `structure` that is
`SubjectPublicKeyInfo` by default. It can be changed to `type-specific` for RSA keys (PKCS#1).

### Parameters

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

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$der = $key->getPublicKey()->toDER();
```
