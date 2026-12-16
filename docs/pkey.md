## Keys

The keys are represented by the following classes:

- `PrivateKey` - private key that also contains the public key
- `PublicKey` - public key
- `PKey` - abstract parent of `PrivateKey` and `PublicKey` with the methods that are common for both
- `Encapsulation` - result of [`PublicKey::encapsulate`](#publickeyencapsulateparams--)
- `DomainParameters` - parameters shared by more keys (DH, DSA and EC). It is not a key so it
does not extend `PKey`.

They are wrappers of the OpenSSL `EVP_PKEY` API so they support all key algorithms that are provided
by the used OpenSSL version.

The objects are created by static methods. They never change and they can be cloned but not
serialized. The operator `==` is `true` only for the same object. The keys should be compared using
[`PKey::equals`](#pkeyequalskey).

All errors are reported using `PKeyException`.

### Algorithms

The following table contains the most common algorithms and the parameters that are used for
generating.

| Algorithm                    | Parameters                                   | OpenSSL |
|------------------------------|----------------------------------------------|---------|
| `RSA`                        | `bits` (default 2048), `e`                   | 3.0     |
| `RSA-PSS`                    | `bits`, `e`, `digest`, `mgf1-digest`, `saltlen` | 3.0  |
| `EC`                         | `group` (e.g. `P-256`), required             | 3.0     |
| `X25519`, `X448`             |                                              | 3.0     |
| `ED25519`, `ED448`           |                                              | 3.0     |
| `DH`                         | `group` (e.g. `ffdhe3072`), required         | 3.0     |
| `DHX`                        | `group` (e.g. `dh_2048_256`), required       | 3.0     |
| `DSA`                        | only using [domain parameters](#domain-parameters) | 3.0 |
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | `seed`                          | 3.5     |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | `seed`                              | 3.5     |
| `SLH-DSA-SHA2-128s` and other variants | `seed`                             | 3.5     |

All supported parameters are described in the OpenSSL documentation of the algorithm
(e.g. [EVP_PKEY-EC](https://docs.openssl.org/3.0/man7/EVP_PKEY-EC/)).

**The `seed` of the ML-KEM, ML-DSA and SLH-DSA keys determines the private key so it has to be kept
secret.** It should not be set for generating unless the same key needs to be created again.

### Parameters

The parameters are passed as an array. The names are the same as the OpenSSL parameter names. The
most common ones are also defined as constants of the [`Param`](param.md) class.

The type of the value has to match the type of the parameter. It means that it has to be
`string` for strings and `int` or `bool` for numbers. Values are not converted. The parameters that
are not supported by the algorithm are not ignored and result in an exception with the list of the
supported ones. The parameters are not checked in any other way so it depends on OpenSSL how their
combinations are handled.

The integers of unlimited size (e.g. `n`, `e` and `d` of the RSA key, `p` of the DH key or `priv` of
the EC key) are binary strings in big endian. A small value can be also passed as `int`.

### Loading

The keys can be loaded from a file or string. The format is recognized automatically. It can be

- PEM or DER with any structure supported by OpenSSL (e.g. PKCS#8, PKCS#1 or SEC1)
- encrypted PEM or DER if it is a private key
- PKCS#12 if it is a private key

The data can contain other objects as well (e.g. a certificate). The first object of the requested
type is used. It has to be exactly that type so for example `PublicKey` cannot be loaded from
a private key (use [`PrivateKey::getPublicKey`](#privatekeygetpublickey)) or from a certificate.

The argument of the `load` methods is a path or URI with the `file` scheme. The relative path is
resolved in the same way as for any other PHP function and `open_basedir` is checked. The PHP stream
wrappers are not supported.

Any other URI is passed to the OpenSSL store. It means that it can be used for keys that are not in
a file if there is a provider with such store. For example the `pkcs11:` URIs are handled by
the PKCS#11 provider. If there is a file with the name that is the same as the URI, then the file is
used and `open_basedir` is checked for it. The providers have to be configured in the OpenSSL configuration file. Such URIs
must not be taken from an untrusted source.

### Static Methods

#### `PKey::getAlgorithms($aliases = false, $prefix = null)`

_**Description**_: Returns all key algorithms.

This static method returns a sorted list of all algorithms that are available in the loaded OpenSSL
providers. It can contain algorithms that are used only internally (e.g. `HMAC`). Some algorithms have
aliases (including object identifiers) that are returned if the `$aliases` parameter is `true`. The
`$prefix` allows filtering by the supplied prefix string.

##### *Parameters*

*aliases* : `bool` - whether to show aliases
*prefix* : `string` - prefix that is used for filtering of the result

##### *Throws*

This method does not throw any exception.

##### *Return value*

`array`: list of key algorithms

##### *Examples*

```php
print_r(\Crypto\PKey::getAlgorithms());
```

#### `PKey::hasAlgorithm($algorithm)`

_**Description**_: Finds out whether the supplied algorithm is supported

This static method checks if the supplied key algorithm is supported.

##### *Parameters*

*algorithm* : `string` - algorithm name

##### *Throws*

This method does not throw any exception.

##### *Return value*

`bool`: if the algorithm is supported, returns `true`, otherwise `false`

##### *Examples*

```php
if (\Crypto\PKey::hasAlgorithm('ML-KEM-768')) {
    // use ML-KEM
}
```

#### `PrivateKey::generate($algorithm, $params = [], $properties = null)`

_**Description**_: Generates a new private key.

The method generates a private key using the supplied [parameters](#algorithms).

##### *Parameters*

*algorithm* : `string` - the key algorithm name (e.g. `EC`)
*params* : `array` - the [parameters](#parameters) for generating
*properties* : `string` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PKEY_ALGORITHM_NOT_FOUND` - the key algorithm is not found
- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null byte
- `PKeyException::GENERATE_FAILED` - the generating failed which usually means that some required parameter is
missing or that its value is invalid

##### *Return value*

`PrivateKey`: the generated key

##### *Examples*

```php
$rsa = \Crypto\PrivateKey::generate('RSA', ['bits' => 3072]);
$ec = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$ed25519 = \Crypto\PrivateKey::generate('ED25519');
```

#### `PrivateKey::load($uri, $passphrase = null, $properties = null)`

_**Description**_: Loads a private key.

The method [loads](#loading) the private key from the file or from other location supported by OpenSSL.

##### *Parameters*

*uri* : `string` - path or URI of the [location](#loading)
*passphrase* : `string|callable` - passphrase or a callback without parameters that returns it. A string is always
used as the passphrase even if it is a name of a function. The callback is called only if the key is
encrypted.
*properties* : `string` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::FILE_NOT_ALLOWED` - the file is not allowed by `open_basedir`
- `PKeyException::LOAD_FAILED` - the location cannot be opened or read
- `PKeyException::KEY_NOT_FOUND` - there is no private key
- `PKeyException::PASSPHRASE_REQUIRED` - the key is encrypted and the passphrase is not set
- `PKeyException::PASSPHRASE_INVALID` - the passphrase or the value returned by the callback is not a string or
it is longer than 1024 bytes
- `PKeyException::KEY_DECRYPTION_FAILED` - the passphrase is wrong or the data are invalid

The wrong passphrase results in `KEY_NOT_FOUND` in rare cases (about 1 of 256 keys) because the usual
encryption of keys does not allow to recognize it reliably.

##### *Return value*

`PrivateKey`: the loaded key

##### *Examples*

```php
$key = \Crypto\PrivateKey::load('/path/to/key.pem');
$key = \Crypto\PrivateKey::load('/path/to/encrypted.pem', 'secret');
$key = \Crypto\PrivateKey::load('/path/to/encrypted.pem', function() {
    return getenv('KEY_PASSPHRASE');
});
```

#### `PrivateKey::fromString($data, $passphrase = null, $properties = null)`

_**Description**_: Creates a private key from the string.

The method [loads](#loading) the private key from the string in any supported format.

##### *Parameters*

*data* : `string` - the data with the key
*passphrase* : `string|callable` - passphrase or a callback without parameters that returns it. A string is always
used as the passphrase even if it is a name of a function. The callback is called only if the key is
encrypted.
*properties* : `string` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::DATA_LENGTH_HIGH` - the data length exceeds C INT_MAX
- `PKeyException::LOAD_FAILED` - the data cannot be processed (e.g. no provider matches the properties)
- `PKeyException::KEY_NOT_FOUND` - there is no private key in the data
- `PKeyException::PASSPHRASE_REQUIRED` - the key is encrypted and the passphrase is not set
- `PKeyException::PASSPHRASE_INVALID` - the passphrase or the value returned by the callback is not a string or
it is longer than 1024 bytes
- `PKeyException::KEY_DECRYPTION_FAILED` - the passphrase is wrong or the data are invalid

The wrong passphrase results in `KEY_NOT_FOUND` in rare cases (about 1 of 256 keys) because the usual
encryption of keys does not allow to recognize it reliably.

##### *Return value*

`PrivateKey`: the loaded key

##### *Examples*

```php
$key = \Crypto\PrivateKey::fromString($data, 'secret');
```

#### `PrivateKey::fromParams($algorithm, $params, $properties = null)`

_**Description**_: Creates a private key from the parameters.

The method creates the key from the [parameters](#parameters) that are the same as the ones returned by
[`PKey::getParams`](#pkeygetparams).

OpenSSL computes the missing public key for `X25519`, `X448`, `ED25519` and `ED448`. The public key
of the `EC` key is computed only by OpenSSL 4.0 and higher so `pub` should be always set. The method
does not check if the private and public key match. It can be done by [`PKey::check`](#pkeycheck).

##### *Parameters*

*algorithm* : `string` - the key algorithm name
*params* : `array` - the key parameters
*properties* : `string` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PKEY_ALGORITHM_NOT_FOUND` - the key algorithm is not found
- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null byte
- `PKeyException::IMPORT_FAILED` - some required parameter is missing or its value is invalid
- `PKeyException::PRIVATE_KEY_MISSING` - the parameters contain only the public key

##### *Return value*

`PrivateKey`: the created key

##### *Examples*

```php
$key = \Crypto\PrivateKey::fromParams('X25519', ['priv' => $raw_private_key]);
$key = \Crypto\PrivateKey::fromParams('EC', [
    'group' => 'P-256',
    'priv' => $private_value,
    'pub' => $encoded_point,
]);
```

#### `PublicKey::load($uri, $properties = null)`

_**Description**_: Loads a public key.

The method [loads](#loading) the public key from the file or from other location supported by OpenSSL.

##### *Parameters*

*uri* : `string` - path or URI of the [location](#loading)
*properties* : `string` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::FILE_NOT_ALLOWED` - the file is not allowed by `open_basedir`
- `PKeyException::LOAD_FAILED` - the location cannot be opened or read
- `PKeyException::KEY_NOT_FOUND` - there is no public key

##### *Return value*

`PublicKey`: the loaded key

##### *Examples*

```php
$key = \Crypto\PublicKey::load('/path/to/public.pem');
```

#### `PublicKey::fromString($data, $properties = null)`

_**Description**_: Creates a public key from the string.

The method [loads](#loading) the public key from the string in any supported format.

##### *Parameters*

*data* : `string` - the data with the key
*properties* : `string` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::DATA_LENGTH_HIGH` - the data length exceeds C INT_MAX
- `PKeyException::LOAD_FAILED` - the data cannot be processed (e.g. no provider matches the properties)
- `PKeyException::KEY_NOT_FOUND` - there is no public key in the data

##### *Return value*

`PublicKey`: the loaded key

##### *Examples*

```php
$key = \Crypto\PublicKey::fromString($data);
```

#### `PublicKey::fromParams($algorithm, $params, $properties = null)`

_**Description**_: Creates a public key from the parameters.

The method creates the key from the [parameters](#parameters) that are the same as the ones returned by
[`PKey::getParams`](#pkeygetparams) for the public key.

##### *Parameters*

*algorithm* : `string` - the key algorithm name
*params* : `array` - the key parameters
*properties* : `string` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PKEY_ALGORITHM_NOT_FOUND` - the key algorithm is not found
- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null byte
- `PKeyException::IMPORT_FAILED` - some required parameter is missing or its value is invalid
- `PKeyException::PUBLIC_KEY_MISSING` - the parameters do not contain the public key

##### *Return value*

`PublicKey`: the created key

##### *Examples*

```php
$key = \Crypto\PublicKey::fromParams('X25519', ['pub' => $raw_public_key]);
```

### Instance Methods

The `PKey` methods can be called on `PrivateKey` and `PublicKey` objects.

#### `PKey::getAlgorithmName()`

_**Description**_: Returns a key algorithm name.

It returns the name that is used by OpenSSL.

##### *Parameters*

This method has no parameters.

##### *Throws*

This method does not throw any exception.

##### *Return value*

`string`: The name of the key algorithm

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output EC
echo $key->getAlgorithmName();
```

#### `PKey::getProviderName()`

_**Description**_: Returns a name of the provider.

It returns the name of the OpenSSL provider that holds the key. It can be used for checking that the key
is for example in the PKCS#11 token.

##### *Parameters*

This method has no parameters.

##### *Throws*

This method does not throw any exception.

##### *Return value*

`string`: The name of the provider

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output default
echo $key->getProviderName();
```

#### `PKey::getBits()`

_**Description**_: Returns a size of the key.

It returns the cryptographic length of the key (e.g. size of the RSA modulus).

##### *Parameters*

This method has no parameters.

##### *Throws*

This method does not throw any exception.

##### *Return value*

`int`: The size in bits

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output 256
echo $key->getBits();
```

#### `PKey::getSecurityBits()`

_**Description**_: Returns a security strength of the key.

It returns the strength estimated by OpenSSL.

##### *Parameters*

This method has no parameters.

##### *Throws*

This method does not throw any exception.

##### *Return value*

`int`: The number of security bits

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output 128
echo $key->getSecurityBits();
```

#### `PKey::getParams()`

_**Description**_: Returns parameters of the key.

The method returns all [parameters](#parameters) that are necessary for creating of the key using
`fromParams`. **The result contains the private key if it is called on the `PrivateKey` object.**

##### *Parameters*

This method has no parameters.

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. it is in the PKCS#11 token)

##### *Return value*

`array`: The key parameters

##### *Examples*

```php
$private_key = \Crypto\PrivateKey::generate('X25519');
// it contains pub and priv
$params = $private_key->getParams();
// it contains only pub
$params = $private_key->getPublicKey()->getParams();
```

#### `PKey::getParam($name)`

_**Description**_: Returns a single parameter of the key.

The method returns the same value as [`PKey::getParams`](#pkeygetparams). In addition it can return
the parameters that are only informative (e.g. `qx` and `qy` with coordinates of the EC public key).

##### *Parameters*

*name* : `string` - name of the parameter

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_GET_FAILED` - the value cannot be obtained

##### *Return value*

`int|string|null`: The value or `null` if the key does not contain it (e.g. `priv` in the public key)

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$x = $key->getParam('qx');
$y = $key->getParam('qy');
```

#### `PKey::check()`

_**Description**_: Checks the key.

The method checks whether the key is valid. It checks the private key, public key and that they match if it
is called on `PrivateKey`. The checks depend on the algorithm and they can be slow (e.g. RSA
private key). The keys are not checked when they are created so it should be used for keys from an
untrusted source.

##### *Parameters*

This method has no parameters.

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation

##### *Return value*

`bool`: if the key is valid, returns `true`, otherwise `false`

##### *Examples*

```php
$key = \Crypto\PublicKey::fromString($data);
if (!$key->check()) {
    die('Invalid key');
}
```

#### `PKey::equals($key)`

_**Description**_: Compares the keys.

The method compares the public keys including the domain parameters. The private key is equal to
its public key. If the keys have a different algorithm, then they are not equal.

##### *Parameters*

*key* : `PKey` - the private or public key

##### *Throws*

This method does not throw any exception.

##### *Return value*

`bool`: if the keys are equal, returns `true`, otherwise `false`

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output bool(true)
var_dump($key->equals($key->getPublicKey()));
```

#### `PKey::getDomainParameters()`

_**Description**_: Returns domain parameters of the key.

The method returns a new object with the [domain parameters](#domain-parameters) of the key.

##### *Parameters*

This method has no parameters.

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::EXPORT_FAILED` - the parameters cannot be exported

##### *Return value*

`DomainParameters`: The domain parameters

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$other_key = $key->getDomainParameters()->generateKey();
```

#### `PrivateKey::getPublicKey()`

_**Description**_: Returns a public key.

The method returns a new object that contains only the public part of the key.

##### *Parameters*

This method has no parameters.

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PUBLIC_KEY_MISSING` - the private key was created without the public key
- `PKeyException::EXPORT_FAILED` - the public key cannot be exported

##### *Return value*

`PublicKey`: The public key

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
file_put_contents('/path/to/public.pem', $key->getPublicKey()->toPEM());
```

#### `PrivateKey::derive($peer, $params = [])`

_**Description**_: Derives a shared secret.

The method derives the shared secret from the private key and the public key of the other side. The other
side gets the same secret if it uses its private key and the public key of this side. It is supported by
the `X25519`, `X448`, `EC`, `DH` and `DHX` keys. Both keys must have the same algorithm and group.

**The result is the raw shared secret that should not be used directly as a key.** The key should be
derived from it using [`KDF`](kdf.md) (e.g. HKDF). The secret also does not prove who is the other side
so its public key has to be authenticated in some other way.

The parameters depend on the algorithm. `X25519` and `X448` have no parameters. The other ones support

- `pad` - whether to pad the DH secret to the size of the key. **It is disabled by default so the length
of the DH secret is not always the same** (about 1 of 256 secrets is shorter). It should be usually
enabled.
- `ecdh-cofactor-mode` - cofactor mode of the EC key (`1` to enable, `0` to disable and `-1` to use the
setting of the key)
- `kdf-type` - KDF that is applied to the secret. It is `X963KDF` for EC and `X942KDF-ASN1` for DH.
- `kdf-digest` - hash algorithm for the KDF
- `kdf-outlen` - length of the result in bytes
- `kdf-ukm` - user keying material (shared info)
- `cekalg` - algorithm of the key that is derived by `X942KDF-ASN1` (e.g. `AES-256-WRAP`)

**The `kdf-*` parameters are ignored by OpenSSL if `kdf-type` is not set** so the result is the raw
secret in such case.

##### *Parameters*

*peer* : `PublicKey` - public key of the other side
*params* : `array` - the [parameters](#parameters)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support deriving (e.g. RSA)
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the KDF) contains a null byte
- `PKeyException::PEER_KEY_INVALID` - the public key is invalid or it has a different algorithm or group
- `PKeyException::DERIVE_FAILED` - the parameters are invalid (e.g. unknown hash algorithm or missing
`kdf-outlen`) or the secret cannot be derived from the public key

##### *Return value*

`string`: The shared secret or the key if the KDF is used

##### *Examples*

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

#### `PrivateKey::decapsulate($ciphertext, $params = [])`

_**Description**_: Decapsulates a shared secret.

The method returns the shared secret that was encapsulated by
[`PublicKey::encapsulate`](#publickeyencapsulateparams--) using the public key that belongs to this
private key. The supported algorithms and parameters are described there.

**The returned value does not prove that the ciphertext is correct.** A changed ciphertext usually results
in a different secret and not in an exception. This is always the case for ML-KEM if the length of the
ciphertext is right. The difference is found out when the key derived from the secret is used for
authenticated decryption or MAC.

##### *Parameters*

*ciphertext* : `string` - the ciphertext from `Encapsulation`
*params* : `array` - the [parameters](#parameters)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm or the curve does not support decapsulation
- `PKeyException::PUBLIC_KEY_MISSING` - the private key does not contain the public key that is needed for
EC
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the `operation` contains a null byte
- `PKeyException::DECAPSULATE_FAILED` - the parameters or the ciphertext are invalid (e.g. it has a wrong
length)

##### *Return value*

`string`: The shared secret

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('RSA');
$encapsulation = $key->getPublicKey()->encapsulate();

$secret = $key->decapsulate($encapsulation->ciphertext);
var_dump($secret === $encapsulation->sharedSecret); // bool(true)
```

#### `PrivateKey::decrypt($data, $params = [])`

_**Description**_: Decrypts data.

The method decrypts the data that were encrypted by [`PublicKey::encrypt`](#publickeyencryptdata-params--)
using the public key that belongs to this private key. The supported algorithms and parameters are
described there. The parameters have to be the same as for encryption.

**The RSA decryption with the PKCS#1 v1.5 padding, which is the default, must not be used for data from an
untrusted source if it can be found out whether it failed.** It allows decrypting of other data (the
Bleichenbacher attack). OpenSSL 3.2 and higher protects from it by the implicit rejection. It means that
the result is random data and not an exception if the padding is invalid. OpenSSL 3.0 and 3.1 might not
support it. The OAEP padding should be used if it is possible.

##### *Parameters*

*data* : `string` - the encrypted data
*params* : `array` - the [parameters](#parameters)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support decryption (e.g. EC)
- `PKeyException::DATA_LENGTH_HIGH` - the data are too long
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::DECRYPT_FAILED` - the parameters or data are invalid or the data were encrypted for other
key

##### *Return value*

`string`: The decrypted data

##### *Examples*

```php
use Crypto\Param;
use Crypto\PrivateKey;

$key = PrivateKey::generate('RSA', [Param::BITS => 3072]);
$params = [Param::PAD_MODE => Param::PAD_MODE_OAEP, Param::DIGEST => 'sha256'];
$encrypted = $key->getPublicKey()->encrypt('data', $params);

echo $key->decrypt($encrypted, $params); // data
```

#### `PrivateKey::sign($data, $digest = null, $params = [])`

_**Description**_: Signs data.

The method returns the signature of the data. It can be verified using
[`PublicKey::verify`](#publickeyverifydata-signature-digest--null-params--) with the same digest and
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

The data are always the whole message and not its hash (except ML-DSA with `mu`). The algorithms without support for the digest
process the message on their own so the `digest` has to be `null`.

The parameters are

- `pad-mode` - RSA padding which is `pkcs1` (PKCS#1 v1.5, default) or `pss`. The `RSA-PSS` keys always use
`pss`. **OpenSSL ignores an unknown value and uses the default padding** so it is better to use the
`Param::PAD_MODE_*` constants.
- `saltlen` - length of the PSS salt. It has to be `string` with the number or `digest` (the size of the
digest), `max` (the maximal length) and `auto`. It can be set only together with `pad-mode` if the key is
`RSA`. The default for signing depends on the OpenSSL version so it should be set. The most protocols
(e.g. TLS 1.3) require `digest`. Verification accepts any length by default.
- `mgf1-digest` - hash algorithm for the PSS mask. It is the same as `digest` by default.
- `nonce-type` - `1` for the deterministic nonce (RFC 6979) and `0` for the random one (default)
- `instance` - `Ed25519ctx` and `Ed25519ph` for `ED25519` and `Ed448ph` for `ED448`
- `context-string` - context that has to be the same for verification. Its maximal length is 255. It needs
`instance` if the key is `ED25519`.
- `deterministic` - whether the signature of the same data is always the same. It is random by default.

The remaining parameters are described in the OpenSSL documentation of the algorithm (e.g.
[EVP_SIGNATURE-ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)).

The signature of `EC`, `DSA` and `SM2` is in the DER format and its length is not always the same.

##### *Parameters*

*data* : `string` - the data to sign
*digest* : `string` - the hash algorithm or `null` for the default one
*params* : `array` - the [parameters](#parameters)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support signing (e.g. X25519)
- `PKeyException::DIGEST_NOT_SUPPORTED` - the digest does not exist or it cannot be used with the key
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::SIGN_FAILED` - the parameters are invalid or the data cannot be signed (e.g. the RSA key is
too small for the digest)

##### *Return value*

`string`: The binary signature

##### *Examples*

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

#### `PrivateKey::toPEM($passphrase = null, $options = [])`

_**Description**_: Exports the private key to PEM.

The method returns the private key in the PEM format. **The key is encrypted only if the passphrase is
set.**

The options are

- `structure` - the output structure. It is `PrivateKeyInfo` (PKCS#8) by default. It can be changed to
`type-specific` for RSA (PKCS#1), EC (SEC1) and DSA keys.
- `cipher` - the cipher used for encryption. It is `AES-256-CBC` by default.

**The encryption does not protect a weak passphrase.** OpenSSL derives the key using PBKDF2 with only
2048 iterations and it is not possible to change it.

##### *Parameters*

*passphrase* : `string` - passphrase for encryption of the key
*options* : `array` - the export options

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null byte
- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. the structure is not supported by the algorithm)
- `PKeyException::PASSPHRASE_REQUIRED` - the `cipher` is set without the passphrase
- `PKeyException::ENCRYPTION_NOT_SUPPORTED` - the structure cannot be encrypted

##### *Return value*

`string`: The key in the PEM format

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$pem = $key->toPEM();
$encrypted_pem = $key->toPEM('long random passphrase');
```

#### `PrivateKey::toDER($passphrase = null, $options = [])`

_**Description**_: Exports the private key to DER.

The method returns the private key in the DER format. The parameters are the same as for
[`PrivateKey::toPEM`](#privatekeytopempassphrase--null-options--) but the `type-specific` structure
cannot be encrypted.

##### *Parameters*

*passphrase* : `string` - passphrase for encryption of the key
*options* : `array` - the export options

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null byte
- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. the structure is not supported by the algorithm)
- `PKeyException::PASSPHRASE_REQUIRED` - the `cipher` is set without the passphrase
- `PKeyException::ENCRYPTION_NOT_SUPPORTED` - the structure cannot be encrypted

##### *Return value*

`string`: The key in the DER format

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$der = $key->toDER();
```

#### `PublicKey::encapsulate($params = [])`

_**Description**_: Creates a shared secret and encapsulates it.

The method creates a new random secret and encapsulates it using the public key. The result contains
the secret and its ciphertext. The ciphertext is sent to the owner of the private key who gets the same
secret using [`PrivateKey::decapsulate`](#privatekeydecapsulateciphertext-params--). It is supported by
the following algorithms.

| Algorithm | Operation | OpenSSL |
|-----------|-----------|---------|
| `RSA` | `RSASVE` | 3.0 |
| `X25519`, `X448`, `EC` (`P-256`, `P-384` and `P-521`) | `DHKEM` | 3.2 |
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | | 3.5 |
| `X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | | 3.5 |

The `DHKEM` operation is defined in RFC 9180 (HPKE).

**The secret should not be used directly as a key if the algorithm is `RSA`.** It is a random number that
has the same size as the key so the key should be derived from it using [`KDF`](kdf.md) (e.g. HKDF). It is
also recommended for other algorithms because it allows binding of the key to the protocol and deriving of
more keys. The secret does not prove who encapsulated it.

The parameters are

- `operation` - type of the encapsulation (`RSASVE` or `DHKEM`). It is supported only by the algorithms
that have the operation in the table and it does not have to be set because each of them has just one. The
default is set by the extension if the used OpenSSL is older than 3.5 and does not have any.
- `ikme` - input that replaces the random data so the result is always the same. It is not supported
by RSA and by the algorithms that combine ML-KEM with X25519, X448 or EC. **It is only for tests with fixed
values and it must never be used for anything else because who knows it can get the secret.**

##### *Parameters*

*params* : `array` - the [parameters](#parameters)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm or the curve does not support encapsulation
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the `operation` contains a null byte
- `PKeyException::ENCAPSULATE_FAILED` - the parameters or the public key are invalid

##### *Return value*

`Encapsulation`: The object with the following properties that are readonly if PHP 8.1 or higher is used

- `ciphertext` : `string` - the encapsulated secret for the owner of the private key
- `sharedSecret` : `string` - the secret that must not be sent to the other side

The object cannot be serialized.

##### *Examples*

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

#### `PublicKey::encrypt($data, $params = [])`

_**Description**_: Encrypts data.

The method encrypts the data for the owner of the private key who decrypts them using
[`PrivateKey::decrypt`](#privatekeydecryptdata-params--). It is supported by the `RSA` and `SM2` keys. The
other ones can use [`PublicKey::encapsulate`](#publickeyencapsulateparams--) or
[`PrivateKey::derive`](#privatekeyderivepeer-params--).

RSA can encrypt only short data. The maximal length is the size of the key in bytes without 11 bytes for the
`pkcs1` padding and without 2 bytes and two lengths of the digest for the `oaep` padding (e.g. 190 bytes for
the 2048 bit key and SHA-256). Longer data should be encrypted using [`Cipher`](cipher.md) with a random key
that is encrypted by this method.

**The default padding for RSA is PKCS#1 v1.5 which should not be used in new applications.** The OAEP
padding should be selected using `pad-mode`. The other OAEP parameters are ignored by OpenSSL if it is
not selected.

The parameters for `RSA` are

- `pad-mode` - padding which is `pkcs1` (default), `oaep` or `none`. The last one needs data of the same
size as the key and it is not secure on its own.
- `digest` - hash algorithm for OAEP. **The default is `SHA1`** so it is better to set it (e.g. to
`sha256`).
- `mgf1-digest` - hash algorithm for the OAEP mask. It is the same as `digest` by default.
- `oaep-label` - label that has to be the same for decryption. It is empty by default.
- `digest-props`, `mgf1-properties` - property queries for fetching of the hash algorithms
- `implicit-rejection` - whether decryption returns random data if the `pkcs1` padding is invalid. It is
enabled by default and it should not be disabled. It is supported since OpenSSL 3.2.

The only useful parameter for `SM2` is `digest` (default `SM3`). The data cannot be empty.

##### *Parameters*

*data* : `string` - the data to encrypt
*params* : `array` - the [parameters](#parameters)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support encryption (e.g. EC)
- `PKeyException::DATA_LENGTH_HIGH` - the data length is higher than the maximal integer in C
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::ENCRYPT_FAILED` - the parameters are invalid or the data are too long for the key

##### *Return value*

`string`: The encrypted data

##### *Examples*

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

#### `PublicKey::verify($data, $signature, $digest = null, $params = [])`

_**Description**_: Verifies a signature.

The method checks the signature that was created by
[`PrivateKey::sign`](#privatekeysigndata-digest--null-params--). The supported algorithms and parameters are
described there. The digest and parameters have to be the same as for signing. They must not be taken from
the sender of the data without checking that they are allowed.

The result is always `false` if the signature is not valid. It does not matter whether it belongs to other
data or key or whether it has a wrong format or length. The exception is thrown only if the digest or
parameters cannot be used so the verification is not started at all.

##### *Parameters*

*data* : `string` - the signed data
*signature* : `string` - the binary signature
*digest* : `string` - the hash algorithm or `null` for the default one
*params* : `array` - the [parameters](#parameters)

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the algorithm does not support verifying (e.g. X25519)
- `PKeyException::DIGEST_NOT_SUPPORTED` - the digest does not exist or it cannot be used with the key
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. `pad-mode`) contains a null byte
- `PKeyException::VERIFY_FAILED` - the parameters are invalid

##### *Return value*

`bool`: `true` if the signature is valid, otherwise `false`

##### *Examples*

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

#### `PublicKey::toPEM($options = [])`

_**Description**_: Exports the public key to PEM.

The method returns the public key in the PEM format. The only option is `structure` that is
`SubjectPublicKeyInfo` by default. It can be changed to `type-specific` for RSA keys (PKCS#1).

##### *Parameters*

*options* : `array` - the export options

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null byte
- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. the structure is not supported by the algorithm)

##### *Return value*

`string`: The key in the PEM format

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$pem = $key->getPublicKey()->toPEM();
```

#### `PublicKey::toDER($options = [])`

_**Description**_: Exports the public key to DER.

The method returns the public key in the DER format. The only option is `structure` that is
`SubjectPublicKeyInfo` by default. It can be changed to `type-specific` for RSA keys (PKCS#1).

##### *Parameters*

*options* : `array` - the export options

##### *Throws*

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null byte
- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. the structure is not supported by the algorithm)

##### *Return value*

`string`: The key in the DER format

##### *Examples*

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$der = $key->getPublicKey()->toDER();
```

### Domain Parameters

The `DomainParameters` class contains the parameters that can be shared by more keys. They are
supported by the `DH`, `DHX` (X9.42 DH), `DSA` and `EC` algorithms. They are usually stored in their
own PEM file (e.g. `DH PARAMETERS`).

It is easier to use `group` for `DH`, `DHX` and `EC`. The `DomainParameters` class is needed for `DSA`
and for parameters received from someone else.

The methods work in the same way as the key methods with the same name.

| Method                                                                   | Description                                        |
|--------------------------------------------------------------------------|----------------------------------------------------|
| `DomainParameters::load($uri, $properties = null)`                       | [Loads](#loading) parameters from the file or other location |
| `DomainParameters::fromString($data, $properties = null)`                | Creates parameters from the string in PEM or DER   |
| `DomainParameters::fromParams($algorithm, $params, $properties = null)`  | Creates parameters from the array                  |
| `DomainParameters::generate($algorithm, $params = [], $properties = null)` | Generates new parameters                         |
| `DomainParameters::getAlgorithmName()`                                   | Returns the name of the key algorithm              |
| `DomainParameters::getParam($name)`                                      | Returns a single parameter                         |
| `DomainParameters::getParams()`                                          | Returns all parameters                             |
| `DomainParameters::check()`                                              | Checks if the parameters are valid (it can be slow) |
| `DomainParameters::equals($parameters)`                                  | Compares the parameters                            |
| `DomainParameters::generateKey()`                                        | Generates a new `PrivateKey`                       |
| `DomainParameters::toPEM()`                                              | Exports the parameters to PEM                      |
| `DomainParameters::toDER()`                                              | Exports the parameters to DER                      |

They throw `PKeyException` with the same codes. The `KEY_NOT_FOUND` code is used if there are no domain
parameters in the data and `OPERATION_NOT_SUPPORTED` if the algorithm has no domain parameters.

The PEM should be used for storing of the DHX and DSA parameters. Their DER has no information about
the type and it is the same structure of three integers in different order (`p`, `g`, `q` for DHX and
`p`, `q`, `g` for DSA). OpenSSL can only guess so the DSA parameters are loaded as DHX by OpenSSL 3 and
the DHX parameters without `seed` as DSA by OpenSSL 4. The `check` method returns `false` for
such parameters.

OpenSSL generates the DSA parameters that have `pbits` lower than 2048 according to FIPS 186-2. If they are
copied using `getParams` and `fromParams`, then `check` returns `false` because that information is
lost. It does not happen if `type` is set to `fips186_4` or if the PEM is used.

##### *Examples*

```php
// DSA key
$params = \Crypto\DomainParameters::generate('DSA', ['pbits' => 2048, 'qbits' => 256]);
$key = $params->generateKey();

// DH key with the parameters from the file
$params = \Crypto\DomainParameters::load('/path/to/dhparam.pem');
if (!$params->check()) {
    die('Invalid parameters');
}
$key = $params->generateKey();
```
