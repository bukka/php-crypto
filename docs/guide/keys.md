# Keys

The keys are represented by the following classes:

- [`PrivateKey`](../reference/privatekey.md) - private key that also contains the public key
- [`PublicKey`](../reference/publickey.md) - public key
- [`PKey`](../reference/pkey.md) - abstract parent of `PrivateKey` and `PublicKey` with the methods
  that are common for both
- [`Encapsulation`](../reference/encapsulation.md) - result of
  [`PublicKey::encapsulate`](../reference/publickey.md#publickeyencapsulate)
- [`DomainParameters`](../reference/domainparameters.md) - parameters shared by more keys (DH, DSA
  and EC). It is not a key so it does not extend `PKey`.

They are wrappers of the OpenSSL `EVP_PKEY` API so they support all key algorithms that are provided
by the used OpenSSL version.

The objects are created by static methods. They never change and they can be cloned but not
serialized. The operator `==` is `true` only for the same object. The keys should be compared using
[`PKey::equals`](../reference/pkey.md#pkeyequals).

All errors are reported using `PKeyException`.

## Operations

| Operation | Methods |
|---|---|
| Generating | [`PrivateKey::generate`](../reference/privatekey.md#privatekeygenerate), [`DomainParameters::generateKey`](../reference/domainparameters.md#domainparametersgeneratekey) |
| Loading | [`PrivateKey::load`](../reference/privatekey.md#privatekeyload), [`PrivateKey::fromString`](../reference/privatekey.md#privatekeyfromstring), [`PublicKey::load`](../reference/publickey.md#publickeyload), [`PublicKey::fromString`](../reference/publickey.md#publickeyfromstring) |
| Export | [`PrivateKey::toPEM`](../reference/privatekey.md#privatekeytopem), [`PrivateKey::toDER`](../reference/privatekey.md#privatekeytoder), [`PublicKey::toPEM`](../reference/publickey.md#publickeytopem), [`PublicKey::toDER`](../reference/publickey.md#publickeytoder) |
| Parameters | [`PrivateKey::fromParams`](../reference/privatekey.md#privatekeyfromparams), [`PublicKey::fromParams`](../reference/publickey.md#publickeyfromparams), [`PKey::getParams`](../reference/pkey.md#pkeygetparams), [`PKey::getParam`](../reference/pkey.md#pkeygetparam) |
| Signatures | [`PrivateKey::sign`](../reference/privatekey.md#privatekeysign), [`PublicKey::verify`](../reference/publickey.md#publickeyverify) |
| Encryption | [`PublicKey::encrypt`](../reference/publickey.md#publickeyencrypt), [`PrivateKey::decrypt`](../reference/privatekey.md#privatekeydecrypt) |
| Deriving of the shared secret | [`PrivateKey::derive`](../reference/privatekey.md#privatekeyderive) |
| Encapsulation of the shared secret | [`PublicKey::encapsulate`](../reference/publickey.md#publickeyencapsulate), [`PrivateKey::decapsulate`](../reference/privatekey.md#privatekeydecapsulate) |

## Algorithms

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
| `DSA`                        | only using [domain parameters](../reference/domainparameters.md) | 3.0 |
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | `seed`                          | 3.5     |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | `seed`                              | 3.5     |
| `SLH-DSA-SHA2-128s` and other variants | `seed`                             | 3.5     |

All supported parameters are described in the OpenSSL documentation of the algorithm
(e.g. [EVP_PKEY-EC](https://docs.openssl.org/3.0/man7/EVP_PKEY-EC/)).

**The `seed` of the ML-KEM, ML-DSA and SLH-DSA keys determines the private key so it has to be kept
secret.** It should not be set for generating unless the same key needs to be created again.

## Parameters

The parameters are passed as an array. The names are the same as the OpenSSL parameter names. The
most common ones are also defined as constants of the [`Param`](../reference/param.md) class.

The type of the value has to match the type of the parameter. It means that it has to be
`string` for strings and `int` or `bool` for numbers. Values are not converted. The parameters that
are not supported by the algorithm are not ignored and result in an exception with the list of the
supported ones. The parameters are not checked in any other way so it depends on OpenSSL how their
combinations are handled.

The integers of unlimited size (e.g. `n`, `e` and `d` of the RSA key, `p` of the DH key or `priv` of
the EC key) are binary strings in big endian. A small value can be also passed as `int`.

## Loading

The keys can be loaded from a file or string. The format is recognized automatically. It can be

- PEM or DER with any structure supported by OpenSSL (e.g. PKCS#8, PKCS#1 or SEC1)
- encrypted PEM or DER if it is a private key
- PKCS#12 if it is a private key

The data can contain other objects as well (e.g. a certificate). The first object of the requested
type is used. It has to be exactly that type so for example `PublicKey` cannot be loaded from a
private key (use [`PrivateKey::getPublicKey`](../reference/privatekey.md#privatekeygetpublickey)) or
from a certificate.

The argument of the `load` methods is a path or URI with the `file` scheme. The relative path is
resolved in the same way as for any other PHP function and `open_basedir` is checked. The PHP stream
wrappers are not supported.

Any other URI is passed to the OpenSSL store. It means that it can be used for keys that are not in
a file if there is a provider with such store. For example the `pkcs11:` URIs are handled by the
PKCS#11 provider. If there is a file with the name that is the same as the URI, then the file is
used and `open_basedir` is checked for it. The providers have to be configured in the OpenSSL
configuration file. Such URIs must not be taken from an untrusted source.

### PKCS#11

The keys on a PKCS#11 token (HSM, smart card) can be used if the
[PKCS#11 provider](https://github.com/latchset/pkcs11-provider) is installed and loaded in the
OpenSSL configuration file together with the default provider:

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
pkcs11-module-path = /usr/lib/softhsm/libsofthsm2.so
activate = 1
```

```php
$key = Crypto\PrivateKey::load('pkcs11:token=mytoken;object=mykey;type=private', $pin);
$signature = $key->sign($data, 'SHA256');
```

The PIN is the passphrase (a string or a callback) or the `pin-value` attribute of the URI. There
are differences from the keys in files:

- The private key does not leave the token so it cannot be exported (`toPEM`, `toDER` and
  `getParams` fail). The operations are executed by the token and it depends on the token which
  algorithms and parameters are supported. The public key can be exported and it is returned by
  `getPublicKey` as a key of the default provider.
- The token stays logged in until the end of the process once the right PIN is supplied. It means
  that the PIN is not requested and not checked for the other keys that are loaded later by the same
  process (e.g. by the next requests that are handled by the same PHP-FPM worker).
- If the PIN is needed and not supplied, the exception with the code `PASSPHRASE_REQUIRED` is
  thrown. The provider would ask for it on the terminal but the extension replaces the default user
  interface of OpenSSL for the whole process so that nothing is ever read from the terminal or the
  standard input. The same code is used if an operation with the key or generating of a key fails
  after the provider asked for the PIN.
- The key that requires the PIN for each operation (`CKA_ALWAYS_AUTHENTICATE`) can be used only if
  the provider knows the PIN. It has to be configured in the section of the provider in the OpenSSL
  configuration file either by `pkcs11-module-cache-pins = cache` (the PIN that is supplied when
  the key is loaded is remembered) or by `pkcs11-module-token-pin`.
- The wrong PIN cannot be distinguished from a key that does not exist so the code of the exception
  is `KEY_NOT_FOUND`. The failed attempts are counted by the token and it can be locked.
- The key can be generated on the token if `provider=pkcs11` is used as the properties. The label,
  the identifier and the PIN can be set by the `pkcs11_uri` parameter:

```php
$key = Crypto\PrivateKey::generate('EC', [
    'group' => 'P-256',
    'pkcs11_uri' => 'pkcs11:object=mykey;id=%01?pin-value=1234',
], 'provider=pkcs11');
```
