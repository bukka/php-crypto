# PHP Crypto

The php-crypto is an objective wrapper for OpenSSL Crypto library. It requires PHP 7.4 or higher
and OpenSSL 3.0 or higher.

The extension is still in development so the API is not stabilized yet.

## Guide

- [Installation](guide/installation.md)
- [Keys](guide/keys.md) - algorithms, parameters, loading and operations of the keys
- [Streams](guide/streams.md) - the `crypto.file://` stream with cipher filters
- [Errors](guide/errors.md) - exceptions and OpenSSL errors

## Reference

All classes are defined in namespace `Crypto`.

| Class | Description |
|---|---|
| [`Base64`](reference/base64.md) | Base64 encoding and decoding |
| [`Cipher`](reference/cipher.md) | Encryption and decryption including AEAD |
| [`Hash`](reference/hash.md) | Message digests |
| [`MAC`](reference/mac.md) | Message authentication codes |
| [`KDF`](reference/kdf.md) | Key derivation functions |
| [`Rand`](reference/rand.md) | Random data |
| [`PrivateKey`](reference/privatekey.md) | Private key |
| [`PublicKey`](reference/publickey.md) | Public key |
| [`PKey`](reference/pkey.md) | Abstract parent of `PrivateKey` and `PublicKey` |
| [`DomainParameters`](reference/domainparameters.md) | Parameters shared by more keys (DH, DSA and EC) |
| [`Encapsulation`](reference/encapsulation.md) | Result of the encapsulation of the shared secret |
| [`Param`](reference/param.md) | Constants with names of the OpenSSL parameters |
| [`CryptoException`](reference/cryptoexception.md) | Parent of all exception classes |
| [`OpenSSLError`](reference/opensslerror.md) | Error from the OpenSSL error queue |

Each of the base classes has an exception class that has the same name and `Exception` suffix
(e.g. `Hash` class has `HashException`). The classes for keys (`PrivateKey`, `PublicKey` and
`DomainParameters`) share `PKeyException`. See [Errors](guide/errors.md) for more details.

## Examples

The examples can be found in [the examples directory](../examples).
