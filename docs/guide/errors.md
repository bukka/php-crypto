# Errors

All errors in the class methods are reported by throwing an exception. The only exception
is [the stream](streams.md#errors) that emits warnings.

Each class has its own exception class (e.g. `HashException` for `Hash`) that extends
[`CryptoException`](../reference/cryptoexception.md). The classes for keys (`PrivateKey`,
`PublicKey` and `DomainParameters`) share `PKeyException`. The code of the exception is one of its
constants and the message describes what failed. The codes that can be thrown by a method are listed
in its documentation.

```php
try {
    $hash = new \Crypto\Hash('unknown');
}
catch (\Crypto\HashException $e) {
    if ($e->getCode() === \Crypto\HashException::HASH_ALGORITHM_NOT_FOUND) {
        // the algorithm is not supported
    }
    echo $e->getMessage();
}
```

## OpenSSL errors

If the exception was caused by OpenSSL, then the details can be found in the OpenSSL errors. They
are returned by
[`CryptoException::getOpenSSLErrors`](../reference/cryptoexception.md#cryptoexceptiongetopensslerrors)
as a list of [`OpenSSLError`](../reference/opensslerror.md) objects.

## OpenSSL error queue

The OpenSSL error queue is shared with other extensions that use OpenSSL (e.g. openssl). It is
cleared before each operation that can fail and all errors are removed from it when the exception is
thrown. It means that the errors from this extension are never returned by `openssl_error_string`
and errors from other extensions are never returned by `CryptoException::getOpenSSLErrors`.
