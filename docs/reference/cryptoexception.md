# CryptoException

The `CryptoException` class is the parent of all exception classes of the extension
(`Base64Exception`, `CipherException`, `HashException`, `KDFException`, `MACException`,
`PKeyException` and `RandException`). It extends `Exception`. See [Errors](../guide/errors.md) for
the description of the error handling.

| Method | Description |
|---|---|
| [`CryptoException::getOpenSSLErrors`](#cryptoexceptiongetopensslerrors) | Returns OpenSSL errors that caused the exception. |

## CryptoException::getOpenSSLErrors

Returns OpenSSL errors that caused the exception.

```php
final public CryptoException::getOpenSSLErrors(): array
```

This method returns errors that OpenSSL emitted during the call that threw the exception.
There can be more of them because each layer of OpenSSL can add its own error. They are sorted
from the oldest one so the first one is usually the actual reason.

The errors are meant for logging and debugging. They can differ between OpenSSL versions so
the application logic should depend only on the exception class and code.

### Parameters

This method has no parameters.

### Return value

List of [`OpenSSLError`](opensslerror.md) objects. It is empty if the exception was not
caused by OpenSSL (e.g. the method cannot be called in the current state) or if OpenSSL did
not emit any error.

### Errors

This method does not throw any exception.

### Examples

```php
try {
    $mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'unknown']);
}
catch (\Crypto\CryptoException $e) {
    // Initialization of MAC algorithm 'HMAC' failed (invalid key or parameters)
    echo $e->getMessage() . PHP_EOL;
    foreach ($e->getOpenSSLErrors() as $error) {
        // error:0308010C:digital envelope routines::unsupported
        echo $error->message . PHP_EOL;
        // Global default library context, Algorithm (unknown : 0), Properties (<null>)
        echo $error->data . PHP_EOL;
    }
}
```
