## Exceptions

All errors in the class methods are reported by throwing an exception. The only exception
is [the stream](streams.md) that emits warnings.

Each class has its own exception class (e.g. `HashException` for `Hash`) that extends
`CryptoException`. The code of the exception is one of its constants and
the message describes what failed. If it was caused by OpenSSL, then the
details can be found in OpenSSL errors.

### Instance Methods

#### `CryptoException::getOpenSSLErrors()`

_**Description**_: Returns OpenSSL errors that caused the exception.

This method returns errors that OpenSSL emitted during the call that threw the exception.
There can be more of them because each layer of OpenSSL can add its own error. They are sorted
from the oldest one so the first one is usually the actual reason.

The errors are meant for logging and debugging. They can differ between OpenSSL versions so
the application logic should depend only on the exception class and code.

##### *Parameters*

This method has no parameters.

##### *Throws*

This method does not throw any exception.

##### *Return value*

`array`: list of [`OpenSSLError`](#opensslerror) objects. It is empty if the exception was not
caused by OpenSSL (e.g. the method cannot be called in the current state) or if OpenSSL did
not emit any error.

##### *Examples*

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

### OpenSSLError

The final class `OpenSSLError` represents a single error from the OpenSSL error queue. It has
the following public properties that are read-only since PHP 8.1:

- `code` : `int` - the error code that contains library and reason codes
- `message` : `string` - the error formatted by OpenSSL including the code in hex format
- `library` : `string` - the name of the OpenSSL library (e.g. `Provider routines`)
- `reason` : `string` - the reason of the error (e.g. `bad decrypt`)
- `data` : `string` - the additional data (e.g. the name of the algorithm that was not found)
- `function` : `string` - the name of the OpenSSL function
- `file` : `string` - the OpenSSL source file
- `line` : `int` - the line in the OpenSSL source file

The string is empty if the information is not available.

### OpenSSL error queue

The OpenSSL error queue is shared with other extensions that use OpenSSL (e.g. openssl). It is cleared
before each operation that can fail and all errors are removed from it when the exception
is thrown. It means that the errors from this extension are never returned by
`openssl_error_string` and errors from other extensions are never returned by
`CryptoException::getOpenSSLErrors`.
