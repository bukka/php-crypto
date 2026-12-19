# OpenSSLError

The `OpenSSLError` class represents a single error from the OpenSSL error queue. The objects are
returned by
[`CryptoException::getOpenSSLErrors`](cryptoexception.md#cryptoexceptiongetopensslerrors). The class
is final and it has no methods.

```php
final class OpenSSLError
{
    public readonly int $code;
    public readonly string $message;
    public readonly string $library;
    public readonly string $reason;
    public readonly string $data;
    public readonly string $function;
    public readonly string $file;
    public readonly int $line;
}
```

## Properties

The properties are read-only since PHP 8.1. The string is empty if the information is not available.

- `$code` - the error code that contains library and reason codes
- `$message` - the error formatted by OpenSSL including the code in hex format
- `$library` - the name of the OpenSSL library (e.g. `Provider routines`)
- `$reason` - the reason of the error (e.g. `bad decrypt`)
- `$data` - the additional data (e.g. the name of the algorithm that was not found)
- `$function` - the name of the OpenSSL function
- `$file` - the OpenSSL source file
- `$line` - the line in the OpenSSL source file
