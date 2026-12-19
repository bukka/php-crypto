# Encapsulation

The `Encapsulation` class is the result of
[`PublicKey::encapsulate`](publickey.md#publickeyencapsulate). It contains the shared secret and its
ciphertext. The class is final, it has no methods and its objects cannot be created in any other
way. They cannot be serialized.

```php
final class Encapsulation
{
    public readonly string $ciphertext;
    public readonly string $sharedSecret;
}
```

## Properties

The properties are read-only if PHP 8.1 or higher is used.

- `$ciphertext` - the encapsulated secret for the owner of the private key who gets the secret using
  [`PrivateKey::decapsulate`](privatekey.md#privatekeydecapsulate)
- `$sharedSecret` - the secret that must not be sent to the other side
