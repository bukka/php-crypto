# PKey

The `PKey` class is the abstract parent of [`PrivateKey`](privatekey.md) and
[`PublicKey`](publickey.md). It contains the methods that are common for both so they can be called
on `PrivateKey` and `PublicKey` objects.

See [Keys](../guide/keys.md) for the description of algorithms, parameters and loading. All errors
are reported using `PKeyException`.

| Method | Description |
|---|---|
| [`PKey::getAlgorithms`](#pkeygetalgorithms) | Returns all key algorithms. |
| [`PKey::hasAlgorithm`](#pkeyhasalgorithm) | Finds out whether the supplied algorithm is supported. |
| [`PKey::getAlgorithmName`](#pkeygetalgorithmname) | Returns a key algorithm name. |
| [`PKey::getProviderName`](#pkeygetprovidername) | Returns a name of the provider. |
| [`PKey::getBits`](#pkeygetbits) | Returns a size of the key. |
| [`PKey::getSecurityBits`](#pkeygetsecuritybits) | Returns a security strength of the key. |
| [`PKey::getParams`](#pkeygetparams) | Returns parameters of the key. |
| [`PKey::getParam`](#pkeygetparam) | Returns a single parameter of the key. |
| [`PKey::check`](#pkeycheck) | Checks the key. |
| [`PKey::equals`](#pkeyequals) | Compares the keys. |
| [`PKey::getDomainParameters`](#pkeygetdomainparameters) | Returns domain parameters of the key. |

## PKey::getAlgorithms

Returns all key algorithms.

```php
public static PKey::getAlgorithms(bool $aliases = false, string $prefix = ?): array
```

This static method returns a sorted list of all algorithms that are available in the loaded OpenSSL
providers. It can contain algorithms that are used only internally (e.g. `HMAC`). Some algorithms
have aliases (including object identifiers) that are returned if the `$aliases` parameter is `true`.
The `$prefix` allows filtering by the supplied prefix string.

### Parameters

- `$aliases` - whether to show aliases
- `$prefix` - prefix that is used for filtering of the result

### Return value

List of key algorithms.

### Errors

This method does not throw any exception.

### Examples

```php
print_r(\Crypto\PKey::getAlgorithms());
```

## PKey::hasAlgorithm

Finds out whether the supplied algorithm is supported.

```php
public static PKey::hasAlgorithm(string $algorithm): bool
```

This static method checks if the supplied key algorithm is supported.

### Parameters

- `$algorithm` - algorithm name

### Return value

If the algorithm is supported, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
if (\Crypto\PKey::hasAlgorithm('ML-KEM-768')) {
    // use ML-KEM
}
```

## PKey::getAlgorithmName

Returns a key algorithm name.

```php
final public PKey::getAlgorithmName(): string
```

It returns the name that is used by OpenSSL.

### Parameters

This method has no parameters.

### Return value

The name of the key algorithm.

### Errors

This method does not throw any exception.

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output EC
echo $key->getAlgorithmName();
```

## PKey::getProviderName

Returns a name of the provider.

```php
final public PKey::getProviderName(): string
```

It returns the name of the OpenSSL provider that holds the key. It can be used for checking that the
key is for example in the PKCS#11 token.

### Parameters

This method has no parameters.

### Return value

The name of the provider.

### Errors

This method does not throw any exception.

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output default
echo $key->getProviderName();
```

## PKey::getBits

Returns a size of the key.

```php
final public PKey::getBits(): int
```

It returns the cryptographic length of the key (e.g. size of the RSA modulus).

### Parameters

This method has no parameters.

### Return value

The size in bits.

### Errors

This method does not throw any exception.

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output 256
echo $key->getBits();
```

## PKey::getSecurityBits

Returns a security strength of the key.

```php
final public PKey::getSecurityBits(): int
```

It returns the strength estimated by OpenSSL.

### Parameters

This method has no parameters.

### Return value

The number of security bits.

### Errors

This method does not throw any exception.

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output 128
echo $key->getSecurityBits();
```

## PKey::getParams

Returns parameters of the key.

```php
final public PKey::getParams(): array
```

The method returns all [parameters](../guide/keys.md#parameters) that are necessary for creating of
the key using `fromParams`. **The result contains the private key if it is called on the
`PrivateKey` object.**

### Parameters

This method has no parameters.

### Return value

The key parameters.

### Errors

It can throw `PKeyException` with code

- `PKeyException::EXPORT_FAILED` - the key cannot be exported (e.g. it is in the PKCS#11 token)

### Examples

```php
$private_key = \Crypto\PrivateKey::generate('X25519');
// it contains pub and priv
$params = $private_key->getParams();
// it contains only pub
$params = $private_key->getPublicKey()->getParams();
```

## PKey::getParam

Returns a single parameter of the key.

```php
final public PKey::getParam(string $name): int|string|null
```

The method returns the same value as [`PKey::getParams`](#pkeygetparams). In addition it can return
the parameters that are only informative (e.g. `qx` and `qy` with coordinates of the EC public key).

### Parameters

- `$name` - name of the parameter

### Return value

The value or `null` if the key does not contain it (e.g. `priv` in the public key).

### Errors

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_GET_FAILED` - the value cannot be obtained

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$x = $key->getParam('qx');
$y = $key->getParam('qy');
```

## PKey::check

Checks the key.

```php
final public PKey::check(): bool
```

The method checks whether the key is valid. It checks the private key, public key and that they
match if it is called on `PrivateKey`. The checks depend on the algorithm and they can be slow (e.g.
RSA private key). The keys are not checked when they are created so it should be used for keys from
an untrusted source.

### Parameters

This method has no parameters.

### Return value

If the key is valid, returns `true`, otherwise `false`.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation

### Examples

```php
$key = \Crypto\PublicKey::fromString($data);
if (!$key->check()) {
    die('Invalid key');
}
```

## PKey::equals

Compares the keys.

```php
final public PKey::equals(PKey $key): bool
```

The method compares the public keys including the domain parameters. The private key is equal to
its public key. If the keys have a different algorithm, then they are not equal.

### Parameters

- `$key` - the private or public key

### Return value

If the keys are equal, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
// this will output bool(true)
var_dump($key->equals($key->getPublicKey()));
```

## PKey::getDomainParameters

Returns domain parameters of the key.

```php
final public PKey::getDomainParameters(): DomainParameters
```

The method returns a new object with the [domain parameters](domainparameters.md) of the key.

### Parameters

This method has no parameters.

### Return value

The domain parameters.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::EXPORT_FAILED` - the parameters cannot be exported

### Examples

```php
$key = \Crypto\PrivateKey::generate('EC', ['group' => 'P-256']);
$other_key = $key->getDomainParameters()->generateKey();
```
