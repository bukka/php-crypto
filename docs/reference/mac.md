# MAC

The `MAC` class provides functions for creating a message authentication code
from a supplied key and block of data. It is a wrapper of the OpenSSL `EVP_MAC`
API so it supports all algorithms that are provided by the used OpenSSL version.

The class is final and its objects can be cloned but not serialized.

| Method | Description |
|---|---|
| [`MAC::getAlgorithms`](#macgetalgorithms) | Returns all MAC algorithms. |
| [`MAC::hasAlgorithm`](#machasalgorithm) | Finds out whether the supplied algorithm is supported. |
| [`MAC::__construct`](#mac__construct) | Creates a new `MAC` object and initializes it with the key. |
| [`MAC::__clone`](#mac__clone) | Clones the object including its current state. |
| [`MAC::digest`](#macdigest) | Returns a MAC in binary encoding. |
| [`MAC::getAlgorithmName`](#macgetalgorithmname) | Returns a MAC algorithm name. |
| [`MAC::getBlockSize`](#macgetblocksize) | Returns a MAC block size in bytes. |
| [`MAC::getSize`](#macgetsize) | Returns a MAC output size in bytes. |
| [`MAC::hexdigest`](#machexdigest) | Returns a MAC in hex encoding. |
| [`MAC::update`](#macupdate) | Updates the MAC object with supplied data. |

## Parameters

Most of the algorithms have got parameters that are passed to the constructor as
an array. The names are the same as the OpenSSL parameter names. The most common
ones are also defined as constants of the [`Param`](param.md) class. The following
table contains the most common algorithms.

| Algorithm                  | Required parameters | Optional parameters           |
|----------------------------|---------------------|-------------------------------|
| `HMAC`                     | `digest`            |                               |
| `CMAC`                     | `cipher` (CBC mode) |                               |
| `GMAC`                     | `cipher` (GCM mode), `iv` |                         |
| `KMAC128`, `KMAC256`       |                     | `size`, `custom`, `xof`       |
| `BLAKE2BMAC`, `BLAKE2SMAC` |                     | `size`, `custom`, `salt`      |
| `SIPHASH`                  |                     | `size`, `c-rounds`, `d-rounds` |
| `POLY1305`                 |                     |                               |

All supported parameters are described in the OpenSSL documentation of the algorithm
(e.g. [EVP_MAC-HMAC](https://docs.openssl.org/3.0/man7/EVP_MAC-HMAC/)).

The type of the value has to match the type of the parameter. It means that it has to be
`string` for strings and `int` or `bool` for numbers. Values are not converted. The
parameters that are not supported by the algorithm are not ignored and result in
an exception.

The following parameters cannot be used: `key`, because it is an argument of the constructor,
and `digest-noinit`, `digest-oneshot` and `tls-data-size`, because they are meant just for
the TLS implementation in OpenSSL.

**GMAC and Poly1305 are not secure if more messages are authenticated with the same key and
IV (GMAC) or with the same key (Poly1305).**

## Verification

The received MAC should be always compared in constant time using
[`hash_equals`](https://www.php.net/hash_equals).

```php
$mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
if (!hash_equals($mac->update($data)->digest(), $received_digest)) {
    die('Invalid MAC');
}
```

## Migration from HMAC and CMAC

The `HMAC` and `CMAC` classes were removed in version 0.4.0 and `MAC` no longer extends
[`Hash`](hash.md).

```php
// before
$hmac = new \Crypto\HMAC($key, 'sha256');
$cmac = new \Crypto\CMAC($key, 'aes-128-cbc');

// after
$hmac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
$cmac = new \Crypto\MAC('CMAC', $key, ['cipher' => 'aes-128-cbc']);
```

The other differences are:

- The object cannot be used for another message after calling `MAC::digest` or `MAC::hexdigest`. A
  new object has to be created or the object has to be cloned before the first update.
- `MAC::getAlgorithmName` returns name of the MAC algorithm (e.g. `HMAC`) and not name of the hash
  or cipher algorithm.
- `MACException` does not extend `HashException` and it is used for all MAC errors.
- `MACException::KEY_LENGTH_INVALID` was replaced by `MACException::INIT_FAILED`.

## MAC::getAlgorithms

Returns all MAC algorithms.

```php
public static MAC::getAlgorithms(bool $aliases = false, string $prefix = ?): array
```

This static method returns a sorted list of all algorithms that are available in
the loaded OpenSSL providers. Some algorithms have aliases (including object identifiers)
that are returned if the `$aliases` parameter is `true`. The `$prefix` allows filtering by
the supplied prefix string.

### Parameters

- `$aliases` - whether to show aliases
- `$prefix` - prefix that is used for filtering of the result

### Return value

List of supported MAC algorithms.

### Errors

This method does not throw any exception.

### Examples

```php
print_r(\Crypto\MAC::getAlgorithms());
```

## MAC::hasAlgorithm

Finds out whether the supplied algorithm is supported.

```php
public static MAC::hasAlgorithm(string $algorithm): bool
```

This static method checks if the supplied MAC algorithm is supported.

### Parameters

- `$algorithm` - algorithm name

### Return value

If the algorithm is supported, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
if (\Crypto\MAC::hasAlgorithm('KMAC256')) {
    // use KMAC256
}
```

## MAC::__construct

Creates a new `MAC` object and initializes it with the key.

```php
public MAC::__construct(string $algorithm, string $key, array $params = [])
```

The constructor checks if the algorithm is found and if it supports all supplied
parameters. Then it initializes the algorithm with the key and parameters. If any of that
fails, then `MACException` is thrown.

### Parameters

- `$algorithm` - the MAC algorithm name (e.g. `HMAC`, `CMAC`)
- `$key` - the key
- `$params` - the [algorithm parameters](#parameters)

### Return value

New instance of the `MAC` class.

### Errors

It can throw `MACException` with code

- `MACException::MAC_ALGORITHM_NOT_FOUND` - the supplied algorithm is not found
- `MACException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `MACException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `MACException::PARAM_VALUE_INVALID` - the name of the hash or cipher algorithm contains a null
  byte
- `MACException::IV_REQUIRED` - the algorithm requires `iv` parameter
- `MACException::INIT_FAILED` - the initialization failed which means that the key length or some
  parameter value is invalid, or that a required parameter is missing

### Examples

```php
$key = \Crypto\Rand::generate(32);

$hmac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);

$cmac = new \Crypto\MAC('CMAC', $key, ['cipher' => 'aes-256-cbc']);

$gmac = new \Crypto\MAC('GMAC', $key, [
    'cipher' => 'aes-256-gcm',
    'iv' => \Crypto\Rand::generate(12),
]);

$kmac = new \Crypto\MAC('KMAC256', $key, ['size' => 32, 'custom' => 'My App']);
```

If the parameters are passed by user, then it might be a good idea to
wrap it in a try/catch block:
```php
try {
    $mac = new \Crypto\MAC('HMAC', $key, ['digest' => $hash_algorithm]);
}
catch (\Crypto\MACException $e) {
    echo $e->getMessage();
}
```

## MAC::__clone

Clones the object including its current state.

It can be used for creating MACs of more messages that start with the same data or of more
messages with the same key. It should not be used for the latter if the algorithm is
GMAC or Poly1305.

### Errors

It can throw `MACException` with code

- `MACException::CLONE_FAILED` - the algorithm does not support cloning which is the case for GMAC
  before OpenSSL 3.0.13 and 3.1.5

### Examples

```php
$mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
foreach ($messages as $message) {
    echo (clone $mac)->update($message)->hexdigest() . PHP_EOL;
}
```

## MAC::digest

Returns a MAC in binary encoding.

```php
public MAC::digest(): string
```

This method returns a binary message authentication code and finalizes the object.
It means that `MAC::update`, `MAC::digest` and `MAC::hexdigest` cannot be called after that.

If the `MAC` object has not been updated, then the result will
be a MAC for an empty string.

### Parameters

This method has no parameters.

### Return value

The MAC binary string with length equal to
the result of `MAC::getSize()`.

### Errors

It can throw `MACException` with code

- `MACException::ALREADY_FINALIZED` - the digest has been already created
- `MACException::DIGEST_FAILED` - creating digest failed

### Examples

```php
$mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
$digest = $mac->update('abc')->digest();
```

## MAC::getAlgorithmName

Returns a MAC algorithm name.

```php
public MAC::getAlgorithmName(): string
```

It returns the name that was passed to the constructor converted to upper case.

### Parameters

This method has no parameters.

### Return value

The name of the MAC algorithm (e.g. `HMAC`).

### Errors

This method does not throw any exception.

### Examples

```php
$mac = new \Crypto\MAC('hmac', $key, ['digest' => 'sha256']);
// this will output HMAC
echo $mac->getAlgorithmName();
```

## MAC::getBlockSize

Returns a MAC block size in bytes.

```php
public MAC::getBlockSize(): int
```

This method returns a block size of the algorithm. It is a block size of the underlying hash
or cipher algorithm in case of `HMAC` and `CMAC`. It should not be confused with the output
size which is returned by `MAC::getSize()`.

### Parameters

This method has no parameters.

### Return value

Block size in bytes or 0 if OpenSSL does not define it for the algorithm
(e.g. `GMAC`).

### Errors

This method does not throw any exception.

### Examples

```php
$mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
// this will output 64
echo $mac->getBlockSize();
```

## MAC::getSize

Returns a MAC output size in bytes.

```php
public MAC::getSize(): int
```

This method returns how many bytes will be returned by the `MAC::digest()` method.

### Parameters

This method has no parameters.

### Return value

Output size in bytes.

### Errors

This method does not throw any exception.

### Examples

```php
$mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
// this will output 32
echo $mac->getSize();
```

## MAC::hexdigest

Returns a MAC in hex encoding.

```php
public MAC::hexdigest(): string
```

This method is the same as `MAC::digest` except that the result is in hex encoding.

### Parameters

This method has no parameters.

### Return value

Message authentication code hex string.

### Errors

It can throw `MACException` with code

- `MACException::ALREADY_FINALIZED` - the digest has been already created
- `MACException::DIGEST_FAILED` - creating digest failed

### Examples

```php
$mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
echo $mac->update('abc')->hexdigest();
```

## MAC::update

Updates the MAC object with supplied data.

```php
public MAC::update(string $data): MAC
```

This method updates `MAC` object context with supplied data. It can
be useful when reading data from database or big files.

### Parameters

- `$data` - data that updates the MAC

### Return value

An instance of the called object (for chaining).

### Errors

It can throw `MACException` with code

- `MACException::ALREADY_FINALIZED` - the digest has been already created
- `MACException::UPDATE_FAILED` - updating MAC failed

### Examples

```php
try {
    $mac = new \Crypto\MAC('HMAC', $key, ['digest' => 'sha256']);
    while (($data = read_data_from_somewhere()) !== false) {
        $mac->update($data);
    }
    echo $mac->hexdigest();
} catch (\Crypto\MACException $e) {
    echo $e->getMessage();
}
```
