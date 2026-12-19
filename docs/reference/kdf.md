# KDF

The `KDF` class provides key derivation functions. It is a wrapper of the OpenSSL `EVP_KDF`
API so it supports all algorithms that are provided by the used OpenSSL version.

The class is final and its objects can be cloned but not serialized.

| Method | Description |
|---|---|
| [`KDF::getAlgorithms`](#kdfgetalgorithms) | Returns all KDF algorithms. |
| [`KDF::hasAlgorithm`](#kdfhasalgorithm) | Finds out whether the supplied algorithm is supported. |
| [`KDF::__construct`](#kdf__construct) | Creates a new `KDF` object. |
| [`KDF::derive`](#kdfderive) | Derives a key. |
| [`KDF::getAlgorithmName`](#kdfgetalgorithmname) | Returns a KDF algorithm name. |

## Parameters

The inputs of the algorithm (including the password or key) are passed as an array of parameters.
The names are the same as the OpenSSL parameter names. The most common ones are also defined as
constants of the [`Param`](param.md) class. The following table contains the most common algorithms.

| Algorithm             | Parameters                                                             | OpenSSL |
|-----------------------|------------------------------------------------------------------------|---------|
| `PBKDF2`              | `pass`, `salt`, `iter`, `digest`                                       | 3.0     |
| `SCRYPT`              | `pass`, `salt`, `n`, `r`, `p`, `maxmem_bytes`                          | 3.0     |
| `HKDF`                | `key`, `salt`, `info`, `digest`, `mode`                                | 3.0     |
| `ARGON2ID`, `ARGON2I`, `ARGON2D` | `pass`, `salt`, `secret`, `ad`, `iter`, `memcost`, `lanes`, `threads` | 3.2     |

All supported parameters are described in the OpenSSL documentation of the algorithm
(e.g. [EVP_KDF-PBKDF2](https://docs.openssl.org/3.0/man7/EVP_KDF-PBKDF2/)).

The parameters can be passed to the constructor, to `KDF::derive` or to both of them. If the same
parameter is passed to both, then the one passed to `KDF::derive` is used for that call. It is
usually best to pass the settings to the constructor and the password and salt to `KDF::derive`.

The type of the value has to match the type of the parameter. It means that it has to be
`string` for strings and `int` or `bool` for numbers. Values are not converted. The
parameters that are not supported by the algorithm are not ignored and result in
an exception. The `size` parameter cannot be used because the length is an argument
of `KDF::derive`.

**The cost parameters should be always set because the OpenSSL defaults might be too low for
passwords.** For example `PBKDF2` uses SHA1 and 2048 iterations if `digest` and `iter` are
not set.

## Migration from PBKDF2

The `PBKDF2` class and `PBKDF2Exception` were removed in version 0.4.0 and `KDF` is no longer
an abstract class that can be extended.

```php
// before
$pbkdf2 = new \Crypto\PBKDF2('sha256', 32, $salt, 100000);
$key = $pbkdf2->derive($password);

// after
$kdf = new \Crypto\KDF('PBKDF2', ['digest' => 'sha256', 'iter' => 100000]);
$key = $kdf->derive(32, ['pass' => $password, 'salt' => $salt]);
```

The other differences are:

- The default number of iterations was 1000 in the `PBKDF2` class. It has to be set explicitly
  (`'iter' => 1000`) to get the same key if it was not passed to the constructor.
- The hash algorithm was always required but now SHA1 is used if `digest` is not set.
- The getters and setters were removed. The changed values can be passed to `KDF::derive`.
- All errors are reported using `KDFException`.

## KDF::getAlgorithms

Returns all KDF algorithms.

```php
public static KDF::getAlgorithms(bool $aliases = false, string $prefix = ?): array
```

This static method returns a sorted list of all algorithms that are available in
the loaded OpenSSL providers. Some algorithms have aliases (including object identifiers)
that are returned if the `$aliases` parameter is `true`. The `$prefix` allows filtering by
the supplied prefix string.

### Parameters

- `$aliases` - whether to show aliases
- `$prefix` - prefix that is used for filtering of the result

### Return value

List of supported KDF algorithms.

### Errors

This method does not throw any exception.

### Examples

```php
print_r(\Crypto\KDF::getAlgorithms());
```

## KDF::hasAlgorithm

Finds out whether the supplied algorithm is supported.

```php
public static KDF::hasAlgorithm(string $algorithm): bool
```

This static method checks if the supplied KDF algorithm is supported.

### Parameters

- `$algorithm` - algorithm name

### Return value

If the algorithm is supported, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
if (\Crypto\KDF::hasAlgorithm('ARGON2ID')) {
    // use Argon2id
}
```

## KDF::__construct

Creates a new `KDF` object.

```php
public KDF::__construct(string $algorithm, array $params = [])
```

The constructor checks if the algorithm is found, if it supports all supplied
parameters and if their values are accepted by OpenSSL. If not, then `KDFException` is thrown.
It does not check if all required parameters are set because they can be passed
to `KDF::derive`.

### Parameters

- `$algorithm` - the KDF algorithm name (e.g. `PBKDF2`, `HKDF`)
- `$params` - the [algorithm parameters](#parameters)

### Return value

New instance of the `KDF` class.

### Errors

It can throw `KDFException` with code

- `KDFException::KDF_ALGORITHM_NOT_FOUND` - the supplied algorithm is not found
- `KDFException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `KDFException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `KDFException::PARAM_VALUE_INVALID` - the text value (e.g. name of the hash algorithm) contains a
  null byte
- `KDFException::INIT_FAILED` - some parameter value is invalid

### Examples

```php
$kdf = new \Crypto\KDF('PBKDF2', ['digest' => 'sha256', 'iter' => 600000]);
```

If the parameters are passed by user, then it might be a good idea to
wrap it in a try/catch block:
```php
try {
    $kdf = new \Crypto\KDF('PBKDF2', ['digest' => $hash_algorithm, 'iter' => 600000]);
}
catch (\Crypto\KDFException $e) {
    echo $e->getMessage();
}
```

## KDF::derive

Derives a key.

```php
public KDF::derive(int $length, array $params = []): string
```

This method derives a key of the requested length using parameters passed to the constructor
and `$params`. The object is not changed so the method can be called repeatedly and
`$params` are not used for the next calls.

### Parameters

- `$length` - the length of the derived key in bytes
- `$params` - the [algorithm parameters](#parameters)

### Return value

The derived key in binary encoding.

### Errors

It can throw `KDFException` with code

- `KDFException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `KDFException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `KDFException::PARAM_VALUE_INVALID` - the text value (e.g. name of the hash algorithm) contains a
  null byte
- `KDFException::KEY_LENGTH_LOW` - the length is lower than 1
- `KDFException::KEY_LENGTH_HIGH` - the length exceeds C INT_MAX
- `KDFException::DERIVATION_FAILED` - the derivation failed which means that some required parameter
  is missing or that the length or some parameter value is invalid

### Examples

```php
// PBKDF2
$kdf = new \Crypto\KDF('PBKDF2', ['digest' => 'sha256', 'iter' => 600000]);
$key = $kdf->derive(32, ['pass' => $password, 'salt' => $salt]);

// scrypt (it requires 128 * n * r bytes of memory and maxmem_bytes is 32 MiB by default)
$kdf = new \Crypto\KDF('SCRYPT', [
    'n' => 131072,
    'r' => 8,
    'p' => 1,
    'maxmem_bytes' => 256 * 1024 * 1024,
]);
$key = $kdf->derive(32, ['pass' => $password, 'salt' => $salt]);

// Argon2id (memcost is in KiB)
$kdf = new \Crypto\KDF('ARGON2ID', ['memcost' => 65536, 'iter' => 3, 'lanes' => 4]);
$key = $kdf->derive(32, ['pass' => $password, 'salt' => $salt]);

// more keys from a single secret using HKDF
$kdf = new \Crypto\KDF('HKDF', ['digest' => 'sha256', 'key' => $secret, 'salt' => $salt]);
$encryption_key = $kdf->derive(16, ['info' => 'encryption']);
$mac_key = $kdf->derive(32, ['info' => 'authentication']);
```

## KDF::getAlgorithmName

Returns a KDF algorithm name.

```php
public KDF::getAlgorithmName(): string
```

It returns the name that was passed to the constructor converted to upper case.

### Parameters

This method has no parameters.

### Return value

The name of the KDF algorithm (e.g. `PBKDF2`).

### Errors

This method does not throw any exception.

### Examples

```php
$kdf = new \Crypto\KDF('pbkdf2');
// this will output PBKDF2
echo $kdf->getAlgorithmName();
```
