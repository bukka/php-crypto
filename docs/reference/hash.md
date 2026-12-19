# Hash

The `Hash` class provides functions for creating message digest from a supplied
block of data. It allows to choose an algorithm and contains additional methods
giving more info like its block size.

The class is final and its objects can be cloned but not serialized. The message
authentication codes (e.g. HMAC) are provided by the [`MAC`](mac.md) class.

| Method | Description |
|---|---|
| [`Hash::__callStatic`](#hash__callstatic) | Creates hash digest using a static call syntax. |
| [`Hash::getAlgorithms`](#hashgetalgorithms) | Returns all hash algorithms. |
| [`Hash::hasAlgorithm`](#hashhasalgorithm) | Finds out whether the supplied algorithm is supported. |
| [`Hash::__construct`](#hash__construct) | Creates a new `Hash` class if supplied algorithm is supported. |
| [`Hash::digest`](#hashdigest) | Returns a hash digest in binary encoding. |
| [`Hash::getAlgorithmName`](#hashgetalgorithmname) | Returns a hash algorithm name. |
| [`Hash::getBlockSize`](#hashgetblocksize) | Returns a hash block size in bytes. |
| [`Hash::getSize`](#hashgetsize) | Returns a hash output size in bytes. |
| [`Hash::hexdigest`](#hashhexdigest) | Returns a hash digest in hex encoding. |
| [`Hash::update`](#hashupdate) | Updates the hash object with supplied data. |

## Hash::__callStatic

Creates hash digest using a static call syntax.

```php
public static Hash::__callStatic(string $name, array $arguments): Hash
```

The usage of `__callStatic` magic method allows simplified syntax for creating
a `Hash` object (e.g. `Hash::sha256($message)`). The `$name` depicts the algorithm
which is checked if it's found. If not then `HashException` is thrown. Otherwise
the new `Hash` instance is returned.

### Parameters

- `$name` - the algorithm name (e.g. `sha256`, `sha512`, `md5`)
- `$arguments` - there can be just one element which is message

### Return value

New instances of the class.

### Errors

It can throw `HashException` with code

- `HashException::HASH_ALGORITHM_NOT_FOUND` - the algorithm (name) is not found

### Examples

```php
echo \Crypto\Hash::sha256('abc')->hexdigest();
```

## Hash::getAlgorithms

Returns all hash algorithms.

```php
public static Hash::getAlgorithms(bool $aliases = false, string $prefix = ?): array
```

This static method returns all hash algorithms. Their parameters
allow filtering of the result. Some algorithms have aliases that
can be returned if the `$aliases` parameter is `true`. The `$prefix`
allows filtering by the supplied prefix string.

### Parameters

- `$aliases` - whether to show aliases
- `$prefix` - prefix that is used for filtering of the result

### Return value

List of supported hash algorithms.

### Errors

This method does not throw any exception.

### Examples

```php
print_r(\Crypto\Hash::getAlgorithms());
```

## Hash::hasAlgorithm

Finds out whether the supplied algorithm is supported.

```php
public static Hash::hasAlgorithm(string $algorithm): bool
```

This static method checks if the supplied hash algorithm is supported.

### Parameters

- `$algorithm` - algorithm name

### Return value

If the algorithm is supported, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
if (\Crypto\Hash::hasAlgorithm('sha512')) {
    // use SHA512
}
```

## Hash::__construct

Creates a new `Hash` class if supplied algorithm is supported.

```php
public Hash::__construct(string $algorithm)
```

The constructor first checks if the algorithm is found. If not, then
`HashException` is thrown. Otherwise a new instance of `Hash` is created

### Parameters

- `$algorithm` - the algorithm name (e.g. `sha256`, `sha512`, `md5`)

### Return value

New instances of the `Hash` class.

### Errors

It can throw `HashException` with code

- `HashException::HASH_ALGORITHM_NOT_FOUND` - the supplied algorithm is not found

### Examples

```php
$hash = new \Crypto\Hash('sha256');
```

If the algorithm is passed by user in variable, then it might be a good idea to
wrap it in a try/catch block:
```php
try {
    $hash = new \Crypto\Hash($hash_algorithm);
}
catch (\Crypto\HashException $e) {
    echo $e->getMessage();
}
```

## Hash::digest

Returns a hash digest in binary encoding.

```php
public Hash::digest(): string
```

This method returns a binary digest. It also finalizes the hash
context which means that if `Hash::update` is called again,
then the context is reinitialized - the result is the same
like creating a new object using the same algorithm and then
calling `Hash::update` on that object.

If the `Hash` object has not been updated, then the result will
be a hash for an empty string.

### Parameters

This method has no parameters.

### Return value

The hash binary string with length equal to
the result of `Hash::getSize()`.

### Errors

It can throw `HashException` with code

- `HashException::INIT_FAILED` - initialization failed
- `HashException::DIGEST_FAILED` - creating digest failed

### Examples

```php
$digest = \Crypto\Hash::sha256('abc')->digest();
```

## Hash::getAlgorithmName

Returns a hash algorithm name.

```php
public Hash::getAlgorithmName(): string
```

It is a getter for internal `Hash::$algorithm` read only property
which is set during the object creation.

### Parameters

This method has no parameters.

### Return value

The name of the hash algorithm (e.g. `sha256`).

### Errors

This method does not throw any exception.

### Examples

```php
$hash = new \Crypto\Hash('sha256');
// this will output SHA256
echo $hash->getAlgorithmName();
```

## Hash::getBlockSize

Returns a hash block size in bytes.

```php
public Hash::getBlockSize(): int
```

This method returns the block size of the used hash algorithm. That
should not be confused with the output size (which is returned by
`Hash::getSize()`). The block size is a size that the hash algorithm
operates on and is bigger than output size (e.g. 64 bytes which is 
512 bits for SHA256).

### Parameters

This method has no parameters.

### Return value

Hash block size in bytes.

### Errors

This method does not throw any exception.

### Examples

```php
$hash = new \Crypto\Hash('sha256');
// this will output 64
echo $hash->getBlockSize();
```

## Hash::getSize

Returns a hash output size in bytes.

```php
public Hash::getSize(): int
```

This method returns the output size of the used hash algorithm. It means
how many bytes will be returned by the `Hash::digest()` method.

### Parameters

This method has no parameters.

### Return value

Hash output size in bytes.

### Errors

This method does not throw any exception.

### Examples

```php
$hash = new \Crypto\Hash('sha256');
// this will output 32
echo $hash->getSize();
```

## Hash::hexdigest

Returns a hash digest in hex encoding.

```php
public Hash::hexdigest(): string
```

This method returns a hex digest. It also finalizes the hash
context which means that if `Hash::update` is called again,
then the context is reinitialized - the result is the same
like creating a new object using the same algorithm and then
calling `Hash::update` on it.

If the `Hash` object has not been updated, then the result will
be a hash for an empty string.

### Parameters

This method has no parameters.

### Return value

Hash digest hex string.

### Errors

It can throw `HashException` with code

- `HashException::INIT_FAILED` - initialization failed
- `HashException::DIGEST_FAILED` - creating digest failed

### Examples

```php
echo \Crypto\Hash::sha256('abc')->hexdigest();
```

## Hash::update

Updates the hash object with supplied data.

```php
public Hash::update(string $data): Hash
```

This method updates `Hash` object context with supplied data. It can
be useful when reading data from database or big files.

Before the update, it also initializes the internal context if it's
the first update. If the initialization or update fails, the exception
is thrown.

### Parameters

- `$data` - data that updates the hash

### Return value

An instance of the called object (for chaining).

### Errors

It can throw `HashException` with code

- `HashException::INIT_FAILED` - initialization failed
- `HashException::UPDATE_FAILED` - updating digest failed

### Examples

```php
try {
    $hash = new \Crypto\Hash('sha256');
    while (($data = read_data_from_somewhere()) !== false) {
        $hash->update($data);
    }
    echo $hash->hexdigest();
} catch (\Crypto\HashException $e) {
    echo $e->getMessage();
}
```
