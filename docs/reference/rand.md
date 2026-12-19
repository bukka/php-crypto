# Rand

The `Rand` class provides set of static functions for getting
random values. It includes functions for adding entropy to
the PRNG algorithm.

| Method | Description |
|---|---|
| [`Rand::generate`](#randgenerate) | Generates and returns random data. |
| [`Rand::seed`](#randseed) | Mixes supplied data into the PRNG state. |
| [`Rand::cleanup`](#randcleanup) | Does nothing. |
| [`Rand::loadFile`](#randloadfile) | Reads data from file and mixes them to the PRNG state. |
| [`Rand::writeFile`](#randwritefile) | Writes random bytes to the file. |

## Rand::generate

Generates and returns random data.

```php
public static Rand::generate(
    int $num,
    bool $must_be_strong = true,
    bool &$returned_strong_result = null
): string|false
```

The `Rand::generate` method generates data from seeded buffer.
The buffer is seeded automatically when the extension is initialized.
Entropy can be added using `Rand::seed`.

The second parameter `$must_be_strong`, whose default value is true,
specify whether the returned bytes are cryptographically strong
pseudo-random bytes. If it's `false`, then information whether
the bytes are strong is saved in the third parameter. If it's `true`
and data are not strong, a `RandException` is thrown

When using a default Rand implementation on Linux or BSD, then it's
very unlikely to get bytes that are not strong. It means that
the second and third parameters can be ignored and just
specify `$num` and then possibly handle an exception.

### Parameters

- `$num` - the number of bytes that are returned (string length)
- `$must_be_strong` - whether the result has to be strong - default is `true`
- `$returned_strong_result` - output variable which stores information whether the generated result
  is strong

### Return value

Random data.

### Errors

It can throw `RandException` with code

- `RandException::REQUESTED_BYTES_NUMBER_TOO_HIGH` - if the number of requested random bytes
  (`$num`) is greater than C `INT_MAX`
- `RandException::GENERATE_PREDICTABLE` - if `$must_be_strong` is `true` and the returned result is
  not strong.

### Examples

```php
$iv = \Crypto\Rand::generate(16);
```

## Rand::seed

Mixes supplied data into the PRNG state.

```php
public static Rand::seed(string $buf, float $entropy = ?): void
```

This method mixes data in `$buf` into the internal PRNG state. It
means that it's not an actual seeding on its own but more adding
an extra entropy. The estimated value of entropy can be supplied
as the second parameter `$entropy`. If it's not specified, then
length of the buffer is used.

### Parameters

- `$buf` - a buffer to be mixed into the PRNG state
- `$entropy` - estimated entropy of the data in `$buf`

### Return value

Nothing is returned.

### Errors

It can throw `RandException` with code

- `RandException::SEED_LENGTH_TOO_HIGH` - if the length of the buffer is greater than C `INT_MAX`

### Examples

```php
\Crypto\Rand::seed($buf);
```

## Rand::cleanup

Does nothing.

```php
public static Rand::cleanup(): void
```

This method is kept only for compatibility. The PRNG state is managed
by OpenSSL and it is not possible to erase it explicitly.

### Parameters

This method has no parameters.

### Return value

Nothing is returned.

### Errors

This method does not throw any exception.

### Examples

```php
\Crypto\Rand::cleanup();
```

## Rand::loadFile

Reads data from file and mixes them to the PRNG state.

```php
public static Rand::loadFile(string $filename, int $max_bytes = -1): int|false
```

This method mixes data from the file in `$filename` into
the internal PRNG state. It reads at most `$max_bytes` bytes.

### Parameters

- `$filename` - file path of the file that is read
- `$max_bytes` - maximal number of bytes that is read from file

### Return value

The number of bytes read.

### Errors

It can throw `RandException` with code

- `RandException::FILE_NOT_ALLOWED` - if the file is not allowed by `open_basedir`
- `RandException::FILE_LOAD_FAILED` - if the file cannot be opened or the PRNG is not seeded
- `RandException::REQUESTED_BYTES_NUMBER_TOO_HIGH` - if the supplied `$max_bytes` is greater than C
  `INT_MAX`

### Examples

```php
\Crypto\Rand::loadFile($filename, 1024);
```

## Rand::writeFile

Writes random bytes to the file.

```php
public static Rand::writeFile(string $filename): int|false
```

This method writes 1024 bytes the the file `$filename`. It
can be used later to initial PRNG state by calling
`Rand::load`.

### Parameters

- `$filename` - file path of the file where random data are written.

### Return value

The number of bytes written.

### Errors

It can throw `RandException` with code

- `RandException::FILE_NOT_ALLOWED` - if the file is not allowed by `open_basedir`
- `RandException::FILE_WRITE_FAILED` - if the file cannot be opened for writing or it is not a
  regular file
- `RandException::FILE_WRITE_PREDICTABLE` - if the random bytes could not be generated

### Examples

```php
\Crypto\Rand::writeFile($filename);
```
