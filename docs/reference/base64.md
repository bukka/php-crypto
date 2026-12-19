# Base64

The `Base64` class provides functions for encoding and decoding data
to and from base64 encoding.

| Method | Description |
|---|---|
| [`Base64::decode`](#base64decode) | Decodes base64 encoded data. |
| [`Base64::encode`](#base64encode) | Encodes data to base64 encoding. |
| [`Base64::__construct`](#base64__construct) | Creates a new Base64 object. |
| [`Base64::decodeFinish`](#base64decodefinish) | Finishes the base64 decoding. |
| [`Base64::decodeUpdate`](#base64decodeupdate) | Updates the base64 decoding context. |
| [`Base64::encodeFinish`](#base64encodefinish) | Finishes the base64 encoding. |
| [`Base64::encodeUpdate`](#base64encodeupdate) | Updates the base64 encoding context. |

## Base64::decode

Decodes base64 encoded data.

```php
public static Base64::decode(string $data): string|false
```

This static method decodes supplied base64 encoded data. The data has
to be wrapped into the lines of 80 characters followed by a new line
character. This format is typical for encoding crypto keys (e.g. PEM).
If there is a line with more than 80 characters or data are incorrectly
encoded, then `Base64Exception` is thrown.

### Parameters

- `$data` - base64 encoded data for decoding

### Return value

Decoded data.

### Errors

It can throw `Base64Exception` with code

- `Base64Exception::DECODE_FINISH_FAILED` - if the data are not complete (the number of characters
  is not a multiple of 4)
- `Base64Exception::DECODE_UPDATE_FAILED` - if the data are incorrectly encoded or wrapped.
- `Base64Exception::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C `INT_MAX`

### Examples

```php
try {
    $data = \Crypto\Base64::decode($base64_data);
} catch (\Crypto\Base64Exception $e) {
    echo $e->getMessage();
}
```

## Base64::encode

Encodes data to base64 encoding.

```php
public static Base64::encode(string $data): string|null
```

This static method encodes supplied data using base64 encoding. The data
is written in lines of 80 characters. This format is typical for encoding
crypto keys (e.g. PEM).

### Parameters

- `$data` - data to encode

### Return value

Base64 encoded data.

### Errors

It can throw `Base64Exception` with code

- `Base64Exception::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C `INT_MAX`

### Examples

```php
$base64_data = \Crypto\Base64::encode($data);
```

## Base64::__construct

Creates a new Base64 object.

```php
public Base64::__construct()
```

The constructor initializes `Base64` context for encoding or decoding.

### Parameters

The constructor does not have any parameters.

### Return value

New instances of the `Base64` class.

### Errors

The constructor does not throw any exception.

### Examples

```php
$base64 = new \Crypto\Base64();
```

## Base64::decodeFinish

Finishes the base64 decoding.

```php
public Base64::decodeFinish(): string|false
```

This method finishes base64 decoding and returns resulted data
if they are buffered (mostly it returns just empty string)

### Parameters

This method does not have any parameters.

### Return value

Decoded string if there is something in the buffer, otherwise
an empty string.

### Errors

It can throw `Base64Exception` with code

- `Base64Exception::DECODE_FINISH_FAILED` - if the decoded data are not complete (the number of
  characters is not a multiple of 4)
- `Base64Exception::DECODE_FINISH_FORBIDDEN` - if the context has not been updated using
  `Base64::decodeUpdate`

### Examples

```php
$base64 = new \Crypto\Base64();
$decoded_data = $base64->decodeUpdate($base64_data);
$decoded_data .= $base64->decodeFinish();
```

## Base64::decodeUpdate

Updates the base64 decoding context.

```php
public Base64::decodeUpdate(string $data): string|false
```

This method updates base64 decoding context with supplied data. It
also returns the decoded data.

The data has to be wrapped into the lines of 80 characters followed by
a new line character. This format is typical for encoding crypto keys
(e.g. PEM). If there is a line with more than 80 characters or data
are incorrectly encoded, then `Base64Exception` is thrown.

### Parameters

- `$data` - base64 encoded data for decoding

### Return value

Decoded data.

### Errors

It can throw `Base64Exception` with code

- `Base64Exception::DECODE_UPDATE_FAILED` - if the data are incorrectly encoded or wrapped.
- `Base64Exception::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C `INT_MAX`

### Examples

```php
try {
    $base64 = new \Crypto\Base64();
    $data = '';
    while (($base64_data = read_base64_encoded_data()) !== null) {
        $data .= $base64->decodeUpdate($base64_data);
    }
    $data .= $base64->decodeFinish();
} catch (\Crypto\Base64Exception $e) {
    echo $e->getMessage();
}
```

## Base64::encodeFinish

Finishes the base64 encoding.

```php
public Base64::encodeFinish(): string|false
```

This method finishes base64 encoding and returns base64 encoded data
if they are any buffered or empty string otherwise.

### Parameters

This method does not have any parameters.

### Return value

Encoded string if there is something in the buffer, otherwise
an empty string.

### Errors

This method doesn't throw any exception.

### Examples

```php
$base64 = new \Crypto\Base64();
$base64_data = $base64->encodeUpdate($data);
$base64_data .= $base64->decodeFinish();
```

## Base64::encodeUpdate

Updates the base64 encoding context.

```php
public Base64::encodeUpdate(string $data): string|false|null
```

This method updates base64 encoding context with supplied data. It
also returns the encoded data.

The data is written in lines of 80 characters. This format is typical
for encoding crypto keys (e.g. PEM).

### Parameters

- `$data` - data to encode

### Return value

Base64 encoded data.

### Errors

It can throw `Base64Exception` with code

- `Base64Exception::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C `INT_MAX`

### Examples

```php
$base64 = new \Crypto\Base64();
$base64_data = '';
while (($data = read_data_for_encoding()) !== null) {
    $base64_data .= $base64->encodeUpdate($data);
}
$base64_data .= $base64->encodeFinish();
```
