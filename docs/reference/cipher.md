# Cipher

The `Cipher` class handles all encryption and decryption including AEAD
as well as provides various information about selected cipher algorithm.

| Method | Description |
|---|---|
| [`Cipher::__callStatic`](#cipher__callstatic) | Creates a cipher using a static call syntax. |
| [`Cipher::getAlgorithms`](#ciphergetalgorithms) | Returns all cipher algorithms. |
| [`Cipher::hasAlgorithm`](#cipherhasalgorithm) | Finds out whether the supplied algorithm is supported. |
| [`Cipher::hasMode`](#cipherhasmode) | Finds out whether the supplied mode is supported. |
| [`Cipher::__construct`](#cipher__construct) | Creates a new cipher object. |
| [`Cipher::decrypt`](#cipherdecrypt) | Decrypts encrypted data using key and IV. |
| [`Cipher::decryptFinish`](#cipherdecryptfinish) | Finalizes a decryption. |
| [`Cipher::decryptInit`](#cipherdecryptinit) | Initializes cipher decryption. |
| [`Cipher::decryptUpdate`](#cipherdecryptupdate) | Updates decryption context with data and returns encrypted blocks. |
| [`Cipher::encrypt`](#cipherencrypt) | Encrypts data using key and IV. |
| [`Cipher::encryptFinish`](#cipherencryptfinish) | Finalizes encryption. |
| [`Cipher::encryptInit`](#cipherencryptinit) | Initializes cipher encryption. |
| [`Cipher::encryptUpdate`](#cipherencryptupdate) | Updates encryption context with data and returns encrypted blocks. |
| [`Cipher::getAlgorithmName`](#ciphergetalgorithmname) | Returns a cipher algorithm name. |
| [`Cipher::getBlockSize`](#ciphergetblocksize) | Returns a cipher block size in bytes. |
| [`Cipher::getIVLength`](#ciphergetivlength) | Returns a cipher IV length in bytes. |
| [`Cipher::getKeyLength`](#ciphergetkeylength) | Returns a cipher key length in bytes. |
| [`Cipher::getMode`](#ciphergetmode) | Returns a cipher mode constant value. |
| [`Cipher::getTag`](#ciphergettag) | Returns an authentication tag. |
| [`Cipher::setAAD`](#ciphersetaad) | Sets an additional application data. |
| [`Cipher::setTag`](#ciphersettag) | Sets a message authentication tag. |
| [`Cipher::setTagLength`](#ciphersettaglength) | Sets a message authentication tag length. |

## Constants

### Cipher::MODE_CBC

The CBC (Cipher Block Chaining) mode XOR's the previous block with the
currently en/decrypted one. It requires random IV to be set.

### Cipher::MODE_CCM

The CCM (Counter with CBC-MAC) is an authenticated mode. It requires
a length pre-initialization which means that a plain resp. cipher
text must be known before encryption resp. decryption. That makes
it unsuitable for streams or continuous cipher update.

Encryption is done using CTR (Counter) mode which means that
a supplied nonce and counter is used. The nonce is passed as an IV.
The default tag size is 16 bytes.

### Cipher::MODE_CFB

The CFB (Cipher FeedBack) mode makes a block cipher into
a self-synchronizing stream cipher.

### Cipher::MODE_CTR

The CTR (CounTeR) mode uses counter and a random nonce.

### Cipher::MODE_ECB

The ECB (Electronic Codebook) mode is an insecure mode susceptible
on replay attack if a message length is greater than a block length.

### Cipher::MODE_GCM

The GCM (Galois/Counter Mode) is an authenticated mode.

### Cipher::MODE_GCM_SIV

The GCM-SIV (Synthetic Initialization Vector) is an authenticated mode
defined in RFC 8452. In contrast with GCM, an accidental reuse of the nonce
does not break the encryption - it only reveals that the same message was
encrypted. It has got the following limitations:

- it is available since OpenSSL 3.2 which can be checked using `Cipher::hasMode`
- all data have to be passed by a single update so it is not suitable for continuous cipher update
  and it is not supported for streams
- the tag length is always 16 bytes and the nonce (IV) length 12 bytes
- empty data cannot be encrypted or decrypted (`CipherException` is thrown) in older OpenSSL
  versions (it was fixed in 3.4.6, 3.5.7, 3.6.3 and 4.0.1)

### Cipher::MODE_OCB

The OCB (Offset Codebook Mode) is an authenticated mode defined in
RFC 7253. The nonce is passed as an IV and it can have from 1 to 15 bytes
(the default is 12 bytes).

### Cipher::MODE_OFB

The OFB (Output FeedBack) mode makes a block cipher into
a synchronous stream cipher

### Cipher::MODE_XTS

The XTS (XEX-based tweaked codebook mode with ciphertext stealing)
mode is a mode designed for hard disk storage.

## Stream ciphers

The stream ciphers like `ChaCha20` do not have any mode so the algorithm name
is everything that is needed. The `ChaCha20-Poly1305` is authenticated and it is
used in the same way as authenticated modes. Its nonce (IV) has always 12 bytes.

```php
$cipher = new \Crypto\Cipher('ChaCha20-Poly1305');
$cipher->setAAD($aad);
$cipher_text = $cipher->encrypt($plain_text, $key, $nonce);
$tag = $cipher->getTag();
```

## Unsupported modes

The ciphers with other modes (e.g. key wrapping `AES128-WRAP`) are not supported
and `CipherException` with code `CipherException::MODE_NOT_FOUND` is thrown when
they are initialized.

## Cipher::__callStatic

Creates a cipher using a static call syntax.

```php
public static Cipher::__callStatic(string $name, array $arguments): Cipher
```

The usage of `__callStatic` magic method allows simplified syntax
for creating a `Cipher` object
(e.g. `Cipher::aes(Crypto\Cipher::MODE_CBC, 128)`). The `$name`
depicts the algorithm which is checked if it's found. If not
then `CipherException` is thrown. Otherwise the new `Cipher`
instance is returned.

### Parameters

- `$name` - the algorithm name (e.g. `aes`)
- `$arguments` - there should be an algorithm mode and key size (if supported by algorithm)

### Return value

New instances of the class.

### Errors

It can throw `CipherException` with code

- `CipherException::ALGORITHM_NOT_FOUND` - the algorithm (name) is not found

### Examples

```php
$cipher = \Crypto\Cipher::aes(\Crypto\Cipher::MODE_CBC, 128);
```

## Cipher::getAlgorithms

Returns all cipher algorithms.

```php
public static Cipher::getAlgorithms(bool $aliases = false, string $prefix = ?): array
```

This static method returns all cipher algorithms. Their parameters
allow filtering of the result. Some algorithms have aliases that
can be returned if the `$aliases` parameter is `true`. The `$prefix`
allows filtering by the supplied prefix string.

### Parameters

- `$aliases` - whether to show aliases
- `$prefix` - prefix that is used for filtering of the result

### Return value

List of supported cipher algorithms.

### Errors

This method does not throw any exception.

### Examples

```php
print_r(\Crypto\Cipher::getAlgorithms());
```

## Cipher::hasAlgorithm

Finds out whether the supplied algorithm is supported.

```php
public static Cipher::hasAlgorithm(string $algorithm): bool
```

This static method checks if the supplied cipher algorithm is supported.

### Parameters

- `$algorithm` - algorithm name

### Return value

If the algorithm is supported, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
if (\Crypto\Cipher::hasAlgorithm('aes-128-ccm')) {
    // use AES wiht CCM mode
}
```

## Cipher::hasMode

Finds out whether the supplied mode is supported.

```php
public static Cipher::hasMode(int $mode): bool
```

This static method checks if the supplied cipher mode is supported.
The `$mode` parameter must be one of the mode cipher constant
defined in `Cipher` class.

### Parameters

- `$mode` - mode constant

### Return value

If the mode is supported, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
if (\Crypto\Cipher::hasMode(\Crypto\Cipher::MODE_CCM)) {
    // use CCM mode
}
```

## Cipher::__construct

Creates a new cipher object.

```php
public Cipher::__construct(
    string $algorithm,
    int|string|null $mode = null,
    int|string|null $key_size = null
)
```

The constructor allows creating an object using two ways. Either
algorithm name is a string containing all details (algorithm, mode,
key size) or it is just a name of the block algorithm (e.g. AES)
followed by mode `Cipher` class constant and, if algorithm allows
that, then key size. Internally the name is concatenated to the first
form so the result is the same. The final algorithm name is then
checked if it is supported. If not, then the `CipherException`
is thrown.

### Parameters

- `$algorithm` - algorithm name
- `$mode` - mode constant
- `$key_size` - algorithm key size

### Return value

New cipher object.

### Errors

It can throw `CipherException` with code

- `CipherException::ALGORITHM_NOT_FOUND` - the algorithm (name) is not found

### Examples

Creating cipher using just algorithm parameter
```php
$cipher = new \Crypto\Cipher('AES-128-GCM');
```

Creating cipher using composed parameters
```php
use Crypto\Cipher;

$cipher = new Cipher('AES', Cipher::MODE_GCM, 128);
```

## Cipher::decrypt

Decrypts encrypted data using key and IV.

```php
public Cipher::decrypt(string $data, string $key, string $iv = ""): string|false
```

This method decrypts encrypted data (cipher text) on the `Cipher`
object. It uses a supplied key `$key` and an initial vector `$iv`
for decryption. Internally it calls init, update and finish
operations on cipher context. If any of them fails, a `CipherException`
with an appropriate code is thrown.

The key resp. IV parameters has to contain an exact number of bytes
that is returned by `Cipher::getKeyLength` resp. `Cipher::getIVLength()`.
If it's not the case, then a `CipherException` is thrown.

### Parameters

- `$data` - cipher text
- `$key` - key
- `$iv` - initial vector

### Return value

The decrypted plain text.

### Errors

It can throw `CipherException` with code

- `CipherException::MODE_NOT_FOUND` - the cipher mode is not supported
- `CipherException::INIT_ALG_FAILED` - initialization of cipher algorithm failed
- `CipherException::INIT_CTX_FAILED` - initialization of cipher context failed
- `CipherException::UPDATE_FAILED` - updating of decryption failed
- `CipherException::FINISH_FAILED` - finalizing of decryption failed
- `CipherException::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C INT_MAX
- `CipherException::KEY_LENGTH_INVALID` - the key length is invalid
- `CipherException::IV_LENGTH_INVALID` - the IV length is invalid
- `CipherException::TAG_VERIFY_FAILED` - tag verification failed (only for authenticated modes)

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-GCM');
echo $cipher->decrypt($msg, $key, $iv);
```

## Cipher::decryptFinish

Finalizes a decryption.

```php
public Cipher::decryptFinish(): string|false
```

This method decrypts an outstanding incomplete block if there is
any such block in cipher context. It also closes the context so
the update cannot be called again unless the object is again
initialized. In addition it finishes the authentication for authenticated modes.

If the operation fails (e.g. verification fails), then
`CipherException` is thrown. The same exception with different code
is thrown if the context has not been initialized for decryption
before.

### Parameters

This method has no parameters.

### Return value

The decrypted data (plain text) from the last incomplete
block or empty string.

### Errors

It can throw `CipherException` with code

- `CipherException::FINISH_FAILED` - finalizing of decryption failed
- `CipherException::FINISH_DECRYPT_FORBIDDEN` - cipher has not been initialized for decryption
- `CipherException::TAG_VERIFY_FAILED` - tag verification failed (only for authenticated modes)

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-CTR');
$cipher->decryptInit($key, $iv);
$ct = $cipher->decryptUpdate($msg);
$ct .= $cipher->decryptFinish();
```

## Cipher::decryptInit

Initializes cipher decryption.

```php
public Cipher::decryptInit(string $key, string $iv = ""): bool
```

This method initializes decryption on the `Cipher` object.
It uses a supplied key `$key` and an initial vector `$iv`. If
the initialization fails, a `CipherException` with an appropriate
code is thrown.

The key resp. IV parameters has to contain an exact number of bytes
that is returned by `Cipher::getKeyLength` resp. `Cipher::getIVLength()`.
If it's not the case, then a `CipherException` is thrown.

### Parameters

- `$key` - key
- `$iv` - initial vector

### Return value

Nothing is returned.

### Errors

It can throw `CipherException` with code

- `CipherException::MODE_NOT_FOUND` - the cipher mode is not supported
- `CipherException::INIT_ALG_FAILED` - initialization of cipher algorithm failed
- `CipherException::INIT_CTX_FAILED` - initialization of cipher context failed
- `CipherException::KEY_LENGTH_INVALID` - the key length is invalid
- `CipherException::IV_LENGTH_INVALID` - the IV length is invalid

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-CBC');
try {
    $cipher->decryptInit($key, $iv);
} catch (\Crypto\CipherException $ex) {
    switch ($ex->getCode()) {
        case \Crypto\CipherException::KEY_LENGTH_INVALID:
            echo "You need to set a correct key length";
            break;
        case \Crypto\CipherException::IV_LENGTH_INVALID:
            echo "You need to set a correct IV length";
            break;
        default:
            echo $ex->getMessage();
            break;
    }
}
```

## Cipher::decryptUpdate

Updates decryption context with data and returns encrypted blocks.

```php
public Cipher::decryptUpdate(string $data): string|false
```

This method decrypts encrypted data (cipher text) on the `Cipher` object.
It updates an initialized context and all encrypted blocks are returned.
If the context is not initialized using `Cipher::decryptInit`, then
a `CipherException` is thrown.

If the decryption fails, a `CipherException` is thrown.

### Parameters

- `$data` - cipher text

### Return value

The decrypted plain text.

### Errors

It can throw `CipherException` with code

- `CipherException::UPDATE_FAILED` - updating of decryption failed
- `CipherException::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C INT_MAX
- `CipherException::UPDATE_DECRYPT_FORBIDDEN` - cipher has not been initialized for decryption
- `CipherException::TAG_VERIFY_FAILED` - tag verification failed (only for authenticated modes)

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-CTR');
$cipher->decryptInit($key, $iv);
$plain_text = "";
while (($data = read_data_from_somewhere()) !== false) {
    $plain_text .= $cipher->decryptUpdate($msg);
}
$plain_text .= $cipher->decryptFinish();
```

## Cipher::encrypt

Encrypts data using key and IV.

```php
public Cipher::encrypt(string $data, string $key, string $iv = ""): string|false
```

This method encrypts data (plain text) on the `Cipher`
object. It uses a supplied key `$key` and an initial vector `$iv`
for encryption. Internally it calls init, update and finish
operations on cipher context. If any of them fails, a `CipherException`
with an appropriate code is thrown.

The key resp. IV parameters has to contain an exact number of bytes
that is returned by `Cipher::getKeyLength` resp. `Cipher::getIVLength()`.
If it's not the case, then a `CipherException` is thrown.

### Parameters

- `$data` - plain text
- `$key` - key
- `$iv` - initial vector

### Return value

The encrypted cipher text.

### Errors

It can throw `CipherException` with code

- `CipherException::MODE_NOT_FOUND` - the cipher mode is not supported
- `CipherException::INIT_ALG_FAILED` - initialization of cipher algorithm failed
- `CipherException::INIT_CTX_FAILED` - initialization of cipher context failed
- `CipherException::UPDATE_FAILED` - updating of encryption failed
- `CipherException::FINISH_FAILED` - finalizing of encryption failed
- `CipherException::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C INT_MAX
- `CipherException::KEY_LENGTH_INVALID` - the key length is invalid
- `CipherException::IV_LENGTH_INVALID` - the IV length is invalid

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-CTR');
echo $cipher->encrypt($cipher_text, $key, $iv);
```

## Cipher::encryptFinish

Finalizes encryption.

```php
public Cipher::encryptFinish(): string|false
```

This method encrypts an outstanding incomplete block including padding
if there is any such block in cipher context and/or padding is required.
It also closes the context so the update cannot be called again unless
the object is again initialized.

If the operation fails (e.g. verification fails), then
`CipherException` is thrown. The same exception with different code
is thrown if the context has not been initialized for decryption
before.

### Parameters

This method has no parameters.

### Return value

The encrypted data (cipher text) from the last incomplete block
with padding or empty string.

### Errors

It can throw `CipherException` with code

- `CipherException::FINISH_FAILED` - finalizing of encryption failed
- `CipherException::FINISH_ENCRYPT_FORBIDDEN` - cipher has not been initialized for encryption

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-CTR');
$cipher->encryptInit($key, $iv);
$plain_text = $cipher->encryptUpdate($cipher_text);
$plain_text .= $cipher->encryptFinish();
```

## Cipher::encryptInit

Initializes cipher encryption.

```php
public Cipher::encryptInit(string $key, string $iv = ""): bool
```

This method initializes encryption on the `Cipher` object.
It uses a supplied key `$key` and an initial vector `$iv`. If
the initialization fails, a `CipherException` with an appropriate
code is thrown.

The key resp. IV parameters has to contain an exact number of bytes
that is returned by `Cipher::getKeyLength` resp. `Cipher::getIVLength()`.
If it's not the case, then a `CipherException` is thrown.

### Parameters

- `$key` - key
- `$iv` - initial vector

### Return value

Nothing is returned.

### Errors

It can throw `CipherException` with code

- `CipherException::MODE_NOT_FOUND` - the cipher mode is not supported
- `CipherException::INIT_ALG_FAILED` - initialization of cipher algorithm failed
- `CipherException::INIT_CTX_FAILED` - initialization of cipher context failed
- `CipherException::KEY_LENGTH_INVALID` - the key length is invalid
- `CipherException::IV_LENGTH_INVALID` - the IV length is invalid

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-CBC');
try {
    $cipher->encryptInit($key, $iv);
} catch (\Crypto\CipherException $ex) {
    switch ($ex->getCode()) {
        case \Crypto\CipherException::KEY_LENGTH_INVALID:
            echo "You need to set a correct key length";
            break;
        case \Crypto\CipherException::IV_LENGTH_INVALID:
            echo "You need to set a correct IV length";
            break;
        default:
            echo $ex->getMessage();
            break;
    }
}
```

## Cipher::encryptUpdate

Updates encryption context with data and returns encrypted blocks.

```php
public Cipher::encryptUpdate(string $data): string|false
```

This method encrypts data (plain text) on the `Cipher` object. It updates
an initialized context and all encrypted blocks are returned (if any). If
the context is not initialized using `Cipher::encryptInit`, then
a `CipherException` is thrown.

If the decryption fails, a `CipherException` is thrown.

### Parameters

- `$data` - plain text

### Return value

The encrypted cipher text.

### Errors

It can throw `CipherException` with code

- `CipherException::UPDATE_FAILED` - updating of encryption failed
- `CipherException::INPUT_DATA_LENGTH_HIGH` - if the data length exceeds C INT_MAX
- `CipherException::UPDATE_DECRYPT_FORBIDDEN` - cipher has not been initialized for encryption

### Examples

```php
$cipher = new \Crypto\Cipher('AES-128-CTR');
$cipher->decryptInit($key, $iv);
$cipher_text = "";
while (($data = read_data_from_somewhere()) !== false) {
    $cipher_text .= $cipher->encryptUpdate($msg);
}
$cipher_text .= $cipher->encryptFinish();
```

## Cipher::getAlgorithmName

Returns a cipher algorithm name.

```php
public Cipher::getAlgorithmName(): string
```

It is a getter for internal `Cipher::$algorithm` read only property
which is set during the object creation.

### Parameters

This method has no parameters.

### Return value

The name of the cipher algorithm and additional info
like a mode (e.g. `AES-128-CTR`).

### Errors

This method does not throw any exception.

### Examples

```php
$cipher = new \Crypto\Cipher('aes-128-ctr');
// this will output AES-128-CTR
echo $cipher->getAlgorithmName();
```

## Cipher::getBlockSize

Returns a cipher block size in bytes.

```php
public Cipher::getBlockSize(): int
```

This method returns a block size of the cipher algorithm.

### Parameters

This method has no parameters.

### Return value

The cipher block size in bytes.

### Errors

This method does not throw any exception.

### Examples

```php
$cipher = new \Crypto\Cipher('aes-128-ctr');
// this will output 16
echo $cipher->getBlockSize();
```

## Cipher::getIVLength

Returns a cipher IV length in bytes.

```php
public Cipher::getIVLength(): int
```

This method returns an initial vector length of the cipher algorithm.
The IV length depends on the selected mode. This is also applicable
on modes that are based on CTR mode which requires a nonce. The nonce
length is returned in this case.

### Parameters

This method has no parameters.

### Return value

The cipher IV length in bytes.

### Errors

This method does not throw any exception.

### Examples

```php
$cipher = new \Crypto\Cipher('aes-128-ctr');
// this will output 16
echo $cipher->getIVLength();
```

## Cipher::getKeyLength

Returns a cipher key length in bytes.

```php
public Cipher::getKeyLength(): int
```

This method returns a key length of the cipher algorithm. The key length
depends on the cipher where some ciphers support more key lengths (e.g.
AES) that can be specified in the algorithm name or as a parameter of
the cipher constructor.

### Parameters

This method has no parameters.

### Return value

The cipher key length in bytes.

### Errors

This method does not throw any exception.

### Examples

```php
$cipher = new \Crypto\Cipher('aes-192-ctr');
// this will output 24
echo $cipher->getKeyLength();
```

## Cipher::getMode

Returns a cipher mode constant value.

```php
public Cipher::getMode(): int
```

This method returns a `Cipher` class constant value for the used mode.
It's identified from the algorithm name passed to the constructor.

### Parameters

This method has no parameters.

### Return value

The cipher mode constant value. It is 0 for stream ciphers.

### Errors

This method does not throw any exception.

### Examples

```php
$cipher = new \Crypto\Cipher('aes-128-ctr');
$mode = $cipher->getMode();
// this will be true
if ($mode === \Crypto\Cipher::MODE_CTR) {
    echo "Mode is CTR";
}
```

## Cipher::getTag

Returns an authentication tag.

```php
public Cipher::getTag(): string|false
```

This method returns a message authentication tag. It can be used
only for authenticated modes and only after encryption is finished.
In any other case, `CipherException` is thrown.

The returned tag length can be set by `Cipher::setTagLength` before
encryption. If it's not set, then the default length is 16.

### Parameters

This method has no parameters.

### Return value

The authenticated tag.

### Errors

It can throw `CipherException` with code

- `CipherException::AUTHENTICATION_NOT_SUPPORTED` - mode is not an authenticated mode
- `CipherException::TAG_GETTER_FORBIDDEN` - method is not called after finishing encryption
- `CipherException::TAG_GETTER_FAILED` - getting tag failed

### Examples

```php
$cipher = new \Crypto\Cipher('aes-128-gcm');
$cipher_text = $cipher->encrypt($plain_text, $key, $iv);
$tag = $cipher->getTag();
```

## Cipher::setAAD

Sets an additional application data.

```php
public Cipher::setAAD(string $aad): bool
```

This method sets an additional application data (AAD). It can be used
only for authenticated modes and only before encryption
or decryption is updated (any data are encrypted or decrypted). In any
other case, a `CipherException` is thrown.

### Parameters

- `$aad` - additional application data

### Return value

True if the AAD was set successfully.

### Errors

It can throw `CipherException` with code

- `CipherException::AUTHENTICATION_NOT_SUPPORTED` - mode is not an authenticated mode
- `CipherException::AAD_SETTER_FORBIDDEN` - method is not called before encryption or decryption
- `CipherException::AAD_LENGTH_HIGH` - if the AAD length exceeds C INT_MAX

### Examples

```php
// encrypt
$cipher = new \Crypto\Cipher('aes-128-gcm');
$cipher->setAAD($aad);
$cipher_text = $cipher->encrypt($plain_text, $key, $iv);
$tag = $cipher->getTag();

// later you have to decrypt with the same AAD
$cipher = new \Crypto\Cipher('aes-128-gcm');
$cipher->setAAD($aad);
$cipher->setTag($tag);
$plain_text = $cipher->decrypt($cipher_text, $key, $iv);
```

## Cipher::setTag

Sets a message authentication tag.

```php
public Cipher::setTag(string $tag): bool
```

This method sets a message authentication tag. It can be used
only for authenticated modes and only before
decryption is updated (any data are decrypted). In any other
case, a `CipherException` is thrown.

The tag length has to be between 4 and 16 bytes (always 16 bytes for
GCM-SIV mode), otherwise a `CipherException` is thrown.

### Parameters

- `$tag` - message authentication tag

### Return value

True if the tag was set successfully.

### Errors

It can throw `CipherException` with code

- `CipherException::AUTHENTICATION_NOT_SUPPORTED` - mode is not an authenticated mode
- `CipherException::TAG_SETTER_FORBIDDEN` - method is not called before decryption
- `CipherException::TAG_LENGTH_LOW` - if tag length is less than 4 bytes
- `CipherException::TAG_LENGTH_HIGH` - if tag length is more than 16 bytes
- `CipherException::TAG_LENGTH_FIXED` - if tag length is not 16 bytes and the mode does not support
  any other length

### Examples

```php
$cipher = new \Crypto\Cipher('aes-128-gcm');
$cipher->setTag($tag);
$plain_text = $cipher->decrypt($cipher_text, $key, $iv);
```

## Cipher::setTagLength

Sets a message authentication tag length.

```php
public Cipher::setTagLength(int $tag_length): bool
```

This method sets a length for an authentication tag that is
later returned using `Cipher::getTag`. It can be used
only for authenticated modes and only before
encryption is updated (any data are encrypted). In any other
case, a `CipherException` is thrown.

The tag length has to be between 4 and 16 bytes (always 16 bytes for
GCM-SIV mode), otherwise a `CipherException` is thrown.

The method is useful only if there is a requirement of
different tag length than the default which is 16 bytes. The tag
is just trimmed for GCM mode and ChaCha20-Poly1305. However it's
a completely different tag if it's used with CCM or OCB mode.

### Parameters

- `$tag_length` - message authentication tag length

### Return value

True if the tag length was set successfully.

### Errors

It can throw `CipherException` with code

- `CipherException::AUTHENTICATION_NOT_SUPPORTED` - mode is not an authenticated mode
- `CipherException::TAG_SETTER_FORBIDDEN` - method is not called before encryption
- `CipherException::TAG_LENGTH_LOW` - if tag length is less than 4 bytes
- `CipherException::TAG_LENGTH_HIGH` - if tag length is more than 16 bytes
- `CipherException::TAG_LENGTH_FIXED` - if tag length is not 16 bytes and the mode does not support
  any other length

### Examples

```php
$cipher = new \Crypto\Cipher('aes-128-ccm');
$cipher->setTagLength(12);
$cipher_text = $cipher->encrypt($plain_text, $key, $nonce);
// tag with lenth 12 bytes (characters)
$tag = $cipher->getTag();
```
