# News

List of all features for the release

## 0.5.0
- Fixed PrivateKey::getPublicKey and PKey::getDomainParameters for keys of providers that
  cannot import keys (e.g. keys on a PKCS#11 token)
- Changed loading of a private key from a provider store (e.g. PKCS#11 URI) without the
  passphrase (PIN) to fail with PASSPHRASE_REQUIRED instead of KEY_NOT_FOUND
- Changed the default user interface of OpenSSL so that the passphrase (PIN) is never
  requested on the terminal or the standard input by a provider
- Changed the error of the key operations and key generating that fail after a provider
  requested the passphrase (PIN) to PASSPHRASE_REQUIRED
- Added tests for keys on a PKCS#11 token (SoftHSM and the PKCS#11 provider are required)

## 0.4.0
- Set minimal OpenSSL version to 3.0
- Set minimal PHP version to 7.4
- Removed phpc dependency
- Changed license to the Modified BSD License (BSD-3-Clause) that is used by PHP
- Added support for PHP 8.6
- Added stub files for generating of arginfo and class registration
- Changed MAC class to be a wrapper of the OpenSSL EVP_MAC API supporting all MAC
  algorithms (e.g. KMAC, GMAC, Poly1305)
  - Removed HMAC and CMAC classes (see docs/reference/mac.md for migration)
  - MAC no longer extends Hash and MACException no longer extends HashException
  - MAC object cannot be updated after creating digest
- Added support for CMAC keys that are longer than the cipher block size (e.g. AES-256)
- Changed KDF class to be a wrapper of the OpenSSL EVP_KDF API supporting all KDF
  algorithms (e.g. HKDF, scrypt, Argon2)
  - Removed PBKDF2 and PBKDF2Exception classes (see docs/reference/kdf.md for migration)
- Added Param class with constants for names of the KDF, MAC and key parameters
- Added PrivateKey, PublicKey and DomainParameters classes for loading, generating and
  exporting of keys (see docs/guide/keys.md)
  - Keys can be loaded from a file or string in PEM, DER and PKCS#12 format or from
    any location supported by OpenSSL store (e.g. PKCS#11 URI if there is a provider)
  - All key algorithms available in OpenSSL providers are supported (e.g. RSA, DH, DSA,
    EC, X25519, Ed25519, ML-KEM, ML-DSA)
  - Shared secret can be derived using PrivateKey::derive (e.g. X25519, EC and DH)
  - Shared secret can be encapsulated using PublicKey::encapsulate and decapsulated using
    PrivateKey::decapsulate (RSA, EC and X25519 if OpenSSL 3.2+ is used and ML-KEM if
    OpenSSL 3.5+ is used)
  - Data can be signed using PrivateKey::sign and verified using PublicKey::verify (e.g. RSA,
    EC, Ed25519 and ML-DSA)
  - Data can be encrypted using PublicKey::encrypt and decrypted using PrivateKey::decrypt
    (RSA and SM2)
- Added support for ChaCha20, ChaCha20-Poly1305 and OCB mode (Cipher::MODE_OCB) in Cipher
  and crypto.file stream
- Added support for GCM-SIV mode (Cipher::MODE_GCM_SIV) in Cipher if OpenSSL 3.2+ is used
- Added support for authenticated ciphers available only from OpenSSL providers (e.g. SM4-GCM)
- Changed Cipher::hasMode to return true only for modes that are supported by Cipher
- Added CryptoException::getOpenSSLErrors method returning OpenSSL errors that caused
  the exception as OpenSSLError objects
- Changed all classes except exceptions to be final
- Added return types to all methods (since PHP 8.0)
- Disallowed serialization of all classes except exceptions
- Fixed OpenSSL errors being left in the queue shared with other extensions
- Fixed stream ignoring failed decryption, reading, writing and flushing
- Fixed stream authentication result being changed to success by the second flush
- Changed failed authentication in stream to be reported as an error and to not return
  the last read data
- Changed stream tag option to be required for decryption in authenticated mode
- Added check of the type and length of the stream tag and type of the stream AAD
- Added reason of the failure to the stream warnings
- Added support for stream errors API in PHP 8.6
- Fixed crypto.file stream changing line endings and stopping at Ctrl-Z character on
  Windows as the file was opened in text mode
- Fixed Rand::loadFile returning -1 instead of throwing exception if the file cannot
  be loaded
- Added missing open_basedir check to Rand::loadFile and Rand::writeFile
- Fixed misleading exception in Rand::writeFile if the file cannot be written
- Fixed Base64::decode and Base64::decodeFinish ignoring incomplete data
- Fixed memory leak in Base64::decode if the data are invalid
- Fixed Cipher, Hash and crypto.file stream changing the case of the supplied algorithm
  name variable
- Fixed crash when using ciphers with unsupported mode (e.g. AES-WRAP) in Cipher and
  crypto.file stream
- Fixed Cipher::encryptFinish and Cipher::decryptFinish ignoring AAD if they are called
  without any update
- Fixed Cipher::decryptFinish not verifying tag in CCM mode if it is called without any
  update
- Fixed memory leak in Cipher::getTag if the tag cannot be retrieved
- Fixed crash when cloning Cipher object with AAD set
- Fixed fatal error when cloning Cipher object before initialization
- Fixed lost tag length when cloning Cipher object
- Fixed Cipher algorithm look up if the key size is a string
- Fixed crash when unknown filter type is used in crypto.file stream
- Fixed crash when including file using crypto.file stream
- Fixed errors being emitted as warnings instead of exceptions after opening
  crypto.file stream

## 0.3.2
- Fixed compatibility with PHP 8

## 0.3.1
- Fixed segfault on PHP 5 in setting KDF key length and PBKDF2 iterations
