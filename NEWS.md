# News

List of all features for the release

## 0.4.0
- Set minimal OpenSSL version to 3.0
- Set minimal PHP version to 7.4
- Removed phpc dependency
- Added support for PHP 8.6
- Added stub files for generating of arginfo and class registration
- Changed Cipher, HMAC, CMAC, PBKDF2, Rand and Base64 classes to be final
- Added return types to the final classes (since PHP 8.0)
- Disallowed serialization of all classes except exceptions
- Fixed order of the MAC constructor parameters in reflection
- Fixed crash when cloning Cipher object with AAD set
- Fixed fatal error when cloning Cipher and CMAC objects before initialization
- Fixed lost tag length when cloning Cipher object
- Fixed size and block size of cloned HMAC and CMAC objects
- Fixed Cipher algorithm look up if the key size is a string
- Fixed crash when unknown filter type is used in crypto.file stream
- Fixed crash when including file using crypto.file stream
- Fixed errors being emitted as warnings instead of exceptions after opening
  crypto.file stream

## 0.3.2
- Fixed compatibility with PHP 8

## 0.3.1
- Fixed segfault on PHP 5 in setting KDF key length and PBKDF2 iterations
