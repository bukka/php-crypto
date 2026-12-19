# TODO list

## BIO
- Better overflow handling for php_crypto_stream_write
  - Do not silently discard to INT_MAX
- Why SEEK_CUR is 0 when passed to crypto_stream_seek?
  - it should be 1 otherwise it's the same as SEEK_SET which is the only allowed value for cryto.file
- Add new streams
  - connect
  - fd
  - socket
- Add support for persistent connection
- Add crypto PHP stream filters

## Base64
- Memory testing
- Find an input string that leads to the `Base64Exception` with code `DECODE_FAIL`
- Try to add an options for not wrapped output
  - maybe something similar that base64 BIO does


## Cipher
- Decryption might also fail due to incorrect padding
  - the error should be differentiated by the last error message
- Limit algorithm name len
- Improve AEAD
  - add new error code when CCM is called twice
  - use new flag for pre-setting tag (instead of re-using `auth_inlen_init`)
  - rename `auth_enc` to `aead`
  - double check a reason of failed tag verification (try OpenSSL last error)
  - add support for new AEAD modes added in OpenSSL 1.1
- Add new Cipher class constants for tag max and min length
  - Don't forget to update docs
- Add method for setting padding mode
  - something like `setAutoPadding($auto_padding=true)`
  - using `EVP_CIPHER_CTX_set_padding`
- Add KDF parameter to encryptInit and encrypt
- Add support for `EVP_CIPHER_CTX_rand_key`
- Improved list of all algorithms - show just once (currently lc, uc [aes, AES])
- Review cloning
  - Use exception when cloning fails
- Setting input and output stream based filters (hex, base64...)

## Hash
- Test context for Hash resuming
  - it happens when calling `update` after `digest`
- Add verification function for Hash
- Add method for getting MD type (use `EVP_MD_type`)
- Find out and document when the hash `digest` resp. `hexdigest` throws exc

## MAC
- Add verification function for MAC

## Build
- Remove build dependency on openssl ext

## General
- Add generic API deprecation support
- Add file for utility functions
  - Containing `{prefix}_strtoupper_dup` for algorithm name conversion
- Improve overflow handling
  - try inline the functions (make sure it works on Travis)
  - test all overflow checks on 32 and 64 bit
- Add tests for algorithm name arg variable chenging
  - it used to uppercase a string in passed variable
  - it's been fixed but there are no test for that

# OpenSSL

Changes that should be done in OpenSSL and not in this extension.

- Add missing DSA and DH parameters to the list of importable parameters
  - `validate-pq`, `validate-g` and `validate-legacy`
  - they are exported and the import uses them but they are not returned by `EVP_PKEY_fromdata_settable`
  - `DSA_IMEXPORTABLE_PARAMETERS` in `dsa_kmgmt.c` and `DH_IMEXPORTABLE_PARAMETERS` in `dh_kmgmt.c`
  - without `validate-legacy`, `DomainParameters::check` returns `false` for DSA parameters generated
    according to FIPS 186-2 (default for `pbits` lower than 2048) if they are copied using `getParams`
    and `fromParams`
  - update `docs/reference/domainparameters.md` once it is changed
- Fail if the name of the RSA padding mode is unknown
  - `rsa_set_ctx_params` in `signature/rsa_sig.c` ignores unknown `pad-mode` (including `oaep`) so the
    previous mode, which is PKCS#1 v1.5 by default, is used without any error
  - update `docs/reference/privatekey.md` once it is changed
- Fix reading past the end of the offset table in AES-NI OCB (`aesni-x86_64.pl`)
  - it happens only if data are split to more updates and it has no impact on the result

# Plan for upcoming releases

## 0.4.0 (devel)
- Added verification function for Hash
- Added open_basedir check for Rand::loadFile and Rand::writeFile

