/*
  +----------------------------------------------------------------------+
  | Copyright (c) 2013-2016 Jakub Zelenka                                |
  +----------------------------------------------------------------------+
  | This source file is subject to version 3.01 of the PHP license,      |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.php.net/license/3_01.txt                                  |
  | If you did not receive a copy of the PHP license and are unable to   |
  | obtain it through the world-wide-web, please send a note to          |
  | license@php.net so we can mail you a copy immediately.               |
  +----------------------------------------------------------------------+
  | Author: Jakub Zelenka <bukka@php.net>                                |
  +----------------------------------------------------------------------+
*/

#ifndef PHP_CRYPTO_CIPHER_H
#define PHP_CRYPTO_CIPHER_H

#include "php.h"
#include "php_crypto.h"

#include <openssl/evp.h>


typedef enum {
	PHP_CRYPTO_CIPHER_STATUS_CLEAR,
	PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_INIT,
	PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_UPDATE,
	PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_FINAL,
	PHP_CRYPTO_CIPHER_STATUS_DECRYPT_INIT,
	PHP_CRYPTO_CIPHER_STATUS_DECRYPT_UPDATE,
	PHP_CRYPTO_CIPHER_STATUS_DECRYPT_FINAL
} php_crypto_cipher_status;

typedef struct {
	php_crypto_cipher_status status;
	EVP_CIPHER *alg;
	EVP_CIPHER_CTX *cipher;
	unsigned char *aad;
	int aad_len;
	unsigned char *tag;
	int tag_len;
	zend_object std;
} php_crypto_cipher_object;

static inline php_crypto_cipher_object *php_crypto_cipher_from_obj(zend_object *obj)
{
	return (php_crypto_cipher_object *) ((char *) obj - offsetof(php_crypto_cipher_object, std));
}

#define Z_CRYPTO_CIPHER_P(zv) php_crypto_cipher_from_obj(Z_OBJ_P(zv))

/* Cipher status accessors */
#define PHP_CRYPTO_CIPHER_IS_IN_INIT_STATE(pobj) \
	((pobj)->status == PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_INIT || \
	(pobj)->status == PHP_CRYPTO_CIPHER_STATUS_DECRYPT_INIT)
#define PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_ENCRYPTION(pobj) \
	((pobj)->status == PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_INIT || \
	(pobj)->status == PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_UPDATE)
#define PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_DECRYPTION(pobj) \
	((pobj)->status == PHP_CRYPTO_CIPHER_STATUS_DECRYPT_INIT || \
	(pobj)->status == PHP_CRYPTO_CIPHER_STATUS_DECRYPT_UPDATE)
#define PHP_CRYPTO_CIPHER_SET_STATUS(pobj, is_enc, status_name) \
	(pobj)->status = ((is_enc) ? \
		PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_ ## status_name : \
		PHP_CRYPTO_CIPHER_STATUS_DECRYPT_ ## status_name)

/* Algorithm object accessors */
#define PHP_CRYPTO_CIPHER_CTX(pobj)     (pobj)->cipher
#define PHP_CRYPTO_CIPHER_ALG(pobj)     (pobj)->alg
#define PHP_CRYPTO_CIPHER_AAD(pobj)     (pobj)->aad
#define PHP_CRYPTO_CIPHER_AAD_LEN(pobj) (pobj)->aad_len
#define PHP_CRYPTO_CIPHER_TAG(pobj)     (pobj)->tag
#define PHP_CRYPTO_CIPHER_TAG_LEN(pobj) (pobj)->tag_len

/* Exception */
PHP_CRYPTO_EXCEPTION_EXPORT(Cipher)
/* Error info */
PHP_CRYPTO_ERROR_INFO_EXPORT(Cipher)

/* Maximal algorithm length of the cipher algorithm name */
#define PHP_CRYPTO_CIPHER_ALGORITHM_LEN_MAX 1024

/* GCM-SIV mode is available since OpenSSL 3.2 */
#ifndef EVP_CIPH_GCM_SIV_MODE
#define EVP_CIPH_GCM_SIV_MODE 0x10005
#endif

/* Cipher mode lookup table entry struct */
typedef struct {
	const char *name;
	long value;
	bool auth_enc; /* authenticated encryption */
	bool auth_inlen_init; /* data length has to be set before AAD */
	bool auth_tag_len_init; /* tag length has to be set before processing of any data */
	bool auth_tag_len_fixed; /* only the maximal tag length is supported */
	bool auth_single_update; /* all data have to be processed by one update */
	int auth_ivlen_flag; /* it is 0 if the IV length cannot be changed */
	int auth_set_tag_flag;
	int auth_get_tag_flag;
} php_crypto_cipher_mode;

/* Cipher mode value (EVP code) */
#define PHP_CRYPTO_CIPHER_MODE_VALUE(pobj) \
	EVP_CIPHER_get_mode(PHP_CRYPTO_CIPHER_ALG(pobj))

/* Macros for cipher mode lookup table */
#define PHP_CRYPTO_CIPHER_MODE_ENTRY_EX( \
	mode_name, \
	mode_value, \
	mode_auth_inlen_init, \
	mode_auth_tag_len_init, \
	mode_auth_tag_len_fixed, \
	mode_auth_single_update, \
	mode_auth_ivlen_flag) \
	{ \
		mode_name, \
		mode_value, \
		1, \
		mode_auth_inlen_init, \
		mode_auth_tag_len_init, \
		mode_auth_tag_len_fixed, \
		mode_auth_single_update, \
		mode_auth_ivlen_flag, \
		EVP_CTRL_AEAD_SET_TAG, \
		EVP_CTRL_AEAD_GET_TAG \
	}
#define PHP_CRYPTO_CIPHER_MODE_ENTRY(mode_name, mode_value) \
	{ mode_name, mode_value, 0, 0, 0, 0, 0, 0, 0, 0 }
#define PHP_CRYPTO_CIPHER_MODE_ENTRY_END \
	{ NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0 }

/* Cipher authentication tag length max, min and default */
#define PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MIN      4
#define PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX     16
#define PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_DEFAULT 16


/* CLASSES */

/* Class entry */
extern PHP_CRYPTO_API zend_class_entry *php_crypto_cipher_ce;


/* USER METHODS */

/* Module init for Crypto Cipher */
PHP_MINIT_FUNCTION(crypto_cipher);

/* API FUNCTIONS */

/* The returned cipher has to be freed using EVP_CIPHER_free */
PHP_CRYPTO_API EVP_CIPHER *php_crypto_get_cipher_algorithm(
		const char *algorithm,
		size_t algorithm_len);

/* The returned cipher has to be freed using EVP_CIPHER_free */
PHP_CRYPTO_API EVP_CIPHER *php_crypto_get_cipher_algorithm_from_params(
		const char *algorithm,
		size_t algorithm_len,
		zval *pz_mode,
		zval *pz_key_size);

PHP_CRYPTO_API const php_crypto_cipher_mode *php_crypto_get_cipher_mode_ex(
		long mode_value);

/* Returns NULL if the cipher mode is not supported */
PHP_CRYPTO_API const php_crypto_cipher_mode *php_crypto_get_cipher_mode(
		const EVP_CIPHER *cipher);

PHP_CRYPTO_API int php_crypto_cipher_check_tag_len(
		const php_crypto_cipher_mode *mode,
		zend_long tag_len);

PHP_CRYPTO_API int php_crypto_cipher_set_tag(
		EVP_CIPHER_CTX *cipher_ctx,
		const php_crypto_cipher_mode *mode,
		unsigned char *tag,
		int tag_len);

/* It does not emit any error */
PHP_CRYPTO_API int php_crypto_cipher_set_iv_len(
		EVP_CIPHER_CTX *cipher_ctx,
		const php_crypto_cipher_mode *mode,
		int iv_len);

PHP_CRYPTO_API int php_crypto_cipher_write_aad(
		EVP_CIPHER_CTX *cipher_ctx,
		unsigned char *aad,
		int aad_len);


#endif	/* PHP_CRYPTO_CIPHER_H */

/*
 * Local variables:
 * tab-width: 4
 * c-basic-offset: 4
 * End:
 * vim600: noet sw=4 ts=4 fdm=marker
 * vim<600: noet sw=4 ts=4
 */
