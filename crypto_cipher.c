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

#include "php.h"
#include "php_crypto.h"
#include "php_crypto_cipher.h"
#include "php_crypto_object.h"
#include "php_crypto_params.h"
#include "zend_exceptions.h"
#include "zend_smart_string.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>

#if PHP_VERSION_ID < 80000
#include "crypto_cipher_legacy_arginfo.h"
#else
#include "crypto_cipher_arginfo.h"
#endif

/* ERRORS */

PHP_CRYPTO_EXCEPTION_DEFINE(Cipher)
PHP_CRYPTO_ERROR_INFO_BEGIN(Cipher)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ALGORITHM_NOT_FOUND,
	"Cipher '%s' algorithm not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	STATIC_METHOD_NOT_FOUND,
	"Cipher static method '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	STATIC_METHOD_TOO_MANY_ARGS,
	"Cipher static method %s can accept max two arguments"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	MODE_NOT_FOUND,
	"Cipher mode not found"
)
/* not used anymore but kept because the exception codes depend on the entries order */
PHP_CRYPTO_ERROR_INFO_ENTRY(
	MODE_NOT_AVAILABLE,
	"Cipher mode %s is not available in installed OpenSSL library"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	AUTHENTICATION_NOT_SUPPORTED,
	"The authentication is not supported for %s cipher mode"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_LENGTH_INVALID,
	"Invalid length of key for cipher '%s' algorithm "
	"(required length: %d)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	IV_LENGTH_INVALID,
	"Invalid length of initial vector for cipher '%s' algorithm "
	"(required length: %d)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	AAD_SETTER_FORBIDDEN,
	"AAD setter has to be called before encryption or decryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	AAD_SETTER_FAILED,
	"AAD setter failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	AAD_LENGTH_HIGH,
	"AAD length can't exceed max integer length"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_GETTER_FORBIDDEN,
	"Tag getter has to be called after encryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_SETTER_FORBIDDEN,
	"Tag setter has to be called before decryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_GETTER_FAILED,
	"Tag getter failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_SETTER_FAILED,
	"Tag setter failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_LENGTH_SETTER_FORBIDDEN,
	"Tag length setter has to be called before encryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_LENGTH_LOW,
	"Tag length can't be lower than 32 bits (4 characters)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_LENGTH_HIGH,
	"Tag length can't exceed 128 bits (16 characters)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_VERIFY_FAILED,
	"Tag verification failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INIT_ALG_FAILED,
	"Initialization of cipher algorithm failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INIT_CTX_FAILED,
	"Initialization of cipher context failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INIT_ENCRYPT_FORBIDDEN,
	"Cipher object is already used for decryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INIT_DECRYPT_FORBIDDEN,
	"Cipher object is already used for encryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	UPDATE_FAILED,
	"Updating of cipher failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	UPDATE_ENCRYPT_FORBIDDEN,
	"Cipher object is not initialized for encryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	UPDATE_DECRYPT_FORBIDDEN,
	"Cipher object is not initialized for decryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FINISH_FAILED,
	"Finalizing of cipher failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FINISH_ENCRYPT_FORBIDDEN,
	"Cipher object is not initialized for encryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FINISH_DECRYPT_FORBIDDEN,
	"Cipher object is not initialized for decryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INPUT_DATA_LENGTH_HIGH,
	"Input data length can't exceed max integer length"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	TAG_LENGTH_FIXED,
	"Tag length for %s cipher mode has to be 128 bits (16 characters)"
)
PHP_CRYPTO_ERROR_INFO_END()


/* ARG INFOS */

/* cipher modes lookup table */
static const php_crypto_cipher_mode php_crypto_cipher_modes[] = {
	PHP_CRYPTO_CIPHER_MODE_ENTRY("ECB", EVP_CIPH_ECB_MODE),
	PHP_CRYPTO_CIPHER_MODE_ENTRY("CBC", EVP_CIPH_CBC_MODE),
	PHP_CRYPTO_CIPHER_MODE_ENTRY("CFB", EVP_CIPH_CFB_MODE),
	PHP_CRYPTO_CIPHER_MODE_ENTRY("OFB", EVP_CIPH_OFB_MODE),
	PHP_CRYPTO_CIPHER_MODE_ENTRY("CTR", EVP_CIPH_CTR_MODE),
	PHP_CRYPTO_CIPHER_MODE_ENTRY_EX("GCM", EVP_CIPH_GCM_MODE, 0, 0, 0, 0, EVP_CTRL_AEAD_SET_IVLEN),
	PHP_CRYPTO_CIPHER_MODE_ENTRY_EX("CCM", EVP_CIPH_CCM_MODE, 1, 1, 0, 1, EVP_CTRL_AEAD_SET_IVLEN),
	PHP_CRYPTO_CIPHER_MODE_ENTRY_EX("OCB", EVP_CIPH_OCB_MODE, 0, 1, 0, 0, EVP_CTRL_AEAD_SET_IVLEN),
	PHP_CRYPTO_CIPHER_MODE_ENTRY_EX("GCM-SIV", EVP_CIPH_GCM_SIV_MODE, 0, 0, 1, 1, 0),
	PHP_CRYPTO_CIPHER_MODE_ENTRY("XTS", EVP_CIPH_XTS_MODE),
	PHP_CRYPTO_CIPHER_MODE_ENTRY_END
};

/* stream ciphers do not have any mode so they are not in the lookup table */
static const php_crypto_cipher_mode php_crypto_cipher_mode_stream =
	PHP_CRYPTO_CIPHER_MODE_ENTRY("stream", EVP_CIPH_STREAM_CIPHER);
static const php_crypto_cipher_mode php_crypto_cipher_mode_chacha20_poly1305 =
	PHP_CRYPTO_CIPHER_MODE_ENTRY_EX("ChaCha20-Poly1305", EVP_CIPH_STREAM_CIPHER, 0, 0, 0, 0, 0);

/* class entry */
PHP_CRYPTO_API zend_class_entry *php_crypto_cipher_ce;

/* object handler */
static zend_object_handlers php_crypto_cipher_object_handlers;

/* {{{ php_crypto_cipher_get_algorithm_name */
static inline zval *php_crypto_cipher_get_algorithm_name(zval *object, zval *rv)
{
	return zend_read_property(php_crypto_cipher_ce, PHP_CRYPTO_OBJ_FOR_PROP(object),
			"algorithm", sizeof("algorithm")-1, 1, rv);
}
/* }}} */

/* {{{ php_crypto_cipher_object_free */
static void php_crypto_cipher_object_free(zend_object *object)
{
	php_crypto_cipher_object *intern = php_crypto_cipher_from_obj(object);

	EVP_CIPHER_CTX_free(PHP_CRYPTO_CIPHER_CTX(intern));
	EVP_CIPHER_free(PHP_CRYPTO_CIPHER_ALG(intern));
	if (PHP_CRYPTO_CIPHER_AAD(intern)) {
		efree(PHP_CRYPTO_CIPHER_AAD(intern));
	}
	if (PHP_CRYPTO_CIPHER_TAG(intern)) {
		efree(PHP_CRYPTO_CIPHER_TAG(intern));
	}

	zend_object_std_dtor(&intern->std);
}
/* }}} */

/* {{{ php_crypto_cipher_object_create */
static zend_object *php_crypto_cipher_object_create(zend_class_entry *class_type)
{
	php_crypto_cipher_object *intern = zend_object_alloc(sizeof(*intern), class_type);

	zend_object_std_init(&intern->std, class_type);
	object_properties_init(&intern->std, class_type);
	intern->std.handlers = &php_crypto_cipher_object_handlers;

	PHP_CRYPTO_CIPHER_CTX(intern) = EVP_CIPHER_CTX_new();
	if (!PHP_CRYPTO_CIPHER_CTX(intern)) {
		php_error(E_ERROR, "Creating Cipher object failed");
	}
	/* this is a default len for the tag */
	PHP_CRYPTO_CIPHER_TAG_LEN(intern) = PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_DEFAULT;

	return &intern->std;
}
/* }}} */

/* {{{ php_crypto_cipher_object_clone */
static zend_object *php_crypto_cipher_object_clone(php_crypto_handler_object *handler_object)
{
	zend_object *old_object = PHP_CRYPTO_HANDLER_OBJ(handler_object);
	zend_object *new_object = php_crypto_cipher_object_create(old_object->ce);
	php_crypto_cipher_object *old_intern = php_crypto_cipher_from_obj(old_object);
	php_crypto_cipher_object *new_intern = php_crypto_cipher_from_obj(new_object);
	bool copy_success;

	zend_objects_clone_members(new_object, old_object);

	new_intern->status = old_intern->status;
	if (PHP_CRYPTO_CIPHER_ALG(old_intern) && EVP_CIPHER_up_ref(PHP_CRYPTO_CIPHER_ALG(old_intern))) {
		PHP_CRYPTO_CIPHER_ALG(new_intern) = PHP_CRYPTO_CIPHER_ALG(old_intern);
	}
	/* the tag length can be set without setting the tag */
	PHP_CRYPTO_CIPHER_TAG_LEN(new_intern) = PHP_CRYPTO_CIPHER_TAG_LEN(old_intern);
	if (PHP_CRYPTO_CIPHER_TAG(old_intern)) {
		PHP_CRYPTO_CIPHER_TAG(new_intern) = emalloc(PHP_CRYPTO_CIPHER_TAG_LEN(old_intern) + 1);
		memcpy(PHP_CRYPTO_CIPHER_TAG(new_intern),
				PHP_CRYPTO_CIPHER_TAG(old_intern),
				PHP_CRYPTO_CIPHER_TAG_LEN(old_intern) + 1);
	}
	if (PHP_CRYPTO_CIPHER_AAD(old_intern)) {
		PHP_CRYPTO_CIPHER_AAD(new_intern) = emalloc(PHP_CRYPTO_CIPHER_AAD_LEN(old_intern) + 1);
		memcpy(PHP_CRYPTO_CIPHER_AAD(new_intern),
				PHP_CRYPTO_CIPHER_AAD(old_intern),
				PHP_CRYPTO_CIPHER_AAD_LEN(old_intern) + 1);
		PHP_CRYPTO_CIPHER_AAD_LEN(new_intern) = PHP_CRYPTO_CIPHER_AAD_LEN(old_intern);
	}

	/* the context cannot be copied before init and it would be set again by init anyway */
	if (old_intern->status == PHP_CRYPTO_CIPHER_STATUS_CLEAR) {
		return new_object;
	}

	copy_success = EVP_CIPHER_CTX_copy(
			PHP_CRYPTO_CIPHER_CTX(new_intern), PHP_CRYPTO_CIPHER_CTX(old_intern));
	if (!copy_success) {
		php_error(E_ERROR, "Cloning of Cipher object failed");
	}

	return new_object;
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_cipher)
{
	/* CipherException registration */
	PHP_CRYPTO_EXCEPTION_CE(Cipher) = register_class_Crypto_CipherException(PHP_CRYPTO_EXCEPTION_CE(Crypto));
	PHP_CRYPTO_ERROR_INFO_REGISTER(Cipher);

	/* Cipher class */
	php_crypto_cipher_ce = register_class_Crypto_Cipher();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_cipher_ce);
	php_crypto_cipher_ce->create_object = php_crypto_cipher_object_create;
	memcpy(&php_crypto_cipher_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_cipher_object_handlers.offset = offsetof(php_crypto_cipher_object, std);
	php_crypto_cipher_object_handlers.free_obj = php_crypto_cipher_object_free;
	php_crypto_cipher_object_handlers.clone_obj = php_crypto_cipher_object_clone;

	return SUCCESS;
}
/* }}} */

/* METHODS */

/* {{{ php_crypto_get_algorithm_object_ex */
static inline void php_crypto_cipher_set_algorithm_name(zval *object,
		const char *algorithm, size_t algorithm_len)
{
	/* the supplied string belongs to the caller so only its copy can be changed */
	zend_string *algorithm_uc = zend_string_init(algorithm, algorithm_len, 0);

	php_crypto_str_toupper(ZSTR_VAL(algorithm_uc), ZSTR_LEN(algorithm_uc));
	zend_update_property_str(php_crypto_cipher_ce, PHP_CRYPTO_OBJ_FOR_PROP(object),
			"algorithm", sizeof("algorithm")-1, algorithm_uc);
	zend_string_release(algorithm_uc);
}
/* }}} */

/* {{{ php_crypto_cipher_is_provided_supported
	Checks if the cipher that can be only fetched from the provider is supported. This is limited to
	authenticated modes (e.g. AES-GCM-SIV) because the rest are ciphers that are either not usable
	(NULL, TLS specific) or need some special handling (CTS) */
static bool php_crypto_cipher_is_provided_supported(const EVP_CIPHER *cipher)
{
	const php_crypto_cipher_mode *mode = php_crypto_get_cipher_mode(cipher);

	return mode && mode->auth_enc;
}
/* }}} */

/* {{{ php_crypto_get_cipher_algorithm */
PHP_CRYPTO_API EVP_CIPHER *php_crypto_get_cipher_algorithm(
		const char *algorithm, size_t algorithm_len)
{
	const EVP_CIPHER *cipher;
	EVP_CIPHER *provided_cipher;

	if (algorithm_len > PHP_CRYPTO_CIPHER_ALGORITHM_LEN_MAX) {
		return NULL;
	}

	/* the name is case insensitive */
	cipher = EVP_get_cipherbyname(algorithm);
	if (cipher) {
		/* it is static so freeing does nothing */
		return (EVP_CIPHER *) cipher;
	}

	/* the only reason of the failure is that it is not found so there is no need to keep the error */
	ERR_set_mark();
	provided_cipher = EVP_CIPHER_fetch(NULL, algorithm, NULL);
	ERR_pop_to_mark();
	if (provided_cipher && !php_crypto_cipher_is_provided_supported(provided_cipher)) {
		EVP_CIPHER_free(provided_cipher);
		provided_cipher = NULL;
	}
	return provided_cipher;
}
/* }}} */

/* {{{ php_crypto_get_cipher_algorithm_from_params_ex */
static EVP_CIPHER *php_crypto_get_cipher_algorithm_from_params_ex(
		zval *object, const char *algorithm, size_t algorithm_len, zval *pz_mode,
		zval *pz_key_size, bool is_static)
{
	EVP_CIPHER *cipher;
	smart_string alg_buf = {0};

	/* if mode is not set, then it is already contained in the algorithm string */
	if (!pz_mode || Z_TYPE_P(pz_mode) == IS_NULL) {
		cipher = php_crypto_get_cipher_algorithm(algorithm, algorithm_len);
		if (!cipher) {
			if (is_static) {
				php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, STATIC_METHOD_NOT_FOUND),
						algorithm);
			} else {
				php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, ALGORITHM_NOT_FOUND),
						algorithm);
			}
		} else if (object) {
			php_crypto_cipher_set_algorithm_name(object, algorithm, algorithm_len);
		}
		return cipher;
	}

	smart_string_appendl(&alg_buf, algorithm, algorithm_len);
	smart_string_appendc(&alg_buf, '-');

	/* copy key size if available */
	if (pz_key_size && Z_TYPE_P(pz_key_size) != IS_NULL) {
		zend_string *key_size = zval_get_string(pz_key_size);
		if (ZSTR_LEN(key_size) > 0) {
			smart_string_appendl(&alg_buf, ZSTR_VAL(key_size), ZSTR_LEN(key_size));
			smart_string_appendc(&alg_buf, '-');
		}
		zend_string_release(key_size);
	}

	/* copy mode */
	if (Z_TYPE_P(pz_mode) == IS_LONG) {
		const php_crypto_cipher_mode *mode = php_crypto_get_cipher_mode_ex(Z_LVAL_P(pz_mode));
		if (!mode) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, MODE_NOT_FOUND));
			smart_string_free(&alg_buf);
			return NULL;
		}
		smart_string_appends(&alg_buf, mode->name);
	} else if (Z_TYPE_P(pz_mode) == IS_STRING) {
		smart_string_appendl(&alg_buf, Z_STRVAL_P(pz_mode), Z_STRLEN_P(pz_mode));
	} else {
		zend_string *mode_str = zval_get_string(pz_mode);
		smart_string_appendl(&alg_buf, ZSTR_VAL(mode_str), ZSTR_LEN(mode_str));
		zend_string_release(mode_str);
	}

	smart_string_0(&alg_buf);
	cipher = php_crypto_get_cipher_algorithm(alg_buf.c, alg_buf.len);
	if (!cipher) {
		if (is_static) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, STATIC_METHOD_NOT_FOUND), alg_buf.c);
		} else {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, ALGORITHM_NOT_FOUND), alg_buf.c);
		}
	} else if (object) {
		php_crypto_cipher_set_algorithm_name(object, alg_buf.c, alg_buf.len);
	}
	smart_string_free(&alg_buf);
	return cipher;
}
/* }}} */

/* {{{ php_crypto_get_cipher_algorithm_from_params */
PHP_CRYPTO_API EVP_CIPHER *php_crypto_get_cipher_algorithm_from_params(
		const char *algorithm, size_t algorithm_len, zval *pz_mode, zval *pz_key_size)
{
	return php_crypto_get_cipher_algorithm_from_params_ex(
			NULL, algorithm, algorithm_len, pz_mode, pz_key_size, 0);
}
/* }}} */

/* {{{ php_crypto_cipher_set_alg */
static void php_crypto_cipher_set_alg(php_crypto_cipher_object *intern, EVP_CIPHER *cipher)
{
	EVP_CIPHER_free(PHP_CRYPTO_CIPHER_ALG(intern));
	PHP_CRYPTO_CIPHER_ALG(intern) = cipher;
	/* the context has to be always initialized for the new algorithm */
	intern->status = PHP_CRYPTO_CIPHER_STATUS_CLEAR;
}
/* }}} */

/* {{{ php_crypto_set_cipher_algorithm_ex */
static int php_crypto_set_cipher_algorithm_ex(php_crypto_cipher_object *intern,
		const char *algorithm, size_t algorithm_len)
{
	EVP_CIPHER *cipher = php_crypto_get_cipher_algorithm(algorithm, algorithm_len);
	if (!cipher) {
		return FAILURE;
	}
	php_crypto_cipher_set_alg(intern, cipher);
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_set_cipher_algorithm */
static int php_crypto_set_cipher_algorithm(zval *object,
		const char *algorithm, size_t algorithm_len)
{
	php_crypto_cipher_object *intern = Z_CRYPTO_CIPHER_P(object);
	php_crypto_cipher_set_algorithm_name(object, algorithm, algorithm_len);
	return php_crypto_set_cipher_algorithm_ex(intern, algorithm, algorithm_len);
}
/* }}} */

/* {{{ php_crypto_set_cipher_algorithm_from_params_ex */
static int php_crypto_set_cipher_algorithm_from_params_ex(
		zval *object, const char *algorithm, size_t algorithm_len,
		zval *pz_mode, zval *pz_key_size, bool is_static)
{
	php_crypto_cipher_object *intern = Z_CRYPTO_CIPHER_P(object);
	EVP_CIPHER *cipher = php_crypto_get_cipher_algorithm_from_params_ex(
			object, algorithm, algorithm_len, pz_mode, pz_key_size, is_static);

	if (!cipher) {
		return FAILURE;
	}

	php_crypto_cipher_set_alg(intern, cipher);
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_set_cipher_algorithm_from_params */
static int php_crypto_set_cipher_algorithm_from_params(
		zval *object, const char *algorithm, size_t algorithm_len,
		zval *pz_mode, zval *pz_key_size)
{
	return php_crypto_set_cipher_algorithm_from_params_ex(
			object, algorithm, algorithm_len, pz_mode, pz_key_size, 0);
}
/* }}} */

/* {{{ php_crypto_get_cipher_mode_ex */
PHP_CRYPTO_API const php_crypto_cipher_mode *php_crypto_get_cipher_mode_ex(long mode_value)
{
	const php_crypto_cipher_mode *mode;

	for (mode = php_crypto_cipher_modes; mode->name; mode++) {
		if (mode_value == mode->value) {
			return mode;
		}
	}
	return NULL;
}
/* }}} */

/* {{{ php_crypto_get_cipher_mode */
PHP_CRYPTO_API const php_crypto_cipher_mode *php_crypto_get_cipher_mode(const EVP_CIPHER *cipher)
{
	int mode_value = EVP_CIPHER_get_mode(cipher);

	if (mode_value != EVP_CIPH_STREAM_CIPHER) {
		return php_crypto_get_cipher_mode_ex(mode_value);
	}
	if (EVP_CIPHER_is_a(cipher, "ChaCha20-Poly1305")) {
		return &php_crypto_cipher_mode_chacha20_poly1305;
	}
	/* other authenticated stream ciphers (e.g. RC4-HMAC-MD5 used for TLS) are not supported */
	if (EVP_CIPHER_get_flags(cipher) & EVP_CIPH_FLAG_AEAD_CIPHER) {
		return NULL;
	}
	return &php_crypto_cipher_mode_stream;
}
/* }}} */

/* {{{ php_crypto_cipher_is_mode_authenticated_ex */
static int php_crypto_cipher_is_mode_authenticated_ex(const php_crypto_cipher_mode *mode)
{
	if (!mode) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, MODE_NOT_FOUND));
		return FAILURE;
	}
	if (!mode->auth_enc) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, AUTHENTICATION_NOT_SUPPORTED),
				mode->name);
		return FAILURE;
	}
	return SUCCESS;
}

/* {{{ php_crypto_cipher_is_mode_authenticated */
static int php_crypto_cipher_is_mode_authenticated(php_crypto_cipher_object *intern)
{
	return php_crypto_cipher_is_mode_authenticated_ex(
			php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern)));
}
/* }}} */

/* {{{ php_crypto_cipher_set_tag */
PHP_CRYPTO_API int php_crypto_cipher_set_tag(EVP_CIPHER_CTX *cipher_ctx,
		const php_crypto_cipher_mode *mode, unsigned char *tag, int tag_len)
{
	static const unsigned char zero_tag[PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX] = { 0 };

	if (!tag) {
		return SUCCESS;
	}
	/* Some OpenSSL versions do not compute the GCM-SIV tag for empty data and compare the supplied
	 * tag with zeros so the empty data with any AAD could be forged. The probability that such tag
	 * is valid is negligible so it can be always rejected. */
	if (mode->value == EVP_CIPH_GCM_SIV_MODE &&
			tag_len == sizeof(zero_tag) && !memcmp(tag, zero_tag, sizeof(zero_tag))) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_VERIFY_FAILED));
		return FAILURE;
	}
	if ((mode->auth_tag_len_init &&
				EVP_CIPHER_CTX_ctrl(cipher_ctx, mode->auth_set_tag_flag, tag_len, NULL) <= 0) ||
			EVP_CIPHER_CTX_ctrl(cipher_ctx, mode->auth_set_tag_flag, tag_len, tag) <= 0) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_SETTER_FAILED));
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_set_iv_len */
PHP_CRYPTO_API int php_crypto_cipher_set_iv_len(EVP_CIPHER_CTX *cipher_ctx,
		const php_crypto_cipher_mode *mode, int iv_len)
{
	/* OpenSSL ignores the length for some ciphers and then it would read after the end of IV */
	if (!mode->auth_ivlen_flag ||
			EVP_CIPHER_CTX_ctrl(cipher_ctx, mode->auth_ivlen_flag, iv_len, NULL) <= 0) {
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_check_tag_len */
PHP_CRYPTO_API int php_crypto_cipher_check_tag_len(
		const php_crypto_cipher_mode *mode, zend_long tag_len)
{
	if (mode->auth_tag_len_fixed && tag_len != PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_LENGTH_FIXED), mode->name);
		return FAILURE;
	}
	if (tag_len < PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MIN) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_LENGTH_LOW));
		return FAILURE;
	}
	if (tag_len > PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_LENGTH_HIGH));
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_check_key_len */
static int php_crypto_cipher_check_key_len(zval *zobject, php_crypto_cipher_object *intern,
		size_t key_len)
{
	int int_key_len, alg_key_len = EVP_CIPHER_get_key_length(PHP_CRYPTO_CIPHER_ALG(intern));
	zval rv;

	if (php_crypto_str_size_to_int(key_len, &int_key_len) == SUCCESS &&
			int_key_len != alg_key_len &&
			!EVP_CIPHER_CTX_set_key_length(PHP_CRYPTO_CIPHER_CTX(intern), int_key_len)) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, KEY_LENGTH_INVALID),
				Z_STRVAL_P(php_crypto_cipher_get_algorithm_name(zobject, &rv)), alg_key_len);
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_check_iv_len */
static int php_crypto_cipher_check_iv_len(zval *zobject, php_crypto_cipher_object *intern,
		const php_crypto_cipher_mode *mode, size_t iv_len)
{
	int int_iv_len, alg_iv_len = EVP_CIPHER_get_iv_length(PHP_CRYPTO_CIPHER_ALG(intern));
	zval rv;

	if (php_crypto_str_size_to_int(iv_len, &int_iv_len) == FAILURE) {
		return FAILURE;
	}

	if (int_iv_len == alg_iv_len) {
		return SUCCESS;
	}

	if (int_iv_len == INT_MAX || php_crypto_cipher_set_iv_len(
			PHP_CRYPTO_CIPHER_CTX(intern), mode, int_iv_len) == FAILURE) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, IV_LENGTH_INVALID),
				Z_STRVAL_P(php_crypto_cipher_get_algorithm_name(zobject, &rv)), alg_iv_len);
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_init_ex */
static php_crypto_cipher_object *php_crypto_cipher_init_ex(
		zval *zobject, char *key, size_t key_len,
		char *iv, size_t iv_len, int enc)
{
	const php_crypto_cipher_mode *mode;
	php_crypto_cipher_object *intern = Z_CRYPTO_CIPHER_P(zobject);

	/* check algorithm status */
	if (enc && PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_DECRYPTION(intern)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, INIT_ENCRYPT_FORBIDDEN));
		return NULL;
	} else if (!enc && PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_ENCRYPTION(intern)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, INIT_DECRYPT_FORBIDDEN));
		return NULL;
	}

	/* get mode */
	mode = php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern));
	if (!mode) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, MODE_NOT_FOUND));
		return NULL;
	}

	/* initialize encryption/decryption */
	if (!EVP_CipherInit_ex(PHP_CRYPTO_CIPHER_CTX(intern), PHP_CRYPTO_CIPHER_ALG(intern),
			NULL, NULL, NULL, enc)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, INIT_ALG_FAILED));
		return NULL;
	}

	/* check key length */
	if (php_crypto_cipher_check_key_len(zobject, intern, key_len) == FAILURE) {
		return NULL;
	}

	/* some modes require pre-setting tag length */
	if (mode->auth_tag_len_init && enc) {
		EVP_CIPHER_CTX_ctrl(PHP_CRYPTO_CIPHER_CTX(intern), mode->auth_set_tag_flag,
				PHP_CRYPTO_CIPHER_TAG_LEN(intern), NULL);
	}

	/* check initialization vector length */
	if (php_crypto_cipher_check_iv_len(zobject, intern, mode, iv_len) == FAILURE) {
		return NULL;
	}

	if (mode->auth_enc && !enc &&
			php_crypto_cipher_set_tag(PHP_CRYPTO_CIPHER_CTX(intern), mode,
				PHP_CRYPTO_CIPHER_TAG(intern),
				PHP_CRYPTO_CIPHER_TAG(intern) ? PHP_CRYPTO_CIPHER_TAG_LEN(intern) : 0) == FAILURE) {
		return NULL;
	}

	/* initialize encryption */
	if (!EVP_CipherInit_ex(PHP_CRYPTO_CIPHER_CTX(intern), NULL, NULL,
			(unsigned char *) key, (unsigned char *) iv, enc)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, INIT_CTX_FAILED));
		return NULL;
	}
	PHP_CRYPTO_CIPHER_SET_STATUS(intern, enc, INIT);


	return intern;
}
/* }}} */

/* {{{ php_crypto_cipher_init */
static inline void php_crypto_cipher_init(INTERNAL_FUNCTION_PARAMETERS, int enc)
{
	char *key, *iv = NULL;
	size_t key_len, iv_len = 0;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|s",
			&key, &key_len, &iv, &iv_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	if (php_crypto_cipher_init_ex(ZEND_THIS, key, key_len, iv, iv_len, enc)) {
		RETURN_TRUE;
	} else {
		RETURN_FALSE;
	}
}
/* }}} */

/* {{{ php_crypto_cipher_write_aad */
PHP_CRYPTO_API int php_crypto_cipher_write_aad(
		EVP_CIPHER_CTX *cipher_ctx, unsigned char *aad, int aad_len)
{
	int outlen, ret;

	if (aad) {
		ret = EVP_CipherUpdate(cipher_ctx, NULL, &outlen, aad, aad_len);
	} else {
		unsigned char buf[4];
		ret = EVP_CipherUpdate(cipher_ctx, NULL, &outlen, buf, 0);
	}

	if (!ret) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, AAD_SETTER_FAILED));
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_write_inlen */
static int php_crypto_cipher_write_inlen(
		EVP_CIPHER_CTX *cipher_ctx, int inlen)
{
	int outlen;

	if (!EVP_CipherUpdate(cipher_ctx, NULL, &outlen, NULL, inlen)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, UPDATE_FAILED));
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_auth_init */
static int php_crypto_cipher_auth_init(
		php_crypto_cipher_object *intern, int inlen)
{
	EVP_CIPHER_CTX *cipher_ctx = PHP_CRYPTO_CIPHER_CTX(intern);
	const php_crypto_cipher_mode *mode = php_crypto_get_cipher_mode(
				PHP_CRYPTO_CIPHER_ALG(intern));

	/* auth init is just for auth modes */
	if (!mode->auth_enc) {
		return SUCCESS;
	}

	/* check if plain text length needs to be initialized (CCM mode) */
	if (mode->auth_inlen_init && php_crypto_cipher_write_inlen(
			cipher_ctx, inlen) == FAILURE) {
		return FAILURE;
	}

	/* write additional authenticated data */
	if (php_crypto_cipher_write_aad(
			cipher_ctx,
			PHP_CRYPTO_CIPHER_AAD(intern),
			PHP_CRYPTO_CIPHER_AAD_LEN(intern)) == FAILURE) {
		return FAILURE;
	}

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_update_ctx */
static int php_crypto_cipher_update_ctx(
		php_crypto_cipher_object *intern, const php_crypto_cipher_mode *mode, int enc,
		char *out, int *out_len, const char *data, int data_len)
{
	if (!EVP_CipherUpdate(PHP_CRYPTO_CIPHER_CTX(intern),
			(unsigned char *) out, out_len, (const unsigned char *) data, data_len)) {
		/* the tag is verified during the update if the length is pre-initialized (CCM mode) */
		if (!enc && mode->auth_inlen_init) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_VERIFY_FAILED));
		} else {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, UPDATE_FAILED));
		}
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_finish_ctx */
static int php_crypto_cipher_finish_ctx(
		php_crypto_cipher_object *intern, const php_crypto_cipher_mode *mode, int enc,
		char *out, int *out_len)
{
	*out_len = 0;
	if (!enc && mode->auth_inlen_init) {
		/* already verified during the update */
		return SUCCESS;
	}
	/* older OpenSSL versions accept any data for ChaCha20-Poly1305 if the tag is not set */
	if (!enc && mode->auth_enc &&
			EVP_CIPHER_CTX_get_tag_length(PHP_CRYPTO_CIPHER_CTX(intern)) <= 0) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_VERIFY_FAILED));
		return FAILURE;
	}
	if (!EVP_CipherFinal_ex(PHP_CRYPTO_CIPHER_CTX(intern), (unsigned char *) out, out_len)) {
		if (!enc && mode->auth_enc) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_VERIFY_FAILED));
		} else {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, FINISH_FAILED));
		}
		return FAILURE;
	}
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_cipher_update */
static inline void php_crypto_cipher_update(INTERNAL_FUNCTION_PARAMETERS, int enc)
{
	php_crypto_cipher_object *intern;
	const php_crypto_cipher_mode *mode;
	zend_string *out;
	char *data;
	size_t data_str_size;
	int out_len, update_len, data_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &data, &data_str_size) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	if (php_crypto_str_size_to_int(data_str_size, &data_len)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, INPUT_DATA_LENGTH_HIGH));
		RETURN_FALSE;
	}

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);

	/* check algorithm status */
	if (enc && !PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_ENCRYPTION(intern)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, UPDATE_ENCRYPT_FORBIDDEN));
		RETURN_FALSE;
	} else if (!enc && !PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_DECRYPTION(intern)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, UPDATE_DECRYPT_FORBIDDEN));
		RETURN_FALSE;
	}

	/* if the crypto is in init state (first update), then do auth init */
	if (PHP_CRYPTO_CIPHER_IS_IN_INIT_STATE(intern) &&
			php_crypto_cipher_auth_init(intern, data_len) == FAILURE) {
		RETURN_FALSE;
	}

	out_len = data_len + EVP_CIPHER_get_block_size(PHP_CRYPTO_CIPHER_ALG(intern));
	update_len = out_len;
	out = zend_string_alloc(out_len, 0);

	/* get mode info */
	mode = php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern));

	/* update encryption context */
	if (php_crypto_cipher_update_ctx(
			intern, mode, enc, ZSTR_VAL(out), &update_len, data, data_len) == FAILURE) {
		zend_string_release(out);
		RETURN_FALSE;
	}
	PHP_CRYPTO_CIPHER_SET_STATUS(intern, enc, UPDATE);
	if (out_len > update_len) {
		out = zend_string_realloc(out, update_len, 0);
	}
	ZSTR_VAL(out)[update_len] = 0;
	RETURN_STR(out);
}
/* }}} */

/* {{{ php_crypto_cipher_finish */
static inline void php_crypto_cipher_finish(INTERNAL_FUNCTION_PARAMETERS, int enc)
{
	php_crypto_cipher_object *intern;
	zend_string *out;
	const php_crypto_cipher_mode *mode;
	int out_len, final_len = 0;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);

	/* check algorithm status */
	if (enc && !PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_ENCRYPTION(intern)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, FINISH_ENCRYPT_FORBIDDEN));
		RETURN_FALSE;
	} else if (!enc && !PHP_CRYPTO_CIPHER_IS_INITIALIZED_FOR_DECRYPTION(intern)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, FINISH_DECRYPT_FORBIDDEN));
		RETURN_FALSE;
	}

	out_len = EVP_CIPHER_get_block_size(PHP_CRYPTO_CIPHER_ALG(intern));
	out = zend_string_alloc(out_len, 0);

	/* get mode info */
	mode = php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern));

	/* if there was no update, then AAD and empty data have not been processed yet */
	if (mode->auth_enc && PHP_CRYPTO_CIPHER_IS_IN_INIT_STATE(intern) &&
			(php_crypto_cipher_auth_init(intern, 0) == FAILURE ||
			php_crypto_cipher_update_ctx(
				intern, mode, enc, ZSTR_VAL(out), &final_len, "", 0) == FAILURE)) {
		zend_string_release(out);
		RETURN_FALSE;
	}

	/* finalize cipher context */
	if (php_crypto_cipher_finish_ctx(intern, mode, enc, ZSTR_VAL(out), &final_len) == FAILURE) {
		zend_string_release(out);
		RETURN_FALSE;
	}
	PHP_CRYPTO_CIPHER_SET_STATUS(intern, enc, FINAL);
	if (out_len > final_len) {
		out = zend_string_realloc(out, final_len, 0);
	}
	ZSTR_VAL(out)[final_len] = 0;
	RETURN_STR(out);
}
/* }}} */

/* {{{ php_crypto_cipher_crypt */
static inline void php_crypto_cipher_crypt(INTERNAL_FUNCTION_PARAMETERS, int enc)
{
	php_crypto_cipher_object *intern;
	zend_string *out;
	const php_crypto_cipher_mode *mode;
	char *data, *key, *iv = NULL;
	size_t data_str_size, key_len, iv_len = 0;
	int data_len, update_len, out_len, final_len = 0;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "ss|s",
			&data, &data_str_size, &key, &key_len, &iv, &iv_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	if (php_crypto_str_size_to_int(data_str_size, &data_len)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, INPUT_DATA_LENGTH_HIGH));
		RETURN_FALSE;
	}

	intern = php_crypto_cipher_init_ex(ZEND_THIS, key, key_len, iv, iv_len, enc);
	if (intern == NULL) {
		RETURN_FALSE;
	}

	/* do auth init */
	if (php_crypto_cipher_auth_init(intern, data_len) == FAILURE) {
		RETURN_FALSE;
	}

	out_len = data_len + EVP_CIPHER_get_block_size(PHP_CRYPTO_CIPHER_ALG(intern));
	out = zend_string_alloc(out_len, 0);

	/* get mode info */
	mode = php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern));

	/* update encryption context */
	if (php_crypto_cipher_update_ctx(
			intern, mode, enc, ZSTR_VAL(out), &update_len, data, data_len) == FAILURE) {
		zend_string_release(out);
		RETURN_FALSE;
	}

	/* finalize cipher context */
	if (php_crypto_cipher_finish_ctx(
			intern, mode, enc, ZSTR_VAL(out) + update_len, &final_len) == FAILURE) {
		zend_string_release(out);
		RETURN_FALSE;
	}
	PHP_CRYPTO_CIPHER_SET_STATUS(intern, enc, FINAL);

	final_len += update_len;
	if (out_len > final_len) {
		out = zend_string_realloc(out, final_len, 0);
	}
	ZSTR_VAL(out)[final_len] = 0;
	RETURN_STR(out);
}
/* }}} */

/* {{{ php_crypto_cipher_add_name */
static void php_crypto_cipher_add_name(const OBJ_NAME *name, void *arg)
{
	if (!name->alias || ((php_crypto_names *) arg)->aliases) {
		php_crypto_names_add(name->name, arg);
	}
}
/* }}} */

/* {{{ php_crypto_cipher_add_provided_names */
static void php_crypto_cipher_add_provided_names(EVP_CIPHER *cipher, void *arg)
{
	if (EVP_get_cipherbyname(EVP_CIPHER_get0_name(cipher)) ||
			!php_crypto_cipher_is_provided_supported(cipher)) {
		return;
	}
	if (((php_crypto_names *) arg)->aliases) {
		EVP_CIPHER_names_do_all(cipher, php_crypto_names_add, arg);
	} else {
		php_crypto_names_add(EVP_CIPHER_get0_name(cipher), arg);
	}
}
/* }}} */

/* {{{ php_crypto_cipher_do_all */
static void php_crypto_cipher_do_all(php_crypto_names *names)
{
	OBJ_NAME_do_all(OBJ_NAME_TYPE_CIPHER_METH, php_crypto_cipher_add_name, names);
	EVP_CIPHER_do_all_provided(NULL, php_crypto_cipher_add_provided_names, names);
}
/* }}} */

/* {{{ php_crypto_cipher_has_algorithm */
static bool php_crypto_cipher_has_algorithm(const char *algorithm, size_t algorithm_len)
{
	EVP_CIPHER *cipher = php_crypto_get_cipher_algorithm(algorithm, algorithm_len);
	EVP_CIPHER_free(cipher);

	return cipher != NULL;
}
/* }}} */

/* {{{ proto static string Crypto\Cipher::getAlgorithms(bool $aliases = false,
			string $prefix = null)
	Returns cipher algorithms */
PHP_METHOD(Crypto_Cipher, getAlgorithms)
{
	php_crypto_fn_get_provided_names(INTERNAL_FUNCTION_PARAM_PASSTHRU,
			php_crypto_cipher_do_all);
}
/* }}} */

/* {{{ proto static bool Crypto\Cipher::hasAlgorithm(string $algorithm)
	Finds out whether algorithm exists */
PHP_METHOD(Crypto_Cipher, hasAlgorithm)
{
	char *algorithm;
	size_t algorithm_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&algorithm, &algorithm_len) == FAILURE) {
		return;
	}

	RETURN_BOOL(php_crypto_cipher_has_algorithm(algorithm, algorithm_len));
}
/* }}} */

/* {{{ proto static bool Crypto\Cipher::hasMode(int $mode)
	Finds out whether the cipher mode is supported by the used OpenSSL library */
PHP_METHOD(Crypto_Cipher, hasMode)
{
	zend_long mode;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "l", &mode) == FAILURE) {
		return;
	}

	if (mode == EVP_CIPH_GCM_SIV_MODE) {
		/* it depends on the used OpenSSL version */
		RETURN_BOOL(php_crypto_cipher_has_algorithm(ZEND_STRL("AES-128-GCM-SIV")));
	}
	RETURN_BOOL(php_crypto_get_cipher_mode_ex(mode) != NULL);
}
/* }}} */

/* {{{ proto static Crypto\Cipher::__callStatic(string $name, array $arguments)
	Cipher magic method for calling static methods */
PHP_METHOD(Crypto_Cipher, __callStatic)
{
	char *algorithm;
	int argc;
	size_t algorithm_len;
	zval *pz_mode, *pz_key_size = NULL, *args;
	HashPosition pos;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "sa",
			&algorithm, &algorithm_len, &args) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	argc = zend_hash_num_elements(Z_ARRVAL_P(args));
	if (argc > 2) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, STATIC_METHOD_TOO_MANY_ARGS), algorithm);
		return;
	}

	object_init_ex(return_value, php_crypto_cipher_ce);

	if (argc == 0) {
		if (php_crypto_set_cipher_algorithm(
				return_value, algorithm, algorithm_len) == FAILURE) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Cipher, STATIC_METHOD_NOT_FOUND), algorithm);
		}
		return;
	}

	zend_hash_internal_pointer_reset_ex(Z_ARRVAL_P(args), &pos);
	pz_mode = zend_hash_get_current_data_ex(Z_ARRVAL_P(args), &pos);
	if (argc == 2) {
		zend_hash_move_forward_ex(Z_ARRVAL_P(args), &pos);
		pz_key_size = zend_hash_get_current_data_ex(Z_ARRVAL_P(args), &pos);
	}
	php_crypto_set_cipher_algorithm_from_params_ex(
			return_value, algorithm, algorithm_len, pz_mode, pz_key_size, 1);
}
/* }}} */

/* {{{ proto Crypto\Cipher::__construct(string $algorithm, int $mode = NULL, string $key_size = NULL)
	Cipher constructor */
PHP_METHOD(Crypto_Cipher, __construct)
{
	char *algorithm;
	size_t algorithm_len;
	zval *mode = NULL, *key_size = NULL;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|zz",
			&algorithm, &algorithm_len, &mode, &key_size) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	php_crypto_set_cipher_algorithm_from_params(
			ZEND_THIS, algorithm, strlen(algorithm), mode, key_size);
}
/* }}} */

/* {{{ proto string Crypto\Cipher::getAlgorithmName()
	Returns cipher algorithm string */
PHP_METHOD(Crypto_Cipher, getAlgorithmName)
{
	zval *algorithm;
	zval rv;

	algorithm = php_crypto_cipher_get_algorithm_name(ZEND_THIS, &rv);
	RETURN_ZVAL(algorithm, 1, 0);
}
/* }}} */

/* {{{ proto bool Crypto\Cipher::encryptInit(string $key, string $iv = null)
	Initializes cipher encryption */
PHP_METHOD(Crypto_Cipher, encryptInit)
{
	php_crypto_cipher_init(INTERNAL_FUNCTION_PARAM_PASSTHRU, 1);
}

/* {{{ proto string Crypto\Cipher::encryptUpdate(string $data)
	Updates cipher encryption */
PHP_METHOD(Crypto_Cipher, encryptUpdate)
{
	php_crypto_cipher_update(INTERNAL_FUNCTION_PARAM_PASSTHRU, 1);
}

/* {{{ proto string Crypto\Cipher::encryptFinish()
	Finalizes cipher encryption */
PHP_METHOD(Crypto_Cipher, encryptFinish)
{
	php_crypto_cipher_finish(INTERNAL_FUNCTION_PARAM_PASSTHRU, 1);
}

/* {{{ proto string Crypto\Cipher::encrypt(string $data, string $key, string $iv = null)
	Encrypts text to ciphertext */
PHP_METHOD(Crypto_Cipher, encrypt)
{
	php_crypto_cipher_crypt(INTERNAL_FUNCTION_PARAM_PASSTHRU, 1);
}

/* {{{ proto void Crypto\Cipher::decryptInit(string $key, string $iv = null)
	Initializes cipher decryption */
PHP_METHOD(Crypto_Cipher, decryptInit)
{
	php_crypto_cipher_init(INTERNAL_FUNCTION_PARAM_PASSTHRU, 0);
}

/* {{{ proto string Crypto\Cipher::decryptUpdate(string $data)
	Updates cipher decryption */
PHP_METHOD(Crypto_Cipher, decryptUpdate)
{
	php_crypto_cipher_update(INTERNAL_FUNCTION_PARAM_PASSTHRU, 0);
}

/* {{{ proto string Crypto\Cipher::decryptFinish()
	Finalizes cipher decryption */
PHP_METHOD(Crypto_Cipher, decryptFinish)
{
	php_crypto_cipher_finish(INTERNAL_FUNCTION_PARAM_PASSTHRU, 0);
}

/* {{{ proto string Crypto\Cipher::decrypt(string $data, string $key, string $iv = null)
	Decrypts ciphertext to decrypted text */
PHP_METHOD(Crypto_Cipher, decrypt)
{
	php_crypto_cipher_crypt(INTERNAL_FUNCTION_PARAM_PASSTHRU, 0);
}

/* {{{ proto int Crypto\Cipher::getBlockSize()
	Returns cipher block size */
PHP_METHOD(Crypto_Cipher, getBlockSize)
{
	php_crypto_cipher_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	RETURN_LONG(EVP_CIPHER_get_block_size(PHP_CRYPTO_CIPHER_ALG(intern)));
}

/* {{{ proto int Crypto\Cipher::getKeyLength()
	Returns cipher key length */
PHP_METHOD(Crypto_Cipher, getKeyLength)
{
	php_crypto_cipher_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	RETURN_LONG(EVP_CIPHER_get_key_length(PHP_CRYPTO_CIPHER_ALG(intern)));
}

/* {{{ proto int Crypto\Cipher::getIVLength()
	Returns cipher IV length */
PHP_METHOD(Crypto_Cipher, getIVLength)
{
	php_crypto_cipher_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	RETURN_LONG(EVP_CIPHER_get_iv_length(PHP_CRYPTO_CIPHER_ALG(intern)));
}

/* {{{ proto int Crypto\Cipher::getMode()
	Returns cipher mode */
PHP_METHOD(Crypto_Cipher, getMode)
{
	php_crypto_cipher_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	RETURN_LONG(PHP_CRYPTO_CIPHER_MODE_VALUE(intern));
}
/* }}} */

/* {{{ proto string Crypto\Cipher::getTag()
	Returns authentication tag */
PHP_METHOD(Crypto_Cipher, getTag)
{
	php_crypto_cipher_object *intern;
	const php_crypto_cipher_mode *mode;
	zend_string *tag;
	int tag_len;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	mode = php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern));
	if (php_crypto_cipher_is_mode_authenticated_ex(mode) == FAILURE) {
		RETURN_FALSE;
	}

	if (intern->status != PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_FINAL) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_GETTER_FORBIDDEN));
		RETURN_FALSE;
	}

	tag_len = PHP_CRYPTO_CIPHER_TAG_LEN(intern);
	tag = zend_string_alloc(tag_len, 0);
	ZSTR_VAL(tag)[tag_len] = 0;

	if (!EVP_CIPHER_CTX_ctrl(PHP_CRYPTO_CIPHER_CTX(intern),
			mode->auth_get_tag_flag, tag_len, ZSTR_VAL(tag))) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_GETTER_FAILED));
		zend_string_release(tag);
		RETURN_FALSE;
	}

	RETURN_STR(tag);
}
/* }}} */

/* {{{ proto bool Crypto\Cipher::setTag(string $tag)
	Sets authentication tag */
PHP_METHOD(Crypto_Cipher, setTag)
{
	php_crypto_cipher_object *intern;
	const php_crypto_cipher_mode *mode;
	char *tag;
	size_t tag_str_size;
	int tag_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &tag, &tag_str_size) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	mode = php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern));
	if (php_crypto_cipher_is_mode_authenticated_ex(mode) == FAILURE ||
			php_crypto_str_size_to_int(tag_str_size, &tag_len) == FAILURE ||
			php_crypto_cipher_check_tag_len(mode, tag_len) == FAILURE) {
		RETURN_FALSE;
	}

	if (intern->status == PHP_CRYPTO_CIPHER_STATUS_CLEAR) {
		if (!PHP_CRYPTO_CIPHER_TAG(intern)) {
			PHP_CRYPTO_CIPHER_TAG(intern) = emalloc(tag_len + 1);
		} else if (PHP_CRYPTO_CIPHER_TAG_LEN(intern) < tag_len) {
			PHP_CRYPTO_CIPHER_TAG(intern) = erealloc(
					PHP_CRYPTO_CIPHER_TAG(intern), tag_len + 1);
		}
		memcpy(PHP_CRYPTO_CIPHER_TAG(intern), tag, tag_len + 1);
		PHP_CRYPTO_CIPHER_TAG_LEN(intern) = tag_len;
	} else if (intern->status == PHP_CRYPTO_CIPHER_STATUS_DECRYPT_INIT) {
		if (php_crypto_cipher_set_tag(PHP_CRYPTO_CIPHER_CTX(intern), mode,
				(unsigned char *) tag, tag_len) == FAILURE) {
			RETURN_FALSE;
		}
	} else {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_SETTER_FORBIDDEN));
		RETURN_FALSE;
	}
	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool Crypto\Cipher::setTagLength(int $tag_length)
	Set authentication tag length */
PHP_METHOD(Crypto_Cipher, setTagLength)
{
	php_crypto_cipher_object *intern;
	const php_crypto_cipher_mode *mode;
	zend_long tag_len_long;
	int tag_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "l", &tag_len_long) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	mode = php_crypto_get_cipher_mode(PHP_CRYPTO_CIPHER_ALG(intern));
	if (php_crypto_cipher_is_mode_authenticated_ex(mode) == FAILURE ||
			PHP_CRYPTO_CIPHER_TAG(intern) ||
			php_crypto_long_to_int(tag_len_long, &tag_len) == FAILURE ||
			php_crypto_cipher_check_tag_len(mode, tag_len) == FAILURE) {
		RETURN_FALSE;
	}

	if (intern->status != PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_INIT &&
			intern->status != PHP_CRYPTO_CIPHER_STATUS_CLEAR) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, TAG_LENGTH_SETTER_FORBIDDEN));
		RETURN_FALSE;
	}

	if (mode->auth_tag_len_init && intern->status == PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_INIT) {
		EVP_CIPHER_CTX_ctrl(PHP_CRYPTO_CIPHER_CTX(intern), mode->auth_set_tag_flag, tag_len, NULL);
	}
	PHP_CRYPTO_CIPHER_TAG_LEN(intern) = tag_len;

	RETURN_TRUE;
}
/* }}} */

/* {{{ proto bool Crypto\Cipher::setAAD(string $aad)
	Sets additional application data for authenticated encryption */
PHP_METHOD(Crypto_Cipher, setAAD)
{
	php_crypto_cipher_object *intern;
	char *aad;
	size_t aad_str_size;
	int aad_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &aad, &aad_str_size) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_CIPHER_P(ZEND_THIS);
	if (php_crypto_cipher_is_mode_authenticated(intern) == FAILURE) {
		RETURN_FALSE;
	}

	if (php_crypto_str_size_to_int(aad_str_size, &aad_len) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, AAD_LENGTH_HIGH));
		RETURN_FALSE;
	} else if (intern->status == PHP_CRYPTO_CIPHER_STATUS_CLEAR ||
			intern->status == PHP_CRYPTO_CIPHER_STATUS_ENCRYPT_INIT ||
			intern->status == PHP_CRYPTO_CIPHER_STATUS_DECRYPT_INIT) {
		if (!PHP_CRYPTO_CIPHER_AAD(intern)) {
			PHP_CRYPTO_CIPHER_AAD(intern) = emalloc(aad_len + 1);
		} else if (PHP_CRYPTO_CIPHER_AAD_LEN(intern) < aad_len) {
			PHP_CRYPTO_CIPHER_AAD(intern) = erealloc(
					PHP_CRYPTO_CIPHER_AAD(intern), aad_len + 1);
		}
		memcpy(PHP_CRYPTO_CIPHER_AAD(intern), aad, aad_len + 1);
		PHP_CRYPTO_CIPHER_AAD_LEN(intern) = aad_len;
	} else {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, AAD_SETTER_FORBIDDEN));
		RETURN_FALSE;
	}
	RETURN_TRUE;
}
/* }}} */
