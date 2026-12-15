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
#include "php_crypto_hash.h"
#include "php_crypto_mac.h"
#include "php_crypto_params.h"
#include "zend_exceptions.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#if PHP_VERSION_ID < 80000
#include "crypto_mac_legacy_arginfo.h"
#else
#include "crypto_mac_arginfo.h"
#endif

PHP_CRYPTO_EXCEPTION_DEFINE(MAC)
PHP_CRYPTO_ERROR_INFO_BEGIN(MAC)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	MAC_ALGORITHM_NOT_FOUND,
	"MAC algorithm '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_NOT_SUPPORTED,
	"MAC parameter '%s' is not supported by the algorithm"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_TYPE_INVALID,
	"MAC parameter '%s' has an invalid type"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_VALUE_INVALID,
	"MAC parameter '%s' must not contain null bytes"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	IV_REQUIRED,
	"MAC algorithm '%s' requires iv parameter"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INIT_FAILED,
	"Initialization of MAC algorithm '%s' failed (invalid key or parameters)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	UPDATE_FAILED,
	"Updating of MAC context failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DIGEST_FAILED,
	"Creating of MAC digest failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ALREADY_FINALIZED,
	"MAC object cannot be used after creating of digest"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CLONE_FAILED,
	"Cloning of MAC object failed"
)
PHP_CRYPTO_ERROR_INFO_END()

/* The key is passed separately and the rest is internal for TLS implementation in OpenSSL */
static const char *const php_crypto_mac_excluded_params[] = {
	OSSL_MAC_PARAM_KEY,
	OSSL_MAC_PARAM_DIGEST_NOINIT,
	OSSL_MAC_PARAM_DIGEST_ONESHOT,
	OSSL_MAC_PARAM_TLS_DATA_SIZE,
	NULL
};

/* class entries */
PHP_CRYPTO_API zend_class_entry *php_crypto_mac_ce;

/* object handler */
static zend_object_handlers php_crypto_mac_object_handlers;

/* {{{ php_crypto_mac_object_free */
static void php_crypto_mac_object_free(zend_object *object)
{
	php_crypto_mac_object *intern = php_crypto_mac_from_obj(object);

	EVP_MAC_CTX_free(intern->ctx);
	zend_object_std_dtor(&intern->std);
}
/* }}} */

/* {{{ php_crypto_mac_object_create */
static zend_object *php_crypto_mac_object_create(zend_class_entry *class_type)
{
	php_crypto_mac_object *intern = zend_object_alloc(sizeof(*intern), class_type);

	zend_object_std_init(&intern->std, class_type);
	object_properties_init(&intern->std, class_type);
	intern->std.handlers = &php_crypto_mac_object_handlers;

	return &intern->std;
}
/* }}} */

/* {{{ php_crypto_mac_object_clone */
static zend_object *php_crypto_mac_object_clone(php_crypto_handler_object *handler_object)
{
	zend_object *old_object = PHP_CRYPTO_HANDLER_OBJ(handler_object);
	zend_object *new_object = php_crypto_mac_object_create(old_object->ce);
	php_crypto_mac_object *old_intern = php_crypto_mac_from_obj(old_object);
	php_crypto_mac_object *new_intern = php_crypto_mac_from_obj(new_object);

	zend_objects_clone_members(new_object, old_object);

	new_intern->size = old_intern->size;
	new_intern->block_size = old_intern->block_size;
	if (old_intern->ctx) {
		/* it is not supported by all algorithms (e.g. GMAC in older OpenSSL versions) */
		php_crypto_clear_openssl_errors();
		new_intern->ctx = EVP_MAC_CTX_dup(old_intern->ctx);
		if (!new_intern->ctx) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(MAC, CLONE_FAILED));
		}
	}

	return new_object;
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_mac)
{
	/* MAC class */
	php_crypto_mac_ce = register_class_Crypto_MAC();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_mac_ce);
	php_crypto_mac_ce->create_object = php_crypto_mac_object_create;
	memcpy(&php_crypto_mac_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_mac_object_handlers.offset = offsetof(php_crypto_mac_object, std);
	php_crypto_mac_object_handlers.free_obj = php_crypto_mac_object_free;
	php_crypto_mac_object_handlers.clone_obj = php_crypto_mac_object_clone;

	/* MACException registration */
	PHP_CRYPTO_EXCEPTION_CE(MAC) = register_class_Crypto_MACException(PHP_CRYPTO_EXCEPTION_CE(Crypto));
	PHP_CRYPTO_ERROR_INFO_REGISTER(MAC);

	return SUCCESS;
}
/* }}} */

/* METHODS */

/* {{{ php_crypto_mac_add_names */
static void php_crypto_mac_add_names(EVP_MAC *mac, void *arg)
{
	if (((php_crypto_names *) arg)->aliases) {
		EVP_MAC_names_do_all(mac, php_crypto_names_add, arg);
	} else {
		php_crypto_names_add(EVP_MAC_get0_name(mac), arg);
	}
}
/* }}} */

/* {{{ php_crypto_mac_do_all_provided */
static void php_crypto_mac_do_all_provided(php_crypto_names *names)
{
	EVP_MAC_do_all_provided(NULL, php_crypto_mac_add_names, names);
}
/* }}} */

/* {{{ proto static array Crypto\MAC::getAlgorithms(bool $aliases = false,
			string $prefix = null)
	Returns MAC algorithms */
PHP_METHOD(Crypto_MAC, getAlgorithms)
{
	php_crypto_fn_get_provided_names(INTERNAL_FUNCTION_PARAM_PASSTHRU,
			php_crypto_mac_do_all_provided);
}
/* }}} */

/* {{{ proto static bool Crypto\MAC::hasAlgorithm(string $algorithm)
	Finds out whether algorithm exists */
PHP_METHOD(Crypto_MAC, hasAlgorithm)
{
	char *algorithm;
	size_t algorithm_len;
	EVP_MAC *mac;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&algorithm, &algorithm_len) == FAILURE) {
		return;
	}

	ERR_set_mark();
	mac = EVP_MAC_fetch(NULL, algorithm, NULL);
	ERR_pop_to_mark();

	RETVAL_BOOL(mac != NULL);
	EVP_MAC_free(mac);
}
/* }}} */

/* {{{ php_crypto_mac_init */
static EVP_MAC_CTX *php_crypto_mac_init(const char *algorithm,
		const char *key, size_t key_len, HashTable *param_values)
{
	EVP_MAC *mac;
	EVP_MAC_CTX *ctx;
	OSSL_PARAM *params;
	const OSSL_PARAM *settable;

	mac = EVP_MAC_fetch(NULL, algorithm, NULL);
	if (!mac) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(MAC, MAC_ALGORITHM_NOT_FOUND), algorithm);
		return NULL;
	}

	settable = EVP_MAC_settable_ctx_params(mac);
	params = php_crypto_params_create(settable, php_crypto_mac_excluded_params, param_values,
			PHP_CRYPTO_ERROR_INFO_NAME(MAC), PHP_CRYPTO_EXCEPTION_CE(MAC));
	if (!params) {
		EVP_MAC_free(mac);
		return NULL;
	}

	/* OpenSSL would generate a random IV that could not be ever found out */
	if (settable && OSSL_PARAM_locate_const(settable, OSSL_MAC_PARAM_IV)
			&& !OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_IV)) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(MAC, IV_REQUIRED), algorithm);
		efree(params);
		EVP_MAC_free(mac);
		return NULL;
	}

	ctx = EVP_MAC_CTX_new(mac);
	EVP_MAC_free(mac);
	/* the size must not be requested before init and empty MAC would match any data */
	if (!ctx || EVP_MAC_init(ctx, (const unsigned char *) key, key_len, params) <= 0
			|| EVP_MAC_CTX_get_mac_size(ctx) == 0) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(MAC, INIT_FAILED), algorithm);
		EVP_MAC_CTX_free(ctx);
		ctx = NULL;
	}
	efree(params);

	return ctx;
}
/* }}} */

/* {{{ proto Crypto\MAC::__construct(string $algorithm, string $key, array $params = [])
	MAC constructor */
PHP_METHOD(Crypto_MAC, __construct)
{
	php_crypto_mac_object *intern;
	char *algorithm, *algorithm_uc, *key;
	size_t algorithm_len, key_len;
	HashTable *params = (HashTable *) &zend_empty_array;
	EVP_MAC_CTX *ctx;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "ss|h",
			&algorithm, &algorithm_len, &key, &key_len, &params) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	ctx = php_crypto_mac_init(algorithm, key, key_len, params);
	if (!ctx) {
		return;
	}

	intern = Z_CRYPTO_MAC_P(ZEND_THIS);
	EVP_MAC_CTX_free(intern->ctx);
	intern->ctx = ctx;
	intern->size = EVP_MAC_CTX_get_mac_size(ctx);
	intern->block_size = EVP_MAC_CTX_get_block_size(ctx);

	algorithm_uc = estrdup(algorithm);
	algorithm_len = strlen(algorithm_uc);
	php_crypto_str_toupper(algorithm_uc, algorithm_len);
	zend_update_property_stringl(php_crypto_mac_ce, PHP_CRYPTO_OBJ_FOR_PROP(ZEND_THIS),
			"algorithm", sizeof("algorithm")-1, algorithm_uc, algorithm_len);
	efree(algorithm_uc);
}
/* }}} */

/* {{{ proto string Crypto\MAC::getAlgorithmName()
	Returns MAC algorithm string */
PHP_METHOD(Crypto_MAC, getAlgorithmName)
{
	zval *algorithm;
	zval rv;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	algorithm = zend_read_property(php_crypto_mac_ce, PHP_CRYPTO_OBJ_FOR_PROP(ZEND_THIS),
			"algorithm", sizeof("algorithm")-1, 1, &rv);
	RETURN_ZVAL(algorithm, 1, 0);
}
/* }}} */

/* {{{ proto MAC Crypto\MAC::update(string $data)
	Updates MAC */
PHP_METHOD(Crypto_MAC, update)
{
	php_crypto_mac_object *intern;
	char *data;
	size_t data_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &data, &data_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_MAC_P(ZEND_THIS);
	if (!intern->ctx) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(MAC, ALREADY_FINALIZED));
		return;
	}
	if (!EVP_MAC_update(intern->ctx, (unsigned char *) data, data_len)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(MAC, UPDATE_FAILED));
		return;
	}

	RETURN_ZVAL(ZEND_THIS, 1, 0);
}
/* }}} */

/* {{{ php_crypto_mac_digest */
static zend_string *php_crypto_mac_digest(php_crypto_mac_object *intern)
{
	zend_string *digest;
	size_t digest_len = 0;
	int rc;

	if (!intern->ctx) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(MAC, ALREADY_FINALIZED));
		return NULL;
	}

	digest = zend_string_alloc(intern->size, 0);
	rc = EVP_MAC_final(intern->ctx, (unsigned char *) ZSTR_VAL(digest), &digest_len, intern->size);

	/* The context is not reinitialized because some algorithms (e.g. GMAC and Poly1305) are
	 * not secure if the same key and IV is used for more than one message. */
	EVP_MAC_CTX_free(intern->ctx);
	intern->ctx = NULL;

	if (!rc || digest_len != intern->size) {
		zend_string_release(digest);
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(MAC, DIGEST_FAILED));
		return NULL;
	}
	ZSTR_VAL(digest)[digest_len] = '\0';

	return digest;
}
/* }}} */

/* {{{ proto string Crypto\MAC::digest()
	Returns MAC digest in raw format */
PHP_METHOD(Crypto_MAC, digest)
{
	zend_string *digest;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	digest = php_crypto_mac_digest(Z_CRYPTO_MAC_P(ZEND_THIS));
	if (digest) {
		RETURN_NEW_STR(digest);
	}
}
/* }}} */

/* {{{ proto string Crypto\MAC::hexdigest()
	Returns MAC digest in hex format */
PHP_METHOD(Crypto_MAC, hexdigest)
{
	zend_string *digest, *hexdigest;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	digest = php_crypto_mac_digest(Z_CRYPTO_MAC_P(ZEND_THIS));
	if (digest) {
		hexdigest = zend_string_safe_alloc(ZSTR_LEN(digest), 2, 0, 0);
		php_crypto_hash_bin2hex(ZSTR_VAL(hexdigest),
				(unsigned char *) ZSTR_VAL(digest), ZSTR_LEN(digest));
		zend_string_release(digest);
		RETURN_NEW_STR(hexdigest);
	}
}
/* }}} */

/* {{{ proto int Crypto\MAC::getBlockSize()
	Returns MAC block size */
PHP_METHOD(Crypto_MAC, getBlockSize)
{
	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	RETURN_LONG(Z_CRYPTO_MAC_P(ZEND_THIS)->block_size);
}
/* }}} */

/* {{{ proto int Crypto\MAC::getSize()
	Returns MAC size */
PHP_METHOD(Crypto_MAC, getSize)
{
	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	RETURN_LONG(Z_CRYPTO_MAC_P(ZEND_THIS)->size);
}
/* }}} */
