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
#include "php_crypto_kdf.h"
#include "php_crypto_params.h"
#include "zend_exceptions.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#if PHP_VERSION_ID < 80000
#include "crypto_kdf_legacy_arginfo.h"
#else
#include "crypto_kdf_arginfo.h"
#endif

PHP_CRYPTO_EXCEPTION_DEFINE(KDF)
PHP_CRYPTO_ERROR_INFO_BEGIN(KDF)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KDF_ALGORITHM_NOT_FOUND,
	"KDF algorithm '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_NOT_SUPPORTED,
	"KDF parameter '%s' is not supported by the algorithm"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_TYPE_INVALID,
	"KDF parameter '%s' has an invalid type"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_VALUE_INVALID,
	"KDF parameter '%s' must not contain null bytes"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INIT_FAILED,
	"Initialization of KDF algorithm '%s' failed (invalid parameters)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_LENGTH_LOW,
	"The key length is too low"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_LENGTH_HIGH,
	"The key length is too high"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DERIVATION_FAILED,
	"KDF derivation failed (missing or invalid parameters)"
)
PHP_CRYPTO_ERROR_INFO_END()

/* The length is always passed as an argument of derive */
static const char *const php_crypto_kdf_excluded_params[] = {
	OSSL_KDF_PARAM_SIZE,
	NULL
};

/* class entries */
PHP_CRYPTO_API zend_class_entry *php_crypto_kdf_ce;

/* object handler */
static zend_object_handlers php_crypto_kdf_object_handlers;

/* {{{ php_crypto_kdf_reset */
static void php_crypto_kdf_reset(php_crypto_kdf_object *intern)
{
	EVP_KDF_free(intern->kdf);
	intern->kdf = NULL;
	if (intern->params) {
		zend_array_destroy(intern->params);
		intern->params = NULL;
	}
}
/* }}} */

/* {{{ php_crypto_kdf_object_free */
static void php_crypto_kdf_object_free(zend_object *object)
{
	php_crypto_kdf_object *intern = php_crypto_kdf_from_obj(object);

	php_crypto_kdf_reset(intern);
	zend_object_std_dtor(&intern->std);
}
/* }}} */

/* {{{ php_crypto_kdf_object_create */
static zend_object *php_crypto_kdf_object_create(zend_class_entry *class_type)
{
	php_crypto_kdf_object *intern = zend_object_alloc(sizeof(*intern), class_type);

	zend_object_std_init(&intern->std, class_type);
	object_properties_init(&intern->std, class_type);
	intern->std.handlers = &php_crypto_kdf_object_handlers;

	return &intern->std;
}
/* }}} */

/* {{{ php_crypto_kdf_object_clone */
static zend_object *php_crypto_kdf_object_clone(php_crypto_handler_object *handler_object)
{
	zend_object *old_object = PHP_CRYPTO_HANDLER_OBJ(handler_object);
	zend_object *new_object = php_crypto_kdf_object_create(old_object->ce);
	php_crypto_kdf_object *old_intern = php_crypto_kdf_from_obj(old_object);
	php_crypto_kdf_object *new_intern = php_crypto_kdf_from_obj(new_object);

	zend_objects_clone_members(new_object, old_object);

	if (old_intern->kdf && EVP_KDF_up_ref(old_intern->kdf)) {
		new_intern->kdf = old_intern->kdf;
		new_intern->params = zend_array_dup(old_intern->params);
	}

	return new_object;
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_kdf)
{
	/* KDF class */
	php_crypto_kdf_ce = register_class_Crypto_KDF();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_kdf_ce);
	php_crypto_kdf_ce->create_object = php_crypto_kdf_object_create;
	memcpy(&php_crypto_kdf_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_kdf_object_handlers.offset = offsetof(php_crypto_kdf_object, std);
	php_crypto_kdf_object_handlers.free_obj = php_crypto_kdf_object_free;
	php_crypto_kdf_object_handlers.clone_obj = php_crypto_kdf_object_clone;

	/* KDFException registration */
	PHP_CRYPTO_EXCEPTION_CE(KDF) = register_class_Crypto_KDFException(PHP_CRYPTO_EXCEPTION_CE(Crypto));
	PHP_CRYPTO_ERROR_INFO_REGISTER(KDF);

	return SUCCESS;
}
/* }}} */

/* METHODS */

/* {{{ php_crypto_kdf_add_names */
static void php_crypto_kdf_add_names(EVP_KDF *kdf, void *arg)
{
	if (((php_crypto_names *) arg)->aliases) {
		EVP_KDF_names_do_all(kdf, php_crypto_names_add, arg);
	} else {
		php_crypto_names_add(EVP_KDF_get0_name(kdf), arg);
	}
}
/* }}} */

/* {{{ php_crypto_kdf_do_all_provided */
static void php_crypto_kdf_do_all_provided(php_crypto_names *names)
{
	EVP_KDF_do_all_provided(NULL, php_crypto_kdf_add_names, names);
}
/* }}} */

/* {{{ proto static array Crypto\KDF::getAlgorithms(bool $aliases = false,
			string $prefix = null)
	Returns KDF algorithms */
PHP_METHOD(Crypto_KDF, getAlgorithms)
{
	php_crypto_fn_get_provided_names(INTERNAL_FUNCTION_PARAM_PASSTHRU,
			php_crypto_kdf_do_all_provided);
}
/* }}} */

/* {{{ proto static bool Crypto\KDF::hasAlgorithm(string $algorithm)
	Finds out whether algorithm exists */
PHP_METHOD(Crypto_KDF, hasAlgorithm)
{
	char *algorithm;
	size_t algorithm_len;
	EVP_KDF *kdf;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&algorithm, &algorithm_len) == FAILURE) {
		return;
	}

	ERR_set_mark();
	kdf = EVP_KDF_fetch(NULL, algorithm, NULL);
	ERR_pop_to_mark();

	RETVAL_BOOL(kdf != NULL);
	EVP_KDF_free(kdf);
}
/* }}} */

/* {{{ php_crypto_kdf_params_create */
static OSSL_PARAM *php_crypto_kdf_params_create(EVP_KDF *kdf, HashTable *values)
{
	return php_crypto_params_create(EVP_KDF_settable_ctx_params(kdf),
			php_crypto_kdf_excluded_params, values,
			PHP_CRYPTO_ERROR_INFO_NAME(KDF), PHP_CRYPTO_EXCEPTION_CE(KDF));
}
/* }}} */

/* {{{ php_crypto_kdf_merge_params
	Adds values to the target. The references are not kept so the values cannot be changed later. */
static void php_crypto_kdf_merge_params(HashTable *target, HashTable *source)
{
	zend_string *key;
	zval *value;

	ZEND_HASH_FOREACH_STR_KEY_VAL(source, key, value) {
		ZVAL_DEREF(value);
		Z_TRY_ADDREF_P(value);
		zend_hash_update(target, key, value);
	} ZEND_HASH_FOREACH_END();
}
/* }}} */

/* {{{ proto Crypto\KDF::__construct(string $algorithm, array $params = [])
	KDF constructor */
PHP_METHOD(Crypto_KDF, __construct)
{
	php_crypto_kdf_object *intern;
	char *algorithm, *algorithm_uc;
	size_t algorithm_len;
	HashTable *param_values = (HashTable *) &zend_empty_array;
	OSSL_PARAM *params;
	EVP_KDF *kdf;
	EVP_KDF_CTX *ctx;
	int rc;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|h",
			&algorithm, &algorithm_len, &param_values) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	kdf = EVP_KDF_fetch(NULL, algorithm, NULL);
	if (!kdf) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(KDF, KDF_ALGORITHM_NOT_FOUND), algorithm);
		return;
	}

	params = php_crypto_kdf_params_create(kdf, param_values);
	if (!params) {
		EVP_KDF_free(kdf);
		return;
	}

	/* The context is used only for checking of the values. It is always created for derivation
	 * because it is changed by that and it cannot be duplicated before OpenSSL 3.2. */
	ctx = EVP_KDF_CTX_new(kdf);
	rc = ctx && EVP_KDF_CTX_set_params(ctx, params) > 0;
	EVP_KDF_CTX_free(ctx);
	efree(params);
	if (!rc) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(KDF, INIT_FAILED), algorithm);
		EVP_KDF_free(kdf);
		return;
	}

	intern = Z_CRYPTO_KDF_P(ZEND_THIS);
	php_crypto_kdf_reset(intern);
	intern->kdf = kdf;
	intern->params = zend_new_array(zend_hash_num_elements(param_values));
	php_crypto_kdf_merge_params(intern->params, param_values);

	algorithm_uc = estrdup(algorithm);
	algorithm_len = strlen(algorithm_uc);
	php_crypto_str_toupper(algorithm_uc, algorithm_len);
	zend_update_property_stringl(php_crypto_kdf_ce, PHP_CRYPTO_OBJ_FOR_PROP(ZEND_THIS),
			"algorithm", sizeof("algorithm")-1, algorithm_uc, algorithm_len);
	efree(algorithm_uc);
}
/* }}} */

/* {{{ proto string Crypto\KDF::getAlgorithmName()
	Returns KDF algorithm string */
PHP_METHOD(Crypto_KDF, getAlgorithmName)
{
	zval *algorithm;
	zval rv;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	algorithm = zend_read_property(php_crypto_kdf_ce, PHP_CRYPTO_OBJ_FOR_PROP(ZEND_THIS),
			"algorithm", sizeof("algorithm")-1, 1, &rv);
	RETURN_ZVAL(algorithm, 1, 0);
}
/* }}} */

/* {{{ proto string Crypto\KDF::derive(int $length, array $params = [])
	Derives key of the requested length */
PHP_METHOD(Crypto_KDF, derive)
{
	php_crypto_kdf_object *intern;
	zend_long key_len;
	int key_len_int;
	HashTable *param_values = NULL, *all_values;
	OSSL_PARAM *params;
	EVP_KDF_CTX *ctx;
	zend_string *key;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "l|h", &key_len, &param_values) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_KDF_P(ZEND_THIS);
	if (!intern->kdf) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, DERIVATION_FAILED));
		return;
	}

	if (key_len <= 0) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, KEY_LENGTH_LOW));
		return;
	}
	if (php_crypto_long_to_int(key_len, &key_len_int) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, KEY_LENGTH_HIGH));
		return;
	}

	all_values = intern->params;
	if (param_values && zend_hash_num_elements(param_values) > 0) {
		/* check it before merging so it contains only string keys and scalar values */
		params = php_crypto_kdf_params_create(intern->kdf, param_values);
		if (!params) {
			return;
		}
		efree(params);
		all_values = zend_array_dup(intern->params);
		php_crypto_kdf_merge_params(all_values, param_values);
	}

	params = php_crypto_kdf_params_create(intern->kdf, all_values);
	if (params) {
		key = zend_string_alloc(key_len_int, 0);
		ctx = EVP_KDF_CTX_new(intern->kdf);
		if (ctx && EVP_KDF_derive(ctx, (unsigned char *) ZSTR_VAL(key), key_len_int, params) > 0) {
			ZSTR_VAL(key)[key_len_int] = '\0';
			RETVAL_NEW_STR(key);
		} else {
			zend_string_release(key);
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, DERIVATION_FAILED));
		}
		EVP_KDF_CTX_free(ctx);
		efree(params);
	}

	if (all_values != intern->params) {
		zend_array_destroy(all_values);
	}
}
/* }}} */
