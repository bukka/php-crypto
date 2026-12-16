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
#include "php_crypto_params.h"
#include "zend_smart_str.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

#if PHP_VERSION_ID < 80000
#include "crypto_params_legacy_arginfo.h"
#else
#include "crypto_params_arginfo.h"
#endif

/* class entries */
PHP_CRYPTO_API zend_class_entry *php_crypto_param_ce;

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_params)
{
	php_crypto_param_ce = register_class_Crypto_Param();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_param_ce);

	return SUCCESS;
}
/* }}} */

/* {{{ proto private Crypto\Param::__construct()
	The class contains only constants so it cannot be instantiated */
PHP_METHOD(Crypto_Param, __construct)
{
}
/* }}} */

/* {{{ php_crypto_param_is_bignum
	OpenSSL does not define size for integers of any length */
static bool php_crypto_param_is_bignum(const OSSL_PARAM *def)
{
	return def->data_type == OSSL_PARAM_UNSIGNED_INTEGER && def->data_size == 0;
}
/* }}} */

/* {{{ php_crypto_param_copy_bignum
	Converts bignum between big endian used in PHP and native endianness used in OpenSSL */
static void php_crypto_param_copy_bignum(char *dst, const char *src, size_t len)
{
#ifdef WORDS_BIGENDIAN
	memcpy(dst, src, len);
#else
	size_t i;

	for (i = 0; i < len; i++) {
		dst[i] = src[len - i - 1];
	}
#endif
}
/* }}} */

/* {{{ php_crypto_param_get_value */
PHP_CRYPTO_API int php_crypto_param_get_value(
		const OSSL_PARAM *def, const OSSL_PARAM *param, zval *value)
{
	int64_t number;

	switch (def->data_type) {
		case OSSL_PARAM_INTEGER:
		case OSSL_PARAM_UNSIGNED_INTEGER:
			if (php_crypto_param_is_bignum(def)) {
				zend_string *bignum = zend_string_alloc(param->data_size, 0);

				php_crypto_param_copy_bignum(ZSTR_VAL(bignum), param->data, param->data_size);
				ZSTR_VAL(bignum)[param->data_size] = '\0';
				ZVAL_NEW_STR(value, bignum);
				return SUCCESS;
			}
			if (!OSSL_PARAM_get_int64(param, &number)) {
				return FAILURE;
			}
			ZVAL_LONG(value, (zend_long) number);
			return SUCCESS;
		case OSSL_PARAM_UTF8_STRING:
			/* the size does not have to be always set to the length */
			ZVAL_STRINGL(value, param->data, OPENSSL_strnlen(param->data, param->data_size));
			return SUCCESS;
		case OSSL_PARAM_OCTET_STRING:
			ZVAL_STRINGL(value, param->data ? param->data : "", param->data_size);
			return SUCCESS;
		default:
			return FAILURE;
	}
}
/* }}} */

/* {{{ php_crypto_params_find
	Finds the parameter definition that can be used for the value. The same parameter can be
	defined more times with different types (e.g. HKDF mode can be a string or an integer). */
static const OSSL_PARAM *php_crypto_params_find(
		const OSSL_PARAM *settable, const char *name, zval *value, bool *found)
{
	*found = false;
	for (; settable != NULL && settable->key != NULL; settable++) {
		if (strcmp(settable->key, name)) {
			continue;
		}
		*found = true;
		switch (settable->data_type) {
			case OSSL_PARAM_INTEGER:
			case OSSL_PARAM_UNSIGNED_INTEGER:
				if (Z_TYPE_P(value) == IS_LONG || Z_TYPE_P(value) == IS_TRUE
						|| Z_TYPE_P(value) == IS_FALSE
						|| (Z_TYPE_P(value) == IS_STRING && php_crypto_param_is_bignum(settable))) {
					return settable;
				}
				break;
			case OSSL_PARAM_UTF8_STRING:
			case OSSL_PARAM_OCTET_STRING:
				if (Z_TYPE_P(value) == IS_STRING) {
					return settable;
				}
				break;
		}
	}

	return NULL;
}
/* }}} */

/* {{{ php_crypto_params_is_excluded */
static bool php_crypto_params_is_excluded(const char *const *excluded, const char *name)
{
	for (; excluded != NULL && *excluded != NULL; excluded++) {
		if (!strcmp(*excluded, name)) {
			return true;
		}
	}

	return false;
}
/* }}} */

/* {{{ php_crypto_params_error_not_supported
	Emits error with the name and the list of supported parameters. The list is used only if
	it is in the message of the error info. */
PHP_CRYPTO_API void php_crypto_params_error_not_supported(
		const OSSL_PARAM *settable, const char *const *excluded, const char *name,
		const php_crypto_error_info *info, zend_class_entry *exc_ce)
{
	const OSSL_PARAM *param, *previous;
	smart_str names = { 0 };

	for (param = settable; param != NULL && param->key != NULL; param++) {
		if (php_crypto_params_is_excluded(excluded, param->key)) {
			continue;
		}
		/* the same parameter can be defined more times with different types */
		for (previous = settable; strcmp(previous->key, param->key); previous++);
		if (previous != param) {
			continue;
		}
		if (names.s) {
			smart_str_appends(&names, ", ");
		}
		smart_str_appends(&names, param->key);
	}
	smart_str_0(&names);
	php_crypto_error_ex(info, exc_ce, PHP_CRYPTO_ERROR_ACTION_GLOBAL, 0,
			"PARAM_NOT_SUPPORTED", name, names.s ? ZSTR_VAL(names.s) : "none");
	smart_str_free(&names);
}
/* }}} */

/* {{{ php_crypto_params_create */
PHP_CRYPTO_API OSSL_PARAM *php_crypto_params_create(
		const OSSL_PARAM *settable, const char *const *excluded, HashTable *values,
		const php_crypto_error_info *info, zend_class_entry *exc_ce)
{
	uint32_t count = zend_hash_num_elements(values);
	OSSL_PARAM *params, *param;
	int64_t *number;
	char *bignum;
	size_t bignum_size = 0;
	zend_string *key;
	zend_ulong index;
	zval *value;

	ZEND_HASH_FOREACH_STR_KEY_VAL(values, key, value) {
		const OSSL_PARAM *def;
		bool found;

		ZVAL_DEREF(value);
		if (key != NULL && Z_TYPE_P(value) == IS_STRING
				&& (def = php_crypto_params_find(settable, ZSTR_VAL(key), value, &found)) != NULL
				&& php_crypto_param_is_bignum(def)) {
			bignum_size = zend_safe_address_guarded(1, bignum_size, Z_STRLEN_P(value));
		}
	} ZEND_HASH_FOREACH_END();

	/* the integers are stored after the parameters and they are followed by bignums */
	params = safe_emalloc(count, sizeof(OSSL_PARAM) + sizeof(int64_t),
			zend_safe_address_guarded(1, bignum_size, sizeof(OSSL_PARAM) + ZEND_MM_ALIGNMENT));
	param = params;
	number = (int64_t *) ((char *) params
			+ ZEND_MM_ALIGNED_SIZE((count + 1) * sizeof(OSSL_PARAM)));
	bignum = (char *) (number + count);

	ZEND_HASH_FOREACH_KEY_VAL(values, index, key, value) {
		const OSSL_PARAM *def;
		bool found;

		if (key == NULL) {
			char index_name[MAX_LENGTH_OF_LONG];

			snprintf(index_name, sizeof(index_name), ZEND_LONG_FMT, (zend_long) index);
			php_crypto_params_error_not_supported(settable, excluded, index_name, info, exc_ce);
			goto failure;
		}

		ZVAL_DEREF(value);
		def = php_crypto_params_find(settable, ZSTR_VAL(key), value, &found);
		if (!found || php_crypto_params_is_excluded(excluded, ZSTR_VAL(key))
				|| strlen(ZSTR_VAL(key)) != ZSTR_LEN(key)) {
			php_crypto_params_error_not_supported(
					settable, excluded, ZSTR_VAL(key), info, exc_ce);
			goto failure;
		}
		if (def == NULL) {
			php_crypto_error_ex(info, exc_ce, PHP_CRYPTO_ERROR_ACTION_GLOBAL, 0,
					"PARAM_TYPE_INVALID", ZSTR_VAL(key));
			goto failure;
		}

		if (def->data_type == OSSL_PARAM_UTF8_STRING) {
			if (strlen(Z_STRVAL_P(value)) != Z_STRLEN_P(value)) {
				php_crypto_error_ex(info, exc_ce, PHP_CRYPTO_ERROR_ACTION_GLOBAL, 0,
						"PARAM_VALUE_INVALID", ZSTR_VAL(key));
				goto failure;
			}
			*param++ = OSSL_PARAM_construct_utf8_string(
					def->key, Z_STRVAL_P(value), Z_STRLEN_P(value));
		} else if (def->data_type == OSSL_PARAM_OCTET_STRING) {
			*param++ = OSSL_PARAM_construct_octet_string(
					def->key, Z_STRVAL_P(value), Z_STRLEN_P(value));
		} else if (Z_TYPE_P(value) == IS_STRING) {
			php_crypto_param_copy_bignum(bignum, Z_STRVAL_P(value), Z_STRLEN_P(value));
			*param++ = OSSL_PARAM_construct_BN(
					def->key, (unsigned char *) bignum, Z_STRLEN_P(value));
			bignum += Z_STRLEN_P(value);
		} else if (php_crypto_param_is_bignum(def) && zval_get_long(value) >= 0) {
			/* OpenSSL does not convert signed integers to bignum */
			*number = zval_get_long(value);
			*param++ = OSSL_PARAM_construct_uint64(def->key, (uint64_t *) number++);
		} else {
			/* OpenSSL converts it to the type that it needs and fails if it does not fit */
			*number = zval_get_long(value);
			*param++ = OSSL_PARAM_construct_int64(def->key, number++);
		}
	} ZEND_HASH_FOREACH_END();
	*param = OSSL_PARAM_construct_end();

	return params;

failure:
	efree(params);
	return NULL;
}
/* }}} */

/* {{{ php_crypto_names_add */
PHP_CRYPTO_API void php_crypto_names_add(const char *name, void *arg)
{
	php_crypto_names *names = (php_crypto_names *) arg;

	if (!names->prefix || !strncasecmp(name, names->prefix, names->prefix_len)) {
		zval value;

		/* the algorithm can be provided by more than one provider */
		ZVAL_STRING(&value, name);
		zend_hash_str_update(&names->table, name, strlen(name), &value);
	}
}
/* }}} */

/* {{{ php_crypto_names_compare */
#if PHP_VERSION_ID < 80000
static int php_crypto_names_compare(const void *a, const void *b)
{
	return strcmp(Z_STRVAL(((Bucket *) a)->val), Z_STRVAL(((Bucket *) b)->val));
}
#else
static int php_crypto_names_compare(Bucket *a, Bucket *b)
{
	return strcmp(Z_STRVAL(a->val), Z_STRVAL(b->val));
}
#endif
/* }}} */

/* {{{ php_crypto_fn_get_provided_names */
PHP_CRYPTO_API void php_crypto_fn_get_provided_names(
		INTERNAL_FUNCTION_PARAMETERS, php_crypto_do_all_provided_t do_all_provided)
{
	php_crypto_names names = { 0 };
	zval *name;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "|bs",
			&names.aliases, &names.prefix, &names.prefix_len) == FAILURE) {
		return;
	}

	zend_hash_init(&names.table, 32, NULL, ZVAL_PTR_DTOR, 0);
	do_all_provided(&names);
	zend_hash_sort(&names.table, php_crypto_names_compare, 1);

	array_init_size(return_value, zend_hash_num_elements(&names.table));
	ZEND_HASH_FOREACH_VAL(&names.table, name) {
		Z_ADDREF_P(name);
		add_next_index_zval(return_value, name);
	} ZEND_HASH_FOREACH_END();
	zend_hash_destroy(&names.table);
}
/* }}} */
