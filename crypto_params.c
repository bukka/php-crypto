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

#include <openssl/params.h>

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
						|| Z_TYPE_P(value) == IS_FALSE) {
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

/* {{{ php_crypto_params_create */
PHP_CRYPTO_API OSSL_PARAM *php_crypto_params_create(
		const OSSL_PARAM *settable, const char *const *excluded, HashTable *values,
		const php_crypto_error_info *info, zend_class_entry *exc_ce)
{
	uint32_t count = zend_hash_num_elements(values);
	/* the integers are stored after the parameters */
	OSSL_PARAM *params = safe_emalloc(count, sizeof(OSSL_PARAM) + sizeof(int64_t),
			sizeof(OSSL_PARAM) + ZEND_MM_ALIGNMENT);
	OSSL_PARAM *param = params;
	int64_t *number = (int64_t *) ((char *) params
			+ ZEND_MM_ALIGNED_SIZE((count + 1) * sizeof(OSSL_PARAM)));
	zend_string *key;
	zend_ulong index;
	zval *value;

	ZEND_HASH_FOREACH_KEY_VAL(values, index, key, value) {
		const OSSL_PARAM *def;
		const char *const *exclude;
		bool found;

		if (key == NULL) {
			char index_name[MAX_LENGTH_OF_LONG];

			snprintf(index_name, sizeof(index_name), ZEND_LONG_FMT, (zend_long) index);
			php_crypto_error_ex(info, exc_ce, PHP_CRYPTO_ERROR_ACTION_GLOBAL, 0,
					"PARAM_NOT_SUPPORTED", index_name);
			goto failure;
		}

		ZVAL_DEREF(value);
		def = php_crypto_params_find(settable, ZSTR_VAL(key), value, &found);
		for (exclude = excluded; exclude != NULL && *exclude != NULL; exclude++) {
			if (!strcmp(*exclude, ZSTR_VAL(key))) {
				found = false;
			}
		}
		if (!found || strlen(ZSTR_VAL(key)) != ZSTR_LEN(key)) {
			php_crypto_error_ex(info, exc_ce, PHP_CRYPTO_ERROR_ACTION_GLOBAL, 0,
					"PARAM_NOT_SUPPORTED", ZSTR_VAL(key));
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
