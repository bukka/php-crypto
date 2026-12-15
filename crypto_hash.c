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
#include "php_crypto_object.h"
#include "zend_exceptions.h"

#include <openssl/evp.h>

#if PHP_VERSION_ID < 80000
#include "crypto_hash_legacy_arginfo.h"
#else
#include "crypto_hash_arginfo.h"
#endif

PHP_CRYPTO_EXCEPTION_DEFINE(Hash)
PHP_CRYPTO_ERROR_INFO_BEGIN(Hash)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	HASH_ALGORITHM_NOT_FOUND,
	"Hash algorithm '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	STATIC_METHOD_NOT_FOUND,
	"Hash static method '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	STATIC_METHOD_TOO_MANY_ARGS,
	"Hash static method %s can accept max one argument"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INIT_FAILED,
	"Initialization of hash failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	UPDATE_FAILED,
	"Updating of hash context failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DIGEST_FAILED,
	"Creating of hash digest failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INPUT_DATA_LENGTH_HIGH,
	"Input data length can't exceed max integer length"
)
PHP_CRYPTO_ERROR_INFO_END()

/* class entries */
PHP_CRYPTO_API zend_class_entry *php_crypto_hash_ce;

/* object handler */
static zend_object_handlers php_crypto_hash_object_handlers;

/* {{{ php_crypto_hash_get_algorithm_name */
static inline zval *php_crypto_hash_get_algorithm_name(zval *object, zval *rv)
{
	return zend_read_property(php_crypto_hash_ce, PHP_CRYPTO_OBJ_FOR_PROP(object),
			"algorithm", sizeof("algorithm")-1, 1, rv);
}
/* }}} */

/* {{{ php_crypto_hash_object_free */
static void php_crypto_hash_object_free(zend_object *object)
{
	php_crypto_hash_object *intern = php_crypto_hash_from_obj(object);

	EVP_MD_CTX_free(intern->ctx);
	zend_object_std_dtor(&intern->std);
}
/* }}} */

/* {{{ php_crypto_hash_object_create */
static zend_object *php_crypto_hash_object_create(zend_class_entry *class_type)
{
	php_crypto_hash_object *intern = zend_object_alloc(sizeof(*intern), class_type);

	zend_object_std_init(&intern->std, class_type);
	object_properties_init(&intern->std, class_type);
	intern->std.handlers = &php_crypto_hash_object_handlers;

	intern->ctx = EVP_MD_CTX_new();

	return &intern->std;
}
/* }}} */

/* {{{ php_crypto_hash_object_clone */
static zend_object *php_crypto_hash_object_clone(php_crypto_handler_object *handler_object)
{
	zend_object *old_object = PHP_CRYPTO_HANDLER_OBJ(handler_object);
	zend_object *new_object = php_crypto_hash_object_create(old_object->ce);
	php_crypto_hash_object *old_intern = php_crypto_hash_from_obj(old_object);
	php_crypto_hash_object *new_intern = php_crypto_hash_from_obj(new_object);

	zend_objects_clone_members(new_object, old_object);

	new_intern->status = old_intern->status;
	new_intern->alg = old_intern->alg;

	/* the context cannot be copied before init and it would be set again by init anyway */
	if (old_intern->status == PHP_CRYPTO_HASH_STATUS_CLEAR) {
		return new_object;
	}

	if (!EVP_MD_CTX_copy(new_intern->ctx, old_intern->ctx)) {
		php_error(E_ERROR, "Cloning of Hash object failed");
	}

	return new_object;
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_hash)
{
	/* Hash class */
	php_crypto_hash_ce = register_class_Crypto_Hash();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_hash_ce);
	php_crypto_hash_ce->create_object = php_crypto_hash_object_create;
	memcpy(&php_crypto_hash_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_hash_object_handlers.offset = offsetof(php_crypto_hash_object, std);
	php_crypto_hash_object_handlers.free_obj = php_crypto_hash_object_free;
	php_crypto_hash_object_handlers.clone_obj = php_crypto_hash_object_clone;

	/* HashException registration */
	PHP_CRYPTO_EXCEPTION_CE(Hash) = register_class_Crypto_HashException(PHP_CRYPTO_EXCEPTION_CE(Crypto));
	PHP_CRYPTO_ERROR_INFO_REGISTER(Hash);

	return SUCCESS;
}
/* }}} */

/* METHODS */

/* {{{ php_crypto_hash_set_algorithm_name */
static inline void php_crypto_hash_set_algorithm_name(zval *object,
		const char *algorithm, size_t algorithm_len)
{
	/* the supplied string belongs to the caller so only its copy can be changed */
	zend_string *algorithm_uc = zend_string_init(algorithm, algorithm_len, 0);

	php_crypto_str_toupper(ZSTR_VAL(algorithm_uc), ZSTR_LEN(algorithm_uc));
	zend_update_property_str(php_crypto_hash_ce, PHP_CRYPTO_OBJ_FOR_PROP(object),
			"algorithm", sizeof("algorithm")-1, algorithm_uc);
	zend_string_release(algorithm_uc);
}
/* }}} */

/* {{{ php_crypto_hash_bin2hex */
PHP_CRYPTO_API void php_crypto_hash_bin2hex(char *out, const unsigned char *in, unsigned in_len)
{
	static const char hexits[17] = "0123456789abcdef";
	unsigned i;
	for (i = 0; i < in_len; i++) {
		out[i * 2]       = hexits[in[i] >> 4];
		out[(i * 2) + 1] = hexits[in[i] &  0x0F];
	}
	out[i * 2] = 0;
}
/* }}} */

/* {{{ php_crypto_hash_init */
static inline int php_crypto_hash_init(php_crypto_hash_object *intern)
{
	/* initialize hash */
	if (!EVP_DigestInit_ex(intern->ctx, intern->alg, NULL)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Hash, INIT_FAILED));
		return FAILURE;
	}
	intern->status = PHP_CRYPTO_HASH_STATUS_HASH;
	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_hash_update */
static inline int php_crypto_hash_update(php_crypto_hash_object *intern,
		char *data, size_t data_len)
{
	/* check if hash is initialized and if it's not, then try to initialize */
	if (intern->status != PHP_CRYPTO_HASH_STATUS_HASH &&
			php_crypto_hash_init(intern) == FAILURE) {
		return FAILURE;
	}

	/* update hash context */
	if (!EVP_DigestUpdate(intern->ctx, data, data_len)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Hash, UPDATE_FAILED));
		return FAILURE;
	}

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_hash_digest */
static inline void php_crypto_hash_digest(INTERNAL_FUNCTION_PARAMETERS, int encode_to_hex)
{
	php_crypto_hash_object *intern;
	zend_string *hash;
	unsigned char hash_value[EVP_MAX_MD_SIZE + 1];
	unsigned int hash_len;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_HASH_P(ZEND_THIS);

	/* check if hash is initialized and if it's not, then try to initialize */
	if (intern->status != PHP_CRYPTO_HASH_STATUS_HASH &&
			php_crypto_hash_init(intern) == FAILURE) {
		RETURN_FALSE;
	}

	/* finalize hash context */
	if (!EVP_DigestFinal(intern->ctx, hash_value, &hash_len)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Hash, DIGEST_FAILED));
		RETURN_FALSE;
	}
	hash_value[hash_len] = 0;
	intern->status = PHP_CRYPTO_HASH_STATUS_CLEAR;

	if (encode_to_hex) {
		unsigned int hash_hex_len = hash_len * 2;
		hash = zend_string_alloc(hash_hex_len, 0);
		php_crypto_hash_bin2hex(ZSTR_VAL(hash), hash_value, hash_len);
	} else {
		hash = zend_string_init((char *) hash_value, hash_len, 0);
	}

	RETURN_STR(hash);
}
/* }}} */

/* {{{ proto static array Crypto\Hash::getAlgorithms(bool $aliases = false,
			string $prefix = null)
	Returns hash algorithms */
PHP_METHOD(Crypto_Hash, getAlgorithms)
{
	php_crypto_object_fn_get_names(INTERNAL_FUNCTION_PARAM_PASSTHRU, OBJ_NAME_TYPE_MD_METH);
}
/* }}} */

/* {{{ proto static bool Crypto\Hash::hasAlgorithm(string $algorithm)
	Finds out whether algorithm exists */
PHP_METHOD(Crypto_Hash, hasAlgorithm)
{
	char *algorithm;
	size_t algorithm_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&algorithm, &algorithm_len) == FAILURE) {
		return;
	}

	if (EVP_get_digestbyname(algorithm)) {
		RETURN_TRUE;
	} else {
		RETURN_FALSE;
	}
}
/* }}} */

/* {{{ proto static Crypto\Hash::__callStatic(string $name, array $arguments)
	Hash magic method for calling static methods */
PHP_METHOD(Crypto_Hash, __callStatic)
{
	char *algorithm;
	size_t algorithm_len;
	int argc;
	zval *args;
	const EVP_MD *digest;
	php_crypto_hash_object *intern;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "sa",
			&algorithm, &algorithm_len, &args) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	argc = zend_hash_num_elements(Z_ARRVAL_P(args));
	if (argc > 1) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Hash, STATIC_METHOD_TOO_MANY_ARGS), algorithm);
		RETURN_FALSE;
	}

	digest = EVP_get_digestbyname(algorithm);
	if (!digest) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Hash, STATIC_METHOD_NOT_FOUND), algorithm);
		RETURN_FALSE;
	}

	object_init_ex(return_value, php_crypto_hash_ce);
	php_crypto_hash_set_algorithm_name(return_value, algorithm, algorithm_len);
	intern = Z_CRYPTO_HASH_P(return_value);
	intern->alg = digest;

	if (argc == 1) {
		HashPosition pos;
		zend_string *data;
		int rc;

		zend_hash_internal_pointer_reset_ex(Z_ARRVAL_P(args), &pos);
		data = zval_get_string(zend_hash_get_current_data_ex(Z_ARRVAL_P(args), &pos));
		rc = php_crypto_hash_update(intern, ZSTR_VAL(data), ZSTR_LEN(data));
		zend_string_release(data);
		if (rc == FAILURE) {
			zval_ptr_dtor(return_value);
			RETURN_NULL();
		}
	}
}
/* }}} */

/* {{{ proto Crypto\Hash::__construct(string $algorithm)
	Hash constructor */
PHP_METHOD(Crypto_Hash, __construct)
{
	php_crypto_hash_object *intern;
	char *algorithm;
	size_t algorithm_len;
	const EVP_MD *digest;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&algorithm, &algorithm_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	php_crypto_hash_set_algorithm_name(ZEND_THIS, algorithm, strlen(algorithm));
	intern = Z_CRYPTO_HASH_P(ZEND_THIS);

	digest = EVP_get_digestbyname(algorithm);
	if (!digest) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Hash, HASH_ALGORITHM_NOT_FOUND), algorithm);
	} else {
		intern->alg = digest;
	}
}
/* }}} */

/* {{{ proto string Crypto\Hash::getAlgorithmName()
	Returns hash algorithm string */
PHP_METHOD(Crypto_Hash, getAlgorithmName)
{
	zval *algorithm;
	zval rv;

	algorithm = php_crypto_hash_get_algorithm_name(ZEND_THIS, &rv);
	RETURN_ZVAL(algorithm, 1, 0);
}
/* }}} */

/* {{{ proto Hash Crypto\Hash::update(string $data)
	Updates hash */
PHP_METHOD(Crypto_Hash, update)
{
	php_crypto_hash_object *intern;
	char *data;
	size_t data_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &data, &data_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_HASH_P(ZEND_THIS);
	php_crypto_hash_update(intern, data, data_len);
	ZVAL_ZVAL(return_value, ZEND_THIS, 1, 0);
}
/* }}} */

/* {{{ proto string Crypto\Hash::digest()
	Return hash digest in raw foramt */
PHP_METHOD(Crypto_Hash, digest)
{
	php_crypto_hash_digest(INTERNAL_FUNCTION_PARAM_PASSTHRU, 0);
}
/* }}} */

/* {{{ proto string Crypto\Hash::hexdigest()
	Return hash digest in hex format */
PHP_METHOD(Crypto_Hash, hexdigest)
{
	php_crypto_hash_digest(INTERNAL_FUNCTION_PARAM_PASSTHRU, 1);
}
/* }}} */

/* {{{ proto int Crypto\Hash::getBlockSize()
	Returns hash block size */
PHP_METHOD(Crypto_Hash, getBlockSize)
{
	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	RETURN_LONG(EVP_MD_get_block_size(Z_CRYPTO_HASH_P(ZEND_THIS)->alg));
}
/* }}} */

/* {{{ proto int Crypto\Hash::getSize()
	Returns hash size */
PHP_METHOD(Crypto_Hash, getSize)
{
	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	RETURN_LONG(EVP_MD_get_size(Z_CRYPTO_HASH_P(ZEND_THIS)->alg));
}
/* }}} */
