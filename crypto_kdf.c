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
#include "zend_exceptions.h"
#include "php_crypto_kdf.h"

#include <openssl/evp.h>

PHP_CRYPTO_EXCEPTION_DEFINE(KDF)
PHP_CRYPTO_ERROR_INFO_BEGIN(KDF)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_LENGTH_LOW,
	"The key lenght is too low"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_LENGTH_HIGH,
	"The key lenght is too high"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	SALT_LENGTH_HIGH,
	"The salt is too long"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PASSWORD_LENGTH_INVALID,
	"The password is too long"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DERIVATION_FAILED,
	"KDF derivation failed"
)
PHP_CRYPTO_ERROR_INFO_END()

PHP_CRYPTO_EXCEPTION_DEFINE(PBKDF2)
PHP_CRYPTO_ERROR_INFO_BEGIN(PBKDF2)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	HASH_ALGORITHM_NOT_FOUND,
	"Hash algorithm '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ITERATIONS_HIGH,
	"Iterations count is too high"
)
PHP_CRYPTO_ERROR_INFO_END()

ZEND_BEGIN_ARG_INFO_EX(arginfo_crypto_kdf_new, 0, 0, 1)
ZEND_ARG_INFO(0, length)
ZEND_ARG_INFO(0, salt)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_kdf_derive, 0)
ZEND_ARG_INFO(0, password)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_kdf_length, 0)
ZEND_ARG_INFO(0, length)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_kdf_salt, 0)
ZEND_ARG_INFO(0, salt)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_kdf_no_args, 0)
ZEND_END_ARG_INFO()

static const zend_function_entry php_crypto_kdf_object_methods[] = {
	PHP_CRYPTO_ME(
		KDF, __construct,
		arginfo_crypto_kdf_new,
		ZEND_ACC_CTOR|ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ABSTRACT_ME(
		KDF, derive,
		arginfo_crypto_kdf_derive
	)
	PHP_CRYPTO_ME(
		KDF, getLength,
		arginfo_crypto_kdf_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		KDF, setLength,
		arginfo_crypto_kdf_length,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		KDF, getSalt,
		arginfo_crypto_kdf_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		KDF, setSalt,
		arginfo_crypto_kdf_salt,
		ZEND_ACC_PUBLIC
	)
	PHPC_FE_END
};

ZEND_BEGIN_ARG_INFO_EX(arginfo_crypto_pbkdf2_new, 0, 0, 2)
ZEND_ARG_INFO(0, hashAlgorithm)
ZEND_ARG_INFO(0, length)
ZEND_ARG_INFO(0, salt)
ZEND_ARG_INFO(0, iterations)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_pbkdf2_iterations, 0)
ZEND_ARG_INFO(0, iterations)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_pbkdf2_hash_algorithm, 0)
ZEND_ARG_INFO(0, hashAlgorithm)
ZEND_END_ARG_INFO()

static const zend_function_entry php_crypto_pbkdf2_object_methods[] = {
	PHP_CRYPTO_ME(
		PBKDF2, __construct,
		arginfo_crypto_pbkdf2_new,
		ZEND_ACC_CTOR|ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		PBKDF2, derive,
		arginfo_crypto_kdf_derive,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		PBKDF2, getIterations,
		arginfo_crypto_kdf_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		PBKDF2, setIterations,
		arginfo_crypto_pbkdf2_iterations,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		PBKDF2, getHashAlgorithm,
		arginfo_crypto_kdf_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		PBKDF2, setHashAlgorithm,
		arginfo_crypto_pbkdf2_hash_algorithm,
		ZEND_ACC_PUBLIC
	)
	PHPC_FE_END
};

PHP_CRYPTO_API zend_class_entry *php_crypto_kdf_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_pbkdf2_ce;

/* object handler */
static zend_object_handlers php_crypto_kdf_object_handlers;

/* {{{ php_crypto_kdf_object_free */
static void php_crypto_kdf_object_free(zend_object *object)
{
	php_crypto_kdf_object *intern = php_crypto_kdf_from_obj(object);

	if (intern->salt) {
		efree(intern->salt);
	}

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

	if (class_type == php_crypto_pbkdf2_ce) {
		intern->type = PHP_CRYPTO_KDF_TYPE_PBKDF2;
		PHP_CRYPTO_PBKDF2_CTX_ITER(intern) = PHP_CRYPTO_PBKDF2_ITER_DEFAULT;
	} else {
		intern->type = PHP_CRYPTO_KDF_TYPE_NONE;
	}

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

	new_intern->type = old_intern->type;
	new_intern->key_len = old_intern->key_len;
	if (old_intern->salt) {
		new_intern->salt = emalloc(old_intern->salt_len + 1);
		memcpy(new_intern->salt, old_intern->salt, old_intern->salt_len + 1);
		new_intern->salt_len = old_intern->salt_len;
	}

	if (new_intern->type == PHP_CRYPTO_KDF_TYPE_PBKDF2) {
		PHP_CRYPTO_PBKDF2_CTX_MD(new_intern) = PHP_CRYPTO_PBKDF2_CTX_MD(old_intern);
		PHP_CRYPTO_PBKDF2_CTX_ITER(new_intern) = PHP_CRYPTO_PBKDF2_CTX_ITER(old_intern);
	}

	return new_object;
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_kdf)
{
	zend_class_entry ce;

	/* Hash class */
	INIT_CLASS_ENTRY(ce, PHP_CRYPTO_CLASS_NAME(KDF), php_crypto_kdf_object_methods);
	ce.create_object = php_crypto_kdf_object_create;
	php_crypto_kdf_ce = zend_register_internal_class(&ce);
	memcpy(&php_crypto_kdf_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_kdf_object_handlers.offset = offsetof(php_crypto_kdf_object, std);
	php_crypto_kdf_object_handlers.free_obj = php_crypto_kdf_object_free;
	php_crypto_kdf_object_handlers.clone_obj = php_crypto_kdf_object_clone;
	php_crypto_kdf_ce->ce_flags |= ZEND_ACC_EXPLICIT_ABSTRACT_CLASS;

	/* HashException registration */
	PHP_CRYPTO_EXCEPTION_REGISTER(ce, KDF);
	PHP_CRYPTO_ERROR_INFO_REGISTER(KDF);

	/* PBKDF2 class */
	INIT_CLASS_ENTRY(ce, PHP_CRYPTO_CLASS_NAME(PBKDF2), php_crypto_pbkdf2_object_methods);
	php_crypto_pbkdf2_ce = zend_register_internal_class_ex(&ce, php_crypto_kdf_ce);

	/* PBKDF2 Exception registration */
	PHP_CRYPTO_EXCEPTION_REGISTER_EX(ce, PBKDF2, KDF);
	PHP_CRYPTO_ERROR_INFO_REGISTER(PBKDF2);

	return SUCCESS;
}
/* }}} */

/* KDF methods */

/* {{{ php_crypto_kdf_set_key_len */
static int php_crypto_kdf_set_key_len(php_crypto_kdf_object *intern,
		phpc_long_t key_len)
{
	int key_len_int;

	if (key_len <= 0) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, KEY_LENGTH_LOW));
		return FAILURE;
	}
	if (php_crypto_long_to_int(key_len, &key_len_int) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, KEY_LENGTH_HIGH));
		return FAILURE;
	}

	intern->key_len = key_len_int;

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_kdf_set_salt */
static int php_crypto_kdf_set_salt(php_crypto_kdf_object *intern,
		char *salt, phpc_str_size_t salt_len)
{
	int salt_len_int;

	if (php_crypto_str_size_to_int(salt_len, &salt_len_int) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, SALT_LENGTH_HIGH));
		return FAILURE;
	}

	if (intern->salt == NULL) {
		intern->salt = emalloc(salt_len + 1);
	} else if (intern->salt_len != salt_len) {
		intern->salt = erealloc(intern->salt, salt_len + 1);
	}

	memcpy(intern->salt, salt, salt_len);
	intern->salt[salt_len] = '\0';
	intern->salt_len = salt_len_int;

	return SUCCESS;
}
/* }}} */


/* {{{ proto Crypto\KDF::__construct(int $length, string $salt = NULL)
	KDF constructor */
PHP_CRYPTO_METHOD(KDF, __construct)
{
	php_crypto_kdf_object *intern;
	char *salt = NULL;
	phpc_str_size_t salt_len;
	phpc_long_t key_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "l|s",
			&key_len, &salt, &salt_len) == FAILURE) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	php_crypto_kdf_set_key_len(intern, key_len);
	if (salt != NULL) {
		php_crypto_kdf_set_salt(intern, salt, salt_len);
	}
}
/* }}} */

/* {{{ proto int Crypto\KDF::getLength()
	Get key length */
PHP_CRYPTO_METHOD(KDF, getLength)
{
	php_crypto_kdf_object *intern;

	if (zend_parse_parameters_none()) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	RETURN_LONG(intern->key_len);
}
/* }}} */

/* {{{ proto bool Crypto\KDF::setLength(int $length)
	Set key length */
PHP_CRYPTO_METHOD(KDF, setLength)
{
	php_crypto_kdf_object *intern;
	phpc_long_t key_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "l", &key_len) == FAILURE) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	RETURN_BOOL(php_crypto_kdf_set_key_len(intern, key_len) == SUCCESS);
}
/* }}} */

/* {{{ proto string Crypto\KDF::getSalt()
	Get salt */
PHP_CRYPTO_METHOD(KDF, getSalt)
{
	php_crypto_kdf_object *intern;

	if (zend_parse_parameters_none()) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	if (intern->salt == NULL) {
		RETURN_NULL();
	}

	PHPC_CSTRL_RETURN(intern->salt, intern->salt_len);
}
/* }}} */

/* {{{ proto bool Crypto\KDF::setSalt(string $salt)
	Set salt */
PHP_CRYPTO_METHOD(KDF, setSalt)
{
	php_crypto_kdf_object *intern;
	char *salt = NULL;
	phpc_str_size_t salt_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&salt, &salt_len) == FAILURE) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	RETURN_BOOL(php_crypto_kdf_set_salt(intern, salt, salt_len) == SUCCESS);
}
/* }}} */

/* PBKDF2 methods */

/* {{{ php_crypto_pbkdf2_set_hash_algorithm */
static int php_crypto_pbkdf2_set_hash_algorithm(php_crypto_kdf_object *intern,
		char *hash_alg)
{
	const EVP_MD *digest = EVP_get_digestbyname(hash_alg);

	if (!digest) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PBKDF2, HASH_ALGORITHM_NOT_FOUND), hash_alg);
		return FAILURE;
	}
	PHP_CRYPTO_PBKDF2_CTX_MD(intern) = digest;

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_pbkdf2_set_iterations */
static int php_crypto_pbkdf2_set_iterations(php_crypto_kdf_object *intern,
		 phpc_long_t iterations)
{
	int iterations_int;

	if (php_crypto_long_to_int(iterations, &iterations_int) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PBKDF2, ITERATIONS_HIGH));
		return FAILURE;
	}
	PHP_CRYPTO_PBKDF2_CTX_ITER(intern) = iterations_int;

	return SUCCESS;
}
/* }}} */

/* {{{ proto Crypto\PBKDF2::__construct(string $hashAlgorithm, int $length,
			string $salt = NULL, int $iterations = 1000)
	KDF constructor */
PHP_CRYPTO_METHOD(PBKDF2, __construct)
{
	php_crypto_kdf_object *intern;
	char *hash_alg, *salt = NULL;
	phpc_str_size_t hash_alg_len, salt_len;
	phpc_long_t key_len, iterations = PHP_CRYPTO_PBKDF2_ITER_DEFAULT;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "sl|sl",
			&hash_alg, &hash_alg_len, &key_len, &salt, &salt_len, &iterations) == FAILURE) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	php_crypto_pbkdf2_set_hash_algorithm(intern, hash_alg);
	php_crypto_kdf_set_key_len(intern, key_len);
	if (salt != NULL) {
		php_crypto_kdf_set_salt(intern, salt, salt_len);
	}
	php_crypto_pbkdf2_set_iterations(intern, iterations);
}
/* }}} */

/* {{{ proto string Crypto\PBKDF2::derive(string $password)
	Deriver hash for password */
PHP_CRYPTO_METHOD(PBKDF2, derive)
{
	php_crypto_kdf_object *intern;
	PHPC_STR_DECLARE(key);
	char *password;
	phpc_str_size_t password_len;
	int password_len_int, hash_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&password, &password_len) == FAILURE) {
		return;
	}

	if (php_crypto_str_size_to_int(password_len, &password_len_int) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, PASSWORD_LENGTH_INVALID));
		RETURN_NULL();
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);
	PHPC_STR_ALLOC(key, intern->key_len);

	if (!PKCS5_PBKDF2_HMAC(password, password_len_int, intern->salt, intern->salt_len,
			PHP_CRYPTO_PBKDF2_CTX_ITER(intern), PHP_CRYPTO_PBKDF2_CTX_MD(intern),
			intern->key_len, PHPC_STR_VAL(key))) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(KDF, DERIVATION_FAILED));
		RETURN_NULL();
	}
	PHPC_STR_VAL(key)[intern->key_len] = '\0';

	PHPC_STR_RETURN(key);
}
/* }}} */

/* {{{ proto int Crypto\PBKDF2::getIterations()
	Get iterations */
PHP_CRYPTO_METHOD(PBKDF2, getIterations)
{
	php_crypto_kdf_object *intern;

	if (zend_parse_parameters_none()) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	RETURN_LONG(PHP_CRYPTO_PBKDF2_CTX_ITER(intern));
}
/* }}} */

/* {{{ proto bool Crypto\PBKDF2::setIterations(int $iterations)
	Set iterations */
PHP_CRYPTO_METHOD(PBKDF2, setIterations)
{
	php_crypto_kdf_object *intern;
	phpc_long_t iterations;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "l",
			&iterations) == FAILURE) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	RETURN_BOOL(php_crypto_pbkdf2_set_iterations(intern, iterations) == SUCCESS);
}
/* }}} */

/* {{{ proto string Crypto\PBKDF2::getHashAlgorithm()
	Get hash algorithm */
PHP_CRYPTO_METHOD(PBKDF2, getHashAlgorithm)
{
	const EVP_MD *md;
	php_crypto_kdf_object *intern;

	if (zend_parse_parameters_none()) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	md = PHP_CRYPTO_PBKDF2_CTX_MD(intern);
	if (md == NULL) {
		RETURN_NULL();
	}

	PHPC_CSTR_RETURN(EVP_MD_get0_name(md));
}
/* }}} */

/* {{{ proto bool Crypto\PBKDF2::setHashAlgorithm(string $hashAlgorithm)
	Set hash algorithm */
PHP_CRYPTO_METHOD(PBKDF2, setHashAlgorithm)
{
	php_crypto_kdf_object *intern;
	char *hash_alg;
	phpc_str_size_t hash_alg_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&hash_alg, &hash_alg_len) == FAILURE) {
		return;
	}
	intern = Z_CRYPTO_KDF_P(ZEND_THIS);

	RETURN_BOOL(php_crypto_pbkdf2_set_hash_algorithm(intern, hash_alg) == SUCCESS);
}
/* }}} */
