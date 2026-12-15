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
#include "php_crypto_cipher.h"
#include "php_crypto_object.h"
#include "zend_exceptions.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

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


ZEND_BEGIN_ARG_INFO(arginfo_crypto_hash_algorithm, 0)
ZEND_ARG_INFO(0, algorithm)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_hash_data, 0)
ZEND_ARG_INFO(0, data)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_crypto_hash_list, 0, 0, 0)
ZEND_ARG_INFO(0, aliases)
ZEND_ARG_INFO(0, prefix)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_hash_static, 0)
ZEND_ARG_INFO(0, name)
ZEND_ARG_INFO(0, arguments)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_hash_no_args, 0)
ZEND_END_ARG_INFO()

static const zend_function_entry php_crypto_hash_object_methods[] = {
	PHP_CRYPTO_ME(
		Hash, getAlgorithms,
		arginfo_crypto_hash_list,
		ZEND_ACC_STATIC|ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, hasAlgorithm,
		arginfo_crypto_hash_algorithm,
		ZEND_ACC_STATIC|ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, __callStatic,
		arginfo_crypto_hash_static,
		ZEND_ACC_STATIC|ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, __construct,
		arginfo_crypto_hash_algorithm,
		ZEND_ACC_CTOR|ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, update,
		arginfo_crypto_hash_data,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, getAlgorithmName,
		arginfo_crypto_hash_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, digest,
		arginfo_crypto_hash_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, hexdigest,
		arginfo_crypto_hash_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, getSize,
		arginfo_crypto_hash_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_CRYPTO_ME(
		Hash, getBlockSize,
		arginfo_crypto_hash_no_args,
		ZEND_ACC_PUBLIC
	)
	PHP_FE_END
};

PHP_CRYPTO_EXCEPTION_DEFINE(MAC)
PHP_CRYPTO_ERROR_INFO_BEGIN(MAC)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	MAC_ALGORITHM_NOT_FOUND,
	"MAC algorithm '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_LENGTH_INVALID,
	"The key length for MAC is invalid"
)
PHP_CRYPTO_ERROR_INFO_END()

ZEND_BEGIN_ARG_INFO(arginfo_crypto_mac_construct, 0)
ZEND_ARG_INFO(0, algorithm)
ZEND_ARG_INFO(0, key)
ZEND_END_ARG_INFO()

static const zend_function_entry php_crypto_mac_object_methods[] = {
	PHP_CRYPTO_ME(
		MAC, __construct,
		arginfo_crypto_mac_construct,
		ZEND_ACC_PUBLIC
	)
	PHP_FE_END
};

/* class entries */
PHP_CRYPTO_API zend_class_entry *php_crypto_hash_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_mac_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_hmac_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_cmac_ce;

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

	switch (intern->type) {
		case PHP_CRYPTO_HASH_TYPE_MD:
			EVP_MD_CTX_free(PHP_CRYPTO_HASH_CTX(intern));
			break;
		case PHP_CRYPTO_HASH_TYPE_HMAC:
			HMAC_CTX_free(PHP_CRYPTO_HMAC_CTX(intern));
			break;
		case PHP_CRYPTO_HASH_TYPE_CMAC:
			CMAC_CTX_free(PHP_CRYPTO_CMAC_CTX(intern));
			break;
		case PHP_CRYPTO_HASH_TYPE_NONE:
			break;
	}
	if (intern->key) {
		efree(intern->key);
	}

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

	if (class_type == php_crypto_hash_ce) {
		intern->type = PHP_CRYPTO_HASH_TYPE_MD;
		PHP_CRYPTO_HASH_CTX(intern) = EVP_MD_CTX_new();
	} else if (class_type == php_crypto_hmac_ce) {
		intern->type = PHP_CRYPTO_HASH_TYPE_HMAC;
		PHP_CRYPTO_HMAC_CTX(intern) = HMAC_CTX_new();
	} else if (class_type == php_crypto_cmac_ce) {
		intern->type = PHP_CRYPTO_HASH_TYPE_CMAC;
		PHP_CRYPTO_CMAC_CTX(intern) = CMAC_CTX_new();
	} else {
		intern->type = PHP_CRYPTO_HASH_TYPE_NONE;
	}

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
	bool copy_success;

	zend_objects_clone_members(new_object, old_object);

	new_intern->status = old_intern->status;
	new_intern->type = old_intern->type;
	new_intern->alg = old_intern->alg;
	if (old_intern->key) {
		new_intern->key = emalloc(old_intern->key_len + 1);
		memcpy(new_intern->key, old_intern->key, old_intern->key_len + 1);
		new_intern->key_len = old_intern->key_len;
	}

	/* the context cannot be copied before init and it would be set again by init anyway */
	if (old_intern->status == PHP_CRYPTO_HASH_STATUS_CLEAR) {
		return new_object;
	}

	if (new_intern->type == PHP_CRYPTO_HASH_TYPE_MD) {
		copy_success = EVP_MD_CTX_copy(
				PHP_CRYPTO_HASH_CTX(new_intern), PHP_CRYPTO_HASH_CTX(old_intern));
	} else if (new_intern->type == PHP_CRYPTO_HASH_TYPE_HMAC) {
		copy_success = HMAC_CTX_copy(
				PHP_CRYPTO_HMAC_CTX(new_intern), PHP_CRYPTO_HMAC_CTX(old_intern));
	}
	else if (new_intern->type == PHP_CRYPTO_HASH_TYPE_CMAC) {
		copy_success = CMAC_CTX_copy(
				PHP_CRYPTO_CMAC_CTX(new_intern), PHP_CRYPTO_CMAC_CTX(old_intern));
	}
	else {
		copy_success = 0;
	}

	if (!copy_success) {
		php_error(E_ERROR, "Cloning of Hash object failed");
	}

	return new_object;
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_hash)
{
	zend_class_entry ce;

	/* Hash class */
	INIT_CLASS_ENTRY(ce, PHP_CRYPTO_CLASS_NAME(Hash), php_crypto_hash_object_methods);
	ce.create_object = php_crypto_hash_object_create;
	php_crypto_hash_ce = zend_register_internal_class(&ce);
	memcpy(&php_crypto_hash_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_hash_object_handlers.offset = offsetof(php_crypto_hash_object, std);
	php_crypto_hash_object_handlers.free_obj = php_crypto_hash_object_free;
	php_crypto_hash_object_handlers.clone_obj = php_crypto_hash_object_clone;
	zend_declare_property_null(php_crypto_hash_ce,
			"algorithm", sizeof("algorithm")-1, ZEND_ACC_PROTECTED);

	/* HashException registration */
	PHP_CRYPTO_EXCEPTION_REGISTER(ce, Hash);
	PHP_CRYPTO_ERROR_INFO_REGISTER(Hash);

	/* MAC class */
	INIT_CLASS_ENTRY(ce, PHP_CRYPTO_CLASS_NAME(MAC), php_crypto_mac_object_methods);
	php_crypto_mac_ce = zend_register_internal_class_ex(&ce, php_crypto_hash_ce);
	php_crypto_mac_ce->ce_flags |= ZEND_ACC_EXPLICIT_ABSTRACT_CLASS;

	/* MACException registration */
	PHP_CRYPTO_EXCEPTION_REGISTER_EX(ce, MAC, Hash);
	PHP_CRYPTO_ERROR_INFO_REGISTER(MAC);

	/* HMAC class */
	INIT_CLASS_ENTRY(ce, PHP_CRYPTO_CLASS_NAME(HMAC), NULL);
	php_crypto_hmac_ce = zend_register_internal_class_ex(&ce, php_crypto_mac_ce);

	/* CMAC class */
	INIT_CLASS_ENTRY(ce, PHP_CRYPTO_CLASS_NAME(CMAC), NULL);
	php_crypto_cmac_ce = zend_register_internal_class_ex(&ce, php_crypto_mac_ce);

	return SUCCESS;
}
/* }}} */

/* METHODS */

/* {{{ php_crypto_hash_set_algorithm_name */
static inline void php_crypto_hash_set_algorithm_name(zval *object,
		char *algorithm, size_t algorithm_len)
{
	php_crypto_str_toupper(algorithm, algorithm_len);
	zend_update_property_stringl(php_crypto_hash_ce, PHP_CRYPTO_OBJ_FOR_PROP(object),
			"algorithm", sizeof("algorithm")-1, algorithm, algorithm_len);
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
	int rc;

	if (intern->type == PHP_CRYPTO_HASH_TYPE_MD) {
		rc = EVP_DigestInit_ex(PHP_CRYPTO_HASH_CTX(intern),
				PHP_CRYPTO_HASH_ALG(intern), NULL);
	} else {
		 /* It is a MAC instance and the key is required */
		if (!intern->key) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Hash, INIT_FAILED));
			return FAILURE;
		}

		/* update hash context */
		switch (intern->type) {
			case PHP_CRYPTO_HASH_TYPE_HMAC:
				rc = HMAC_Init_ex(PHP_CRYPTO_HMAC_CTX(intern), intern->key,
						intern->key_len,	PHP_CRYPTO_HMAC_ALG(intern), NULL);

				break;
			case PHP_CRYPTO_HASH_TYPE_CMAC:
				rc = CMAC_Init(PHP_CRYPTO_CMAC_CTX(intern),
						intern->key, intern->key_len,
						PHP_CRYPTO_CMAC_ALG(intern), NULL);
				break;
			default:
				rc = 0;
		}
	}

	/* initialize hash */
	if (!rc) {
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
	int rc;

	/* check if hash is initialized and if it's not, then try to initialize */
	if (intern->status != PHP_CRYPTO_HASH_STATUS_HASH &&
			php_crypto_hash_init(intern) == FAILURE) {
		return FAILURE;
	}

	/* update hash context */
	switch (intern->type) {
		case PHP_CRYPTO_HASH_TYPE_MD:
			rc = EVP_DigestUpdate(PHP_CRYPTO_HASH_CTX(intern), data, data_len);
			break;
		case PHP_CRYPTO_HASH_TYPE_HMAC:
			rc = HMAC_Update(PHP_CRYPTO_HMAC_CTX(intern), (unsigned char *) data, data_len);
			break;
		case PHP_CRYPTO_HASH_TYPE_CMAC:
			rc = CMAC_Update(PHP_CRYPTO_CMAC_CTX(intern), data, data_len);
			break;
		default:
			rc = 0;
	}

	if (!rc) {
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
	size_t hash_len_size;
	int rc;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_HASH_P(ZEND_THIS);

	/* check if hash is initialized and if it's not, then try to initialize */
	if (intern->status != PHP_CRYPTO_HASH_STATUS_HASH &&
			php_crypto_hash_init(intern) == FAILURE) {
		RETURN_FALSE;
	}

	/* finalize hash context */
	switch (intern->type) {
		case PHP_CRYPTO_HASH_TYPE_MD:
			rc = EVP_DigestFinal(PHP_CRYPTO_HASH_CTX(intern), hash_value, &hash_len);
			break;
		case PHP_CRYPTO_HASH_TYPE_HMAC:
			rc = HMAC_Final(PHP_CRYPTO_HMAC_CTX(intern), hash_value, &hash_len);
			break;
		case PHP_CRYPTO_HASH_TYPE_CMAC:
			rc = CMAC_Final(PHP_CRYPTO_CMAC_CTX(intern), hash_value, &hash_len_size);
			/* this is safe because the hash_len_size is always really small */
			hash_len = hash_len_size;
			break;
		default:
			rc = 0;
	}

	if (!rc) {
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

/* {{{ proto static string Crypto\Hash::getAlgorithms(bool $aliases = false,
			string $prefix = null)
	Returns hash algorithms */
PHP_CRYPTO_METHOD(Hash, getAlgorithms)
{
	php_crypto_object_fn_get_names(INTERNAL_FUNCTION_PARAM_PASSTHRU, OBJ_NAME_TYPE_MD_METH);
}
/* }}} */

/* {{{ proto static bool Crypto\Hash::hasAlgorithm(string $algorithm)
	Finds out whether algorithm exists */
PHP_CRYPTO_METHOD(Hash, hasAlgorithm)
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
PHP_CRYPTO_METHOD(Hash, __callStatic)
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
	PHP_CRYPTO_HASH_ALG(intern) = digest;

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
PHP_CRYPTO_METHOD(Hash, __construct)
{
	php_crypto_hash_object *intern;
	char *algorithm, *algorithm_uc;
	size_t algorithm_len;
	const EVP_MD *digest;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&algorithm, &algorithm_len) == FAILURE) {
		return;
	}

	algorithm_uc = estrdup(algorithm);
	php_crypto_hash_set_algorithm_name(ZEND_THIS, algorithm_uc, strlen(algorithm_uc));
	intern = Z_CRYPTO_HASH_P(ZEND_THIS);

	digest = EVP_get_digestbyname(algorithm);
	if (!digest) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(Hash, HASH_ALGORITHM_NOT_FOUND), algorithm);
	} else {
		PHP_CRYPTO_HASH_ALG(intern) = digest;
	}

	efree(algorithm_uc);
}
/* }}} */

/* {{{ proto string Crypto\Hash::getAlgorithmName()
	Returns hash algorithm string */
PHP_CRYPTO_METHOD(Hash, getAlgorithmName)
{
	zval *algorithm;
	zval rv;

	algorithm = php_crypto_hash_get_algorithm_name(ZEND_THIS, &rv);
	RETURN_ZVAL(algorithm, 1, 0);
}
/* }}} */

/* {{{ proto void Crypto\Hash::update(string $data)
	Updates hash */
PHP_CRYPTO_METHOD(Hash, update)
{
	php_crypto_hash_object *intern;
	char *data;
	size_t data_len;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &data, &data_len) == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_HASH_P(ZEND_THIS);
	php_crypto_hash_update(intern, data, data_len);
	ZVAL_ZVAL(return_value, ZEND_THIS, 1, 0);
}
/* }}} */

/* {{{ proto string Crypto\Hash::digest()
	Return hash digest in raw foramt */
PHP_CRYPTO_METHOD(Hash, digest)
{
	php_crypto_hash_digest(INTERNAL_FUNCTION_PARAM_PASSTHRU, 0);
}
/* }}} */

/* {{{ proto string Crypto\Hash::hexdigest()
	Return hash digest in hex format */
PHP_CRYPTO_METHOD(Hash, hexdigest)
{
	php_crypto_hash_digest(INTERNAL_FUNCTION_PARAM_PASSTHRU, 1);
}
/* }}} */

/* {{{ proto int Crypto\Hash::getBlockSize()
	Returns hash block size */
PHP_CRYPTO_METHOD(Hash, getBlockSize)
{
	int block_size;
	php_crypto_hash_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_HASH_P(ZEND_THIS);

	/* find out block size */
	switch (intern->type) {
		case PHP_CRYPTO_HASH_TYPE_MD:
			block_size = EVP_MD_get_block_size(PHP_CRYPTO_HASH_ALG(intern));
			break;
		case PHP_CRYPTO_HASH_TYPE_HMAC:
			block_size = EVP_MD_get_block_size(PHP_CRYPTO_HMAC_ALG(intern));
			break;
		case PHP_CRYPTO_HASH_TYPE_CMAC:
			block_size = EVP_CIPHER_get_block_size(PHP_CRYPTO_CMAC_ALG(intern));
			break;
		default:
			block_size = 0;
	}

	RETURN_LONG(block_size);
}

/* {{{ proto int Crypto\Hash::getSize()
	Returns hash size */
PHP_CRYPTO_METHOD(Hash, getSize)
{
	int hash_size;
	php_crypto_hash_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}

	intern = Z_CRYPTO_HASH_P(ZEND_THIS);

	/* find out block size */
	switch (intern->type) {
		case PHP_CRYPTO_HASH_TYPE_MD:
			hash_size = EVP_MD_get_size(PHP_CRYPTO_HASH_ALG(intern));
			break;
		case PHP_CRYPTO_HASH_TYPE_HMAC:
			hash_size = EVP_MD_get_size(PHP_CRYPTO_HMAC_ALG(intern));
			break;
		case PHP_CRYPTO_HASH_TYPE_CMAC:
			hash_size = EVP_CIPHER_get_block_size(PHP_CRYPTO_CMAC_ALG(intern));
			break;
		default:
			hash_size = 0;
	}

	RETURN_LONG(hash_size);
}

/* {{{ proto Crypto\MAC::__construct(string $algorithm, string $key)
	Create a MAC (used by MAC subclasses - HMAC and CMAC) */
PHP_CRYPTO_METHOD(MAC, __construct)
{
	php_crypto_hash_object *intern;
	char *algorithm, *algorithm_uc, *key;
	size_t algorithm_len, key_len;
	int key_len_int;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "ss",
			&key, &key_len, &algorithm, &algorithm_len) == FAILURE) {
		return;
	}

	algorithm_uc = estrdup(algorithm);
	algorithm_len = strlen(algorithm_uc);
	php_crypto_hash_set_algorithm_name(ZEND_THIS, algorithm_uc, algorithm_len);
	intern = Z_CRYPTO_HASH_P(ZEND_THIS);

	if (intern->type == PHP_CRYPTO_HASH_TYPE_HMAC) {
		const EVP_MD *digest = EVP_get_digestbyname(algorithm_uc);
		if (!digest) {
			goto php_crypto_mac_alg_not_found;
		}
		PHP_CRYPTO_HMAC_ALG(intern) = digest;
	}
	/* CMAC algorithm uses a cipher algorithm */
	else if (intern->type == PHP_CRYPTO_HASH_TYPE_CMAC) {
		const EVP_CIPHER *cipher = php_crypto_get_cipher_algorithm(algorithm_uc, algorithm_len);
		if (!cipher) {
			goto php_crypto_mac_alg_not_found;
		}
		if (key_len != EVP_CIPHER_get_block_size(cipher)) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(MAC, KEY_LENGTH_INVALID));
			efree(algorithm_uc);
			return;
		}
		PHP_CRYPTO_CMAC_ALG(intern) = cipher;
	}

	efree(algorithm_uc);

	/* check key length overflow */
	if (php_crypto_str_size_to_int(key_len, &key_len_int) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(MAC, KEY_LENGTH_INVALID));
		return;
	}

	intern->key = emalloc(key_len + 1);
	memcpy(intern->key, key, key_len);
	intern->key[key_len] = '\0';
	intern->key_len = key_len_int;
	return;

php_crypto_mac_alg_not_found:
	php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(MAC, MAC_ALGORITHM_NOT_FOUND), algorithm);
	efree(algorithm_uc);
}
