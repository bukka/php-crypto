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
#include "php_crypto_base64.h"
#include "zend_exceptions.h"

#include <openssl/evp.h>

#if PHP_VERSION_ID < 80000
#include "crypto_base64_legacy_arginfo.h"
#else
#include "crypto_base64_arginfo.h"
#endif

PHP_CRYPTO_EXCEPTION_DEFINE(Base64)
PHP_CRYPTO_ERROR_INFO_BEGIN(Base64)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ENCODE_UPDATE_FORBIDDEN,
	"The object is already used for decoding"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ENCODE_FINISH_FORBIDDEN,
	"The object has not been intialized for encoding"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DECODE_UPDATE_FORBIDDEN,
	"The object is already used for encoding"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DECODE_FINISH_FORBIDDEN,
	"The object has not been intialized for decoding"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DECODE_UPDATE_FAILED,
	"Base64 decoded string does not contain valid characters"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	INPUT_DATA_LENGTH_HIGH,
	"Input data length can't exceed max integer length"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DECODE_FINISH_FAILED,
	"Base64 decoded string is not complete"
)
PHP_CRYPTO_ERROR_INFO_END()

/* class entry */
PHP_CRYPTO_API zend_class_entry *php_crypto_base64_ce;

/* object handler */
static zend_object_handlers php_crypto_base64_object_handlers;

/* {{{ php_crypto_base64_object_free */
static void php_crypto_base64_object_free(zend_object *object)
{
	php_crypto_base64_object *intern = php_crypto_base64_from_obj(object);

	EVP_ENCODE_CTX_free(intern->ctx);

	zend_object_std_dtor(&intern->std);
}
/* }}} */

/* {{{ php_crypto_base64_object_create */
static zend_object *php_crypto_base64_object_create(zend_class_entry *class_type)
{
	php_crypto_base64_object *intern = zend_object_alloc(sizeof(*intern), class_type);

	zend_object_std_init(&intern->std, class_type);
	object_properties_init(&intern->std, class_type);
	intern->std.handlers = &php_crypto_base64_object_handlers;

	/* allocate encode context */
	intern->ctx = EVP_ENCODE_CTX_new();

	return &intern->std;
}
/* }}} */

/* {{{ php_crypto_base64_object_clone */
static zend_object *php_crypto_base64_object_clone(php_crypto_handler_object *handler_object)
{
	zend_object *old_object = PHP_CRYPTO_HANDLER_OBJ(handler_object);
	zend_object *new_object = php_crypto_base64_object_create(old_object->ce);
	php_crypto_base64_object *old_intern = php_crypto_base64_from_obj(old_object);
	php_crypto_base64_object *new_intern = php_crypto_base64_from_obj(new_object);

	zend_objects_clone_members(new_object, old_object);

	new_intern->status = old_intern->status;
	EVP_ENCODE_CTX_copy(new_intern->ctx, old_intern->ctx);

	return new_object;
}
/* }}} */

#define PHP_CRYPTO_DECLARE_BASE64_E_CONST(aconst) \
	zend_declare_class_constant_long(php_crypto_base64_exception_ce, \
		#aconst, sizeof(#aconst)-1, PHP_CRYPTO_BASE64_E(aconst))

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_base64)
{
	/* Base64 class */
	php_crypto_base64_ce = register_class_Crypto_Base64();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_base64_ce);
	php_crypto_base64_ce->create_object = php_crypto_base64_object_create;
	memcpy(&php_crypto_base64_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_base64_object_handlers.offset = offsetof(php_crypto_base64_object, std);
	php_crypto_base64_object_handlers.free_obj = php_crypto_base64_object_free;
	php_crypto_base64_object_handlers.clone_obj = php_crypto_base64_object_clone;

	/* Base64Exception class */
	PHP_CRYPTO_EXCEPTION_CE(Base64) = register_class_Crypto_Base64Exception(PHP_CRYPTO_EXCEPTION_CE(Crypto));
	PHP_CRYPTO_ERROR_INFO_REGISTER(Base64);

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_base64_encode_init */
static inline void php_crypto_base64_encode_init(EVP_ENCODE_CTX *ctx)
{
	EVP_EncodeInit(ctx);
}
/* }}} */

/* {{{ php_crypto_base64_encode_update */
static inline int php_crypto_base64_encode_update(
		EVP_ENCODE_CTX *ctx, char *out, int *outl,
		const char *in, size_t in_len)
{
	int inl;

	/* check string length overflow */
	if (php_crypto_str_size_to_int(in_len, &inl) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, INPUT_DATA_LENGTH_HIGH));
		return FAILURE;
	}

	EVP_EncodeUpdate(ctx,
			(unsigned char *) out, outl,
			(const unsigned char *) in, inl);

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_base64_encode_finish */
static inline void php_crypto_base64_encode_finish(
		EVP_ENCODE_CTX *ctx, char *out, int *outl)
{
	EVP_EncodeFinal(ctx, (unsigned char *) out, outl);
}
/* }}} */

/* {{{ php_crypto_base64_decode_init */
static inline void php_crypto_base64_decode_init(EVP_ENCODE_CTX *ctx)
{
	EVP_DecodeInit(ctx);
}
/* }}} */

/* {{{ php_crypto_base64_decode_update */
static inline int php_crypto_base64_decode_update(
		EVP_ENCODE_CTX *ctx, char *out, int *outl,
		const char *in, size_t in_len)
{
	int inl, rc;

	/* check string length overflow */
	if (php_crypto_str_size_to_int(in_len, &inl) == FAILURE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, INPUT_DATA_LENGTH_HIGH));
		return FAILURE;
	}

	rc = EVP_DecodeUpdate(ctx,
			(unsigned char *) out, outl,
			(const unsigned char *) in, inl);
	if (rc < 0) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, DECODE_UPDATE_FAILED));
		return FAILURE;
	}

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_base64_decode_finish */
static inline int php_crypto_base64_decode_finish(EVP_ENCODE_CTX *ctx,
		char *out, int *outl)
{
	if (EVP_DecodeFinal(ctx, (unsigned char *) out, outl) < 0) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, DECODE_FINISH_FAILED));
		return FAILURE;
	}

	return SUCCESS;
}
/* }}} */

/* {{{ proto string Crypto\Base64::encode(string $data)
	Encodes string $data to base64 encoding */
PHP_METHOD(Crypto_Base64, encode)
{
	char *in;
	size_t in_len;
	int real_len, final_len, update_len;
	zend_string *out;
	EVP_ENCODE_CTX *ctx;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &in, &in_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	ctx = EVP_ENCODE_CTX_new();
	php_crypto_base64_encode_init(ctx);
	real_len = EVP_ENCODE_LENGTH(in_len);
	out = zend_string_alloc(real_len, 0);
	if (php_crypto_base64_encode_update(
			ctx, ZSTR_VAL(out), &update_len, in, in_len) == FAILURE) {
		zend_string_release(out);
		EVP_ENCODE_CTX_free(ctx);
		RETURN_NULL();
	}
	php_crypto_base64_encode_finish(ctx, ZSTR_VAL(out) + update_len, &final_len);
	EVP_ENCODE_CTX_free(ctx);
	final_len += update_len;
	if (real_len > final_len) {
		out = zend_string_realloc(out, final_len, 0);
	}
	ZSTR_VAL(out)[final_len] = '\0';
	RETURN_STR(out);
}

/* {{{ proto string Crypto\Base64::decode(string $data)
	Decodes base64 string $data to raw encoding */
PHP_METHOD(Crypto_Base64, decode)
{
	char *in;
	size_t in_len;
	int real_len, update_len, final_len;
	zend_string *out;
	EVP_ENCODE_CTX *ctx;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &in, &in_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	ctx = EVP_ENCODE_CTX_new();
	php_crypto_base64_decode_init(ctx);
	real_len = EVP_DECODE_LENGTH(in_len);
	out = zend_string_alloc(real_len, 0);

	if (php_crypto_base64_decode_update(ctx, ZSTR_VAL(out),
			&update_len, in, in_len) == FAILURE ||
			php_crypto_base64_decode_finish(ctx, ZSTR_VAL(out) + update_len, &final_len) == FAILURE) {
		zend_string_release(out);
		EVP_ENCODE_CTX_free(ctx);
		RETURN_FALSE;
	}
	final_len += update_len;
	if (real_len > final_len) {
		out = zend_string_realloc(out, final_len, 0);
	}
	EVP_ENCODE_CTX_free(ctx);
	ZSTR_VAL(out)[final_len] = '\0';
	RETURN_STR(out);
}

/* {{{ proto Crypto\Base64::__construct()
   Base64 constructor */
PHP_METHOD(Crypto_Base64, __construct)
{
	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
}

/* {{{ proto Crypto\Base64::encode(string $data)
	Encodes block of characters from $data and saves the reminder of
	the last block to the encoding context */
PHP_METHOD(Crypto_Base64, encodeUpdate)
{
	char *in;
	size_t in_len;
	int update_len, real_len;
	zend_string *out;
	php_crypto_base64_object *intern;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &in, &in_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_BASE64_P(ZEND_THIS);

	if (intern->status == PHP_CRYPTO_BASE64_STATUS_DECODE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, ENCODE_UPDATE_FORBIDDEN));
		RETURN_FALSE;
	}
	if (intern->status == PHP_CRYPTO_BASE64_STATUS_CLEAR) {
		php_crypto_base64_encode_init(intern->ctx);
		intern->status = PHP_CRYPTO_BASE64_STATUS_ENCODE;
	}

	real_len = EVP_ENCODE_LENGTH(in_len);
	out = zend_string_alloc(real_len, 0);
	if (php_crypto_base64_encode_update(intern->ctx,
			ZSTR_VAL(out), &update_len, in, in_len) == FAILURE) {
		zend_string_release(out);
		RETURN_NULL();
	}
	if (real_len > update_len) {
		out = zend_string_realloc(out, update_len, 0);
	}
	ZSTR_VAL(out)[update_len] = '\0';
	RETURN_STR(out);
}

/* {{{ proto Crypto\Base64::encodeFinish()
	Encodes characters that left in the encoding context */
PHP_METHOD(Crypto_Base64, encodeFinish)
{
	char out[PHP_CRYPTO_BASE64_ENCODING_SIZE_MIN+1];
	int out_len;
	php_crypto_base64_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_BASE64_P(ZEND_THIS);

	if (intern->status != PHP_CRYPTO_BASE64_STATUS_ENCODE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, ENCODE_FINISH_FORBIDDEN));
		RETURN_FALSE;
	}

	php_crypto_base64_encode_finish(intern->ctx, out, &out_len);
	if (out_len == 0) {
		RETURN_EMPTY_STRING();
	}
	out[out_len] = '\0';
	RETURN_STRINGL(out, out_len);
}

/* {{{ proto Crypto\Base64::decode(string $data)
	Decodes block of characters from $data and saves the reminder
	of the last block to the encoding context */
PHP_METHOD(Crypto_Base64, decodeUpdate)
{
	char *in;
	size_t in_len;
	int update_len, real_len;
	zend_string *out;
	php_crypto_base64_object *intern;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s", &in, &in_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_BASE64_P(ZEND_THIS);

	if (intern->status == PHP_CRYPTO_BASE64_STATUS_ENCODE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, DECODE_UPDATE_FORBIDDEN));
		RETURN_FALSE;
	}
	if (intern->status == PHP_CRYPTO_BASE64_STATUS_CLEAR) {
		php_crypto_base64_decode_init(intern->ctx);
		intern->status = PHP_CRYPTO_BASE64_STATUS_DECODE;
	}

	real_len = EVP_DECODE_LENGTH(in_len);
	out = zend_string_alloc(real_len, 0);
	if (php_crypto_base64_decode_update(intern->ctx,
			ZSTR_VAL(out), &update_len, in, in_len) == FAILURE) {
		zend_string_release(out);
		RETURN_FALSE;
	}
	if (real_len > update_len) {
		out = zend_string_realloc(out, update_len, 0);
	}
	ZSTR_VAL(out)[update_len] = '\0';
	RETURN_STR(out);
}

/* {{{ proto Crypto\Base64::decodeFinish()
	Decodes characters that left in the encoding context */
PHP_METHOD(Crypto_Base64, decodeFinish)
{
	char buff[PHP_CRYPTO_BASE64_DECODING_SIZE_MIN];
	int final_len;
	php_crypto_base64_object *intern;

	if (zend_parse_parameters_none() == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	intern = Z_CRYPTO_BASE64_P(ZEND_THIS);

	if (intern->status != PHP_CRYPTO_BASE64_STATUS_DECODE) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Base64, DECODE_FINISH_FORBIDDEN));
		RETURN_FALSE;
	}

	if (php_crypto_base64_decode_finish(intern->ctx, buff, &final_len) == FAILURE) {
		RETURN_FALSE;
	}
	if (final_len == 0) {
		RETURN_EMPTY_STRING();
	}
	buff[final_len] = 0;
	RETURN_STRINGL(buff, final_len);
}
