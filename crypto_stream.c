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
#include "php_crypto_stream.h"
#include "php_crypto_cipher.h"
#include "php_crypto_hash.h"

#ifdef PHP_WIN32
#include "win32/winutil.h"
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/proverr.h>

PHP_CRYPTO_ERROR_INFO_BEGIN(Stream)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	SEEK_OPERATION_FORBIDDEN,
	"Requested seek operation is forbidden (only SEEK_SET is allowed)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	SEEK_OFFSET_HIGH,
	"The offset greater than %d is not allowed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILTERS_CONTEXT_TYPE_INVALID,
	"The filters context field has to be an array"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILTERS_ITEM_CONTEXT_TYPE_INVALID,
	"The filters item context field has to be an array"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILTER_TYPE_NOT_SUPPLIED,
	"The filters context param 'type' is required"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILTER_TYPE_INVALID,
	"The filters type has to be a string"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILTER_TYPE_UNKNOWN,
	"The filters type '%s' is not known"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_CONTEXT_TYPE_INVALID,
	"The filters field cipher has to be an array"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_ACTION_NOT_SUPPLIED,
	"The cipher context parameter 'action' is required"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_ACTION_INVALID,
	"The cipher context parameter 'action' has to be either 'encode' or 'decode'"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_ALGORITHM_NOT_SUPPLIED,
	"The cipher context parameter 'algorithm' is required"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_ALGORITHM_TYPE_INVALID,
	"The cipher algorithm has to be a string"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_KEY_NOT_SUPPLIED,
	"The cipher context parameter 'key' is required"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_MODE_NOT_SUPPORTED,
	"The %s mode is not supported in stream"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_KEY_TYPE_INVALID,
	"The cipher key has to be a string"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_KEY_LENGTH_INVALID,
	"The cipher key length must be %d characters"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_IV_NOT_SUPPLIED,
	"The cipher context parameter 'iv' is required"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_IV_TYPE_INVALID,
	"The cipher IV has to be a string"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_IV_LENGTH_INVALID,
	"The cipher IV length must be %d characters"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_INIT_FAILED,
	"The cipher initialization failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_TAG_FORBIDDEN,
	"The cipher tag can be set only for decryption"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_TAG_NOT_SUPPLIED,
	"The cipher context parameter 'tag' is required for decryption in authenticated mode"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_TAG_TYPE_INVALID,
	"The cipher tag has to be a string"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	CIPHER_AAD_TYPE_INVALID,
	"The cipher AAD has to be a string"
)
PHP_CRYPTO_ERROR_INFO_ENTRY_EX(
	CIPHER_TAG_FAILED,
	"The cipher tag retrieving failed",
	E_NOTICE
)
PHP_CRYPTO_ERROR_INFO_ENTRY_EX(
	CIPHER_TAG_USELESS,
	"The cipher tag is useful only for authenticated mode",
	E_NOTICE
)
PHP_CRYPTO_ERROR_INFO_ENTRY_EX(
	CIPHER_AAD_USELESS,
	"The cipher AAD is useful only for authenticated mode",
	E_NOTICE
)
PHP_CRYPTO_ERROR_INFO_END()

/* crypto stream data */
typedef struct {
	BIO *bio;
	bool auth_enc;
	bool cipher_failed;
} php_crypto_stream_data;

/* Emits error for the failed stream operation including the OpenSSL reason. The stream is passed
 * since PHP 8.6 so the error can be processed as configured in the stream context. */
#if PHP_VERSION_ID >= 80600
#define PHP_CRYPTO_STREAM_EMIT_ERROR(_stream, _code, _message) \
	php_stream_warn(_stream, _code, "%s", _message)
#else
#define PHP_CRYPTO_STREAM_EMIT_ERROR(_stream, _code, _message) \
	php_error_docref(NULL, E_WARNING, "%s", _message)
#endif

/* {{{ php_crypto_stream_is_auth_error
	Checks whether the failed authentication is the only possible reason of the cipher failure.
	OpenSSL 4.1 and higher reports it as a bad decrypt and there is no error in older versions. */
static bool php_crypto_stream_is_auth_error(void)
{
	unsigned long code = ERR_peek_error();

	if (code != 0
			&& (ERR_GET_LIB(code) != ERR_LIB_PROV || ERR_GET_REASON(code) != PROV_R_BAD_DECRYPT)) {
		return false;
	}
	php_crypto_clear_openssl_errors();

	return true;
}
/* }}} */

/* The failed authentication is used as a reason if there is no other OpenSSL error */
#define PHP_CRYPTO_STREAM_OPERATION_ERROR(_stream, _code, _message, _auth_failed) do { \
	zend_string *_full_message = php_crypto_openssl_error_message( \
			(_auth_failed) && php_crypto_stream_is_auth_error() ? \
				_message " (authentication failed)" : _message); \
	PHP_CRYPTO_STREAM_EMIT_ERROR(_stream, _code, ZSTR_VAL(_full_message)); \
	zend_string_release(_full_message); \
} while (0)

/* {{{ php_crypto_stream_check_ciphers
	Checks whether any cipher in the stream failed */
static bool php_crypto_stream_check_ciphers(BIO *bio, bool *auth_failed)
{
	bool ok = true;

	*auth_failed = false;
	while (bio && (bio = BIO_find_type(bio, BIO_TYPE_CIPHER))) {
		if (BIO_get_cipher_status(bio) <= 0) {
			EVP_CIPHER_CTX *cipher_ctx;

			ok = false;
			BIO_get_cipher_ctx(bio, &cipher_ctx);
			if (!EVP_CIPHER_CTX_is_encrypting(cipher_ctx) &&
					php_crypto_get_cipher_mode(EVP_CIPHER_CTX_get0_cipher(cipher_ctx))->auth_enc) {
				*auth_failed = true;
			}
		}
		bio = BIO_next(bio);
	}

	return ok;
}
/* }}} */

/* {{{ php_crypto_stream_write */
static ssize_t php_crypto_stream_write(php_stream *stream,
		const char *buf, size_t count)
{
	php_crypto_stream_data *data = (php_crypto_stream_data *) stream->abstract;
	int bytes_written;

	if (count == 0) {
		return 0;
	}

	php_crypto_clear_openssl_errors();
	bytes_written = BIO_write(data->bio, buf, count > INT_MAX ? INT_MAX : count);
	if (bytes_written <= 0) {
		PHP_CRYPTO_STREAM_OPERATION_ERROR(stream, WriteFailed, "Writing to the crypto stream failed", false);
		return -1;
	}

	return bytes_written;
}
/* }}} */

/* {{{ php_crypto_stream_auth_get_first_bio */
static int php_crypto_stream_auth_get_first_bio(
		BIO *bio, BIO **p_auth_bio, EVP_CIPHER_CTX **p_cipher_ctx)
{
	while (bio && (bio = BIO_find_type(bio, BIO_TYPE_CIPHER))) {
		EVP_CIPHER_CTX *cipher_ctx;
		const php_crypto_cipher_mode *mode;

		BIO_get_cipher_ctx(bio, &cipher_ctx);
		mode = php_crypto_get_cipher_mode(EVP_CIPHER_CTX_get0_cipher(cipher_ctx));
		if (mode->auth_enc) {
			*p_cipher_ctx = cipher_ctx;
			*p_auth_bio = bio;

			return SUCCESS;
		}
		bio = BIO_next(bio);
	}

	return FAILURE;
}
/* }}} */

/* {{{ php_crypto_stream_set_meta */
static void php_crypto_stream_set_meta(php_stream *stream,
		const char *key, const char *value)
{
	zval *pz_item;
	size_t key_len = strlen(key);
	zend_string *header = strpprintf(0, "%s: %s", key, value);

	if (Z_TYPE(stream->wrapperdata) != IS_ARRAY) {
		zval_ptr_dtor(&stream->wrapperdata);
		array_init(&stream->wrapperdata);
	} else {
		/* the array might be already shared with the result of stream_get_meta_data */
		SEPARATE_ARRAY(&stream->wrapperdata);
	}

	ZEND_HASH_FOREACH_VAL(Z_ARRVAL(stream->wrapperdata), pz_item) {
		if (Z_TYPE_P(pz_item) == IS_STRING && Z_STRLEN_P(pz_item) > key_len &&
				!strncmp(Z_STRVAL_P(pz_item), key, key_len)) {
			zval_ptr_dtor(pz_item);
			ZVAL_STR(pz_item, header);
			return;
		}
	} ZEND_HASH_FOREACH_END();

	add_next_index_str(&stream->wrapperdata, header);
}
/* }}} */

/* {{{ php_crypto_stream_auth_save_tag */
static void php_crypto_stream_auth_save_tag(php_stream *stream,
		EVP_CIPHER_CTX *cipher_ctx)
{
	char hex_tag[PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX * 2 + 1];
	unsigned char bin_tag[PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX + 1];
	const php_crypto_cipher_mode *mode = php_crypto_get_cipher_mode(
			EVP_CIPHER_CTX_get0_cipher(cipher_ctx));
	if (EVP_CIPHER_CTX_ctrl(cipher_ctx, mode->auth_get_tag_flag,
			PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX, &bin_tag[0])) {
		php_crypto_hash_bin2hex(&hex_tag[0], &bin_tag[0], PHP_CRYPTO_CIPHER_AUTH_TAG_LENGTH_MAX);
		php_crypto_stream_set_meta(stream, PHP_CRYPTO_STREAM_META_AUTH_TAG, &hex_tag[0]);
	} else {
		PHP_CRYPTO_G(stream_context) = PHP_STREAM_CONTEXT(stream);
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_TAG_FAILED));
		PHP_CRYPTO_G(stream_context) = NULL;
	}
}
/* }}} */

/* {{{ php_crypto_stream_auth_save_result */
static void php_crypto_stream_auth_save_result(php_stream *stream, int ok)
{
	php_crypto_stream_set_meta(
			stream,
			PHP_CRYPTO_STREAM_META_AUTH_RESULT,
			ok ? "success" : "failure");
}
/* }}} */

/* {{{ php_crypto_stream_auth_save
	Saves the tag (encryption) or the authentication result (decryption) after the cipher is finalized */
static void php_crypto_stream_auth_save(php_stream *stream, bool ok)
{
	php_crypto_stream_data *data = (php_crypto_stream_data *) stream->abstract;
	EVP_CIPHER_CTX *cipher_ctx;
	BIO *auth_bio;

	if (!data->auth_enc ||
			php_crypto_stream_auth_get_first_bio(data->bio, &auth_bio, &cipher_ctx) == FAILURE) {
		return;
	}
	if (!EVP_CIPHER_CTX_is_encrypting(cipher_ctx)) {
		/* the cipher is finalized just once so its status has to be always checked */
		php_crypto_stream_auth_save_result(stream, ok && BIO_get_cipher_status(auth_bio) > 0);
	} else if (ok) {
		php_crypto_stream_auth_save_tag(stream, cipher_ctx);
	}
}
/* }}} */

/* {{{ php_crypto_stream_read */
static ssize_t php_crypto_stream_read(php_stream *stream, char *buf, size_t count)
{
	php_crypto_stream_data *data = (php_crypto_stream_data *) stream->abstract;
	int bytes_read;
	bool ciphers_ok, auth_failed, failed;

	php_crypto_clear_openssl_errors();
	bytes_read = BIO_read(data->bio, buf, count > INT_MAX ? INT_MAX : count);
	if (bytes_read <= 0) {
		stream->eof = !BIO_should_retry(data->bio);
	}

	/* the cipher can fail in the same call that returns the last data */
	ciphers_ok = php_crypto_stream_check_ciphers(data->bio, &auth_failed);
	failed = !ciphers_ok || bytes_read < 0 || ERR_peek_error() != 0;
	if (auth_failed) {
		/* do not return data that are already known to be forged */
		if (bytes_read > 0) {
			OPENSSL_cleanse(buf, bytes_read);
			bytes_read = -1;
		}
		stream->eof = 1;
	}
	if (stream->eof) {
		php_crypto_stream_auth_save(stream, !failed);
	}
	if (failed && !data->cipher_failed) {
		data->cipher_failed = !ciphers_ok;
		PHP_CRYPTO_STREAM_OPERATION_ERROR(
				stream, ReadFailed, "Reading from the crypto stream failed", auth_failed);
	}
	php_crypto_clear_openssl_errors();

	if (bytes_read > 0) {
		return bytes_read;
	}
	return failed ? -1 : 0;
}
/* }}} */

/* {{{ php_crypto_stream_close */
static int php_crypto_stream_close(php_stream *stream, int close_handle)
{
	php_crypto_stream_data *data = (php_crypto_stream_data *) stream->abstract;
	BIO_free_all(data->bio);
	efree(data);
	return 0;
}
/* }}} */

/* {{{ php_crypto_stream_flush */
static int php_crypto_stream_flush(php_stream *stream)
{
	php_crypto_stream_data *data = (php_crypto_stream_data *) stream->abstract;
	bool flushed, ciphers_ok, auth_failed, failed;

	/* eof is set when the last read is done (this prevents infinite loop in cipher bio) */
	if (stream->eof) {
		return 0;
	}

	php_crypto_clear_openssl_errors();
	flushed = BIO_flush(data->bio) > 0;
	ciphers_ok = php_crypto_stream_check_ciphers(data->bio, &auth_failed);
	failed = !flushed || !ciphers_ok;

	php_crypto_stream_auth_save(stream, !failed);
	if (failed && !data->cipher_failed) {
		data->cipher_failed = !ciphers_ok;
		PHP_CRYPTO_STREAM_OPERATION_ERROR(
				stream, FlushFailed, "Flushing of the crypto stream failed", auth_failed);
	}
	php_crypto_clear_openssl_errors();

	return failed ? -1 : 0;
}
/* }}} */

/* {{{ php_crypto_stream_seek */
static int php_crypto_stream_seek(php_stream *stream,
		zend_off_t offset, int whence, zend_off_t *newoffset)
{
	int ret;
	php_crypto_stream_data *data;

	/* The only supported value in OpenSSL */
	if (whence != SEEK_SET) {
		PHP_CRYPTO_G(stream_context) = PHP_STREAM_CONTEXT(stream);
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(SEEK_OPERATION_FORBIDDEN));
		PHP_CRYPTO_G(stream_context) = NULL;
		return -1;
	}
	/* Don't allow offset greater than INT_MAX due to BIO_ctrl return value casting */
	if (offset > INT_MAX) {
		PHP_CRYPTO_G(stream_context) = PHP_STREAM_CONTEXT(stream);
		php_crypto_error_ex(PHP_CRYPTO_STREAM_ERROR_ARGS(SEEK_OFFSET_HIGH), INT_MAX);
		PHP_CRYPTO_G(stream_context) = NULL;
		return -1;
	}

	data = (php_crypto_stream_data *) stream->abstract;
	ret = BIO_seek(data->bio, offset);
	*newoffset = (zend_off_t) BIO_tell(data->bio);
	php_crypto_clear_openssl_errors();
	return ret;
}
/* }}} */

/* crypto stream options */
php_stream_ops  php_crypto_stream_ops = {
	php_crypto_stream_write, php_crypto_stream_read,
	php_crypto_stream_close, php_crypto_stream_flush,
	"crypto",
	php_crypto_stream_seek,
	NULL, /* cast */
	NULL, /* stat */
	NULL  /* set_option */
};

/* {{{ php_crypto_stream_init_cipher */
static int php_crypto_stream_init_cipher(php_crypto_stream_data *data,
		HashTable *cipher_options, const EVP_CIPHER *cipher, int enc)
{
	zval *pz_key, *pz_iv, *pz_tag, *pz_aad;
	BIO *cipher_bio;
	EVP_CIPHER_CTX *cipher_ctx;
	const php_crypto_cipher_mode *mode;
	unsigned char *aad;
	int aad_len;

	mode = php_crypto_get_cipher_mode(cipher);
	if (!mode) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(Cipher, MODE_NOT_FOUND));
		return FAILURE;
	}
	/* the stream data are processed in more updates */
	if (mode->auth_single_update) {
		php_crypto_error_ex(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_MODE_NOT_SUPPORTED), mode->name);
		return FAILURE;
	}
	if (mode->auth_enc) {
		data->auth_enc = 1;
	}

	pz_key = zend_hash_str_find(cipher_options, ZEND_STRL("key"));
	if (!pz_key) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_KEY_NOT_SUPPLIED));
		return FAILURE;
	}
	if (Z_TYPE_P(pz_key) != IS_STRING) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_KEY_TYPE_INVALID));
		return FAILURE;
	}

	pz_iv = zend_hash_str_find(cipher_options, ZEND_STRL("iv"));
	if (!pz_iv) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_IV_NOT_SUPPLIED));
		return FAILURE;
	}
	if (Z_TYPE_P(pz_iv) != IS_STRING) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_IV_TYPE_INVALID));
		return FAILURE;
	}

	pz_tag = zend_hash_str_find(cipher_options, ZEND_STRL("tag"));
	if (pz_tag && !mode->auth_enc) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_TAG_USELESS));
	} else if (pz_tag && enc) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_TAG_FORBIDDEN));
		return FAILURE;
	} else if (!pz_tag && mode->auth_enc && !enc) {
		/* the tag cannot be set later so the authentication would always fail */
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_TAG_NOT_SUPPLIED));
		return FAILURE;
	}
	if (pz_tag && mode->auth_enc) {
		if (Z_TYPE_P(pz_tag) != IS_STRING) {
			php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_TAG_TYPE_INVALID));
			return FAILURE;
		}
		if (php_crypto_cipher_check_tag_len(mode, Z_STRLEN_P(pz_tag)) == FAILURE) {
			return FAILURE;
		}
	}
	pz_aad = zend_hash_str_find(cipher_options, ZEND_STRL("aad"));
	if (pz_aad && !mode->auth_enc) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_AAD_USELESS));
	} else if (pz_aad && Z_TYPE_P(pz_aad) != IS_STRING) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_AAD_TYPE_INVALID));
		return FAILURE;
	}

	cipher_bio = BIO_new(BIO_f_cipher());
	if (!BIO_set_cipher(cipher_bio, cipher, NULL, NULL, enc)) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_INIT_FAILED));
		BIO_free(cipher_bio);
		return FAILURE;
	}
	BIO_push(cipher_bio, data->bio);
	data->bio = cipher_bio;

	BIO_get_cipher_ctx(cipher_bio, &cipher_ctx);

	/* check key length */
	if (Z_STRLEN_P(pz_key) != EVP_CIPHER_get_key_length(cipher) &&
			!EVP_CIPHER_CTX_set_key_length(cipher_ctx, Z_STRLEN_P(pz_key))) {
		php_crypto_error_ex(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_KEY_LENGTH_INVALID),
				EVP_CIPHER_get_key_length(cipher));
		return FAILURE;
	}
	/* check iv length */
	if (Z_STRLEN_P(pz_iv) != EVP_CIPHER_get_iv_length(cipher) &&
			php_crypto_cipher_set_iv_len(cipher_ctx, mode, Z_STRLEN_P(pz_iv)) == FAILURE) {
		php_crypto_error_ex(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_IV_LENGTH_INVALID),
				EVP_CIPHER_get_iv_length(cipher));
		return FAILURE;
	}

	/* initialize cipher with key and iv */
	if (!EVP_CipherInit_ex(cipher_ctx, NULL, NULL,
			(unsigned char *) Z_STRVAL_P(pz_key),
			(unsigned char *) Z_STRVAL_P(pz_iv), enc)) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_INIT_FAILED));
		return FAILURE;
	}

	if (!mode->auth_enc) {
		return SUCCESS;
	}

	/* authentication tag */
	if (pz_tag && php_crypto_cipher_set_tag(cipher_ctx, mode,
			(unsigned char *) Z_STRVAL_P(pz_tag),
			Z_STRLEN_P(pz_tag)) == FAILURE) {
		return FAILURE;
	}
	/* additional authentication data */
	if (pz_aad) {
		aad =  (unsigned char *) Z_STRVAL_P(pz_aad);
		aad_len = Z_STRLEN_P(pz_aad);
	} else {
		aad = NULL;
		aad_len = 0;
	}
	if (php_crypto_cipher_write_aad(cipher_ctx, aad, aad_len) == FAILURE) {
		return FAILURE;
	}

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_stream_set_cipher */
static int php_crypto_stream_set_cipher(php_crypto_stream_data *data,
		zval *pz_cipher)
{
	HashTable *cipher_options;
	zval *pz_action, *pz_alg, *pz_mode, *pz_key_size;
	EVP_CIPHER *cipher;
	int result, enc = 1;

	if (Z_TYPE_P(pz_cipher) != IS_ARRAY) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_CONTEXT_TYPE_INVALID));
		return FAILURE;
	}
	cipher_options = Z_ARRVAL_P(pz_cipher);

	pz_action = zend_hash_str_find(cipher_options, ZEND_STRL("action"));
	if (!pz_action) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_ACTION_NOT_SUPPLIED));
		return FAILURE;
	}
	if (Z_TYPE_P(pz_action) != IS_STRING ||
			!(strncmp(Z_STRVAL_P(pz_action), "encrypt", sizeof("encrypt") - 1) == 0 ||
			 (enc = strncmp(Z_STRVAL_P(pz_action),  "decrypt", sizeof("decrypt") - 1)) == 0)) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_ACTION_INVALID));
		return FAILURE;
	}

	pz_alg = zend_hash_str_find(cipher_options, ZEND_STRL("algorithm"));
	if (!pz_alg) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_ALGORITHM_NOT_SUPPLIED));
		return FAILURE;
	}
	if (Z_TYPE_P(pz_alg) != IS_STRING) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(CIPHER_ALGORITHM_TYPE_INVALID));
		return FAILURE;
	}
	pz_mode = zend_hash_str_find(cipher_options, ZEND_STRL("mode"));
	pz_key_size = zend_hash_str_find(cipher_options, ZEND_STRL("key_size"));
	cipher = php_crypto_get_cipher_algorithm_from_params(
			Z_STRVAL_P(pz_alg), Z_STRLEN_P(pz_alg), pz_mode, pz_key_size);
	if (!cipher) {
		return FAILURE;
	}

	result = php_crypto_stream_init_cipher(data, cipher_options, cipher, enc);
	/* the cipher context has got its own reference */
	EVP_CIPHER_free(cipher);

	return result;
}
/* }}} */

/* {{{ php_crypto_stream_set_filters */
static int php_crypto_stream_set_filters(php_crypto_stream_data *data, zval *pz_filters)
{
	zval *pz_filter, *pz_type;

	if (Z_TYPE_P(pz_filters) != IS_ARRAY) {
		php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(FILTERS_CONTEXT_TYPE_INVALID));
		return FAILURE;
	}
	ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(pz_filters), pz_filter) {
		if (Z_TYPE_P(pz_filter) != IS_ARRAY) {
			php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(FILTERS_ITEM_CONTEXT_TYPE_INVALID));
			return FAILURE;
		}
		pz_type = zend_hash_str_find(Z_ARRVAL_P(pz_filter), ZEND_STRL("type"));
		if (!pz_type) {
			php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(FILTER_TYPE_NOT_SUPPLIED));
			return FAILURE;
		}
		if (Z_TYPE_P(pz_type) != IS_STRING) {
			php_crypto_error(PHP_CRYPTO_STREAM_ERROR_ARGS(FILTER_TYPE_INVALID));
			return FAILURE;
		}
		/* call filter handler for supplied type */
		if (strncmp(Z_STRVAL_P(pz_type), "cipher", sizeof("cipher") - 1) == 0) {
			if (php_crypto_stream_set_cipher(data, pz_filter) == FAILURE) {
				return FAILURE;
			}
		} else {
			php_crypto_error_ex(PHP_CRYPTO_STREAM_ERROR_ARGS(FILTER_TYPE_UNKNOWN), Z_STRVAL_P(pz_type));
			return FAILURE;
		}
	} ZEND_HASH_FOREACH_END();

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_stream_opener */
static php_stream *php_crypto_stream_opener(php_stream_wrapper *wrapper,
		const char *path, const char *mode, int options,
		zend_string **opened_path, php_stream_context *context STREAMS_DC)
{
	char *realpath, *bio_mode;
	zval *pz_filter;
	php_stream *stream;
	php_crypto_stream_data *self;

	if (strncasecmp(PHP_CRYPTO_STREAM_FILE_SCHEME, path, PHP_CRYPTO_STREAM_FILE_SCHEME_SIZE) == 0) {
		path += PHP_CRYPTO_STREAM_FILE_SCHEME_SIZE;
	}

	if (((options & STREAM_DISABLE_OPEN_BASEDIR) == 0) && php_check_open_basedir(path)) {
		return NULL;
	}

	if (options & STREAM_ASSUME_REALPATH) {
		realpath = estrdup(path);
	} else if ((realpath = expand_filepath(path, NULL)) == NULL) {
		return NULL;
	}

	self = emalloc(sizeof(*self));
	php_crypto_clear_openssl_errors();
	/* the file is binary by default as in PHP (the default of the C library is text on Windows) */
	spprintf(&bio_mode, 0, "%s%s", mode, strpbrk(mode, "bt") ? "" : "b");
	self->bio = BIO_new_file(realpath, bio_mode);
	efree(bio_mode);
	if (self->bio == NULL) {
		unsigned long code = ERR_peek_error();
		const char *reason = php_crypto_openssl_error_reason(code);
#ifdef PHP_WIN32
		/* the code of the system error is the last Windows error which is not errno */
		char *win_reason = ERR_SYSTEM_ERROR(code) ?
				php_win32_error_to_msg((HRESULT) ERR_GET_REASON(code)) : NULL;

		if (win_reason && *win_reason) {
			reason = win_reason;
		}
#endif
		/* the reason is added to the error that is emitted by PHP if the stream is not opened */
#if PHP_VERSION_ID >= 80600
		php_stream_wrapper_log_warn(wrapper, context, options, OpenFailed, "%s", reason);
#else
		php_stream_wrapper_log_error(wrapper, options, "%s", reason);
#endif
#ifdef PHP_WIN32
		php_win32_error_msg_free(win_reason);
#endif
		php_crypto_clear_openssl_errors();
		goto opener_error_on_bio_init;
	}
	self->auth_enc = 0;
	self->cipher_failed = 0;

	/* the context is not set if the file is included */
	if (context && (pz_filter = php_stream_context_get_option(
			context, PHP_CRYPTO_STREAM_WRAPPER_NAME, "filters")) != NULL) {
		/* cipher errors have to be emitted as stream errors instead of exceptions */
		php_crypto_error_action initial_error_action = PHP_CRYPTO_G(error_action);
		int result;

		PHP_CRYPTO_G(error_action) = PHP_CRYPTO_STREAM_ERROR_ACTION;
		PHP_CRYPTO_G(stream_context) = context;
		result = php_crypto_stream_set_filters(self, pz_filter);
		PHP_CRYPTO_G(stream_context) = NULL;
		PHP_CRYPTO_G(error_action) = initial_error_action;
		if (result == FAILURE) {
			goto opener_error;
		}
	}

	stream = php_stream_alloc_rel(&php_crypto_stream_ops, self, 0, mode);
	if (stream) {
		if (opened_path) {
			*opened_path = zend_string_init(realpath, strlen(realpath), 0);
		}

		efree(realpath);
	}
	return stream;

opener_error:
	BIO_free_all(self->bio);
opener_error_on_bio_init:
	efree(self);
	efree(realpath);
	return NULL;
}
/* }}} */

/* crypto stream wrapper options */
static php_stream_wrapper_ops php_crypto_stream_wrapper_ops = {
	php_crypto_stream_opener,
	NULL,
	NULL,
	NULL,
	NULL,
	"crypto",
	NULL,
	NULL,
	NULL,
	NULL
};

/* crypto stream wrapper */
static php_stream_wrapper php_crypto_stream_wrapper = {
	&php_crypto_stream_wrapper_ops,
	NULL,
	0
};

/* {{{ php_crypto_stream_emit_error */
void php_crypto_stream_emit_error(const php_crypto_error_info *ei, const char *message)
{
#if PHP_VERSION_ID >= 80600
	zend_enum_StreamErrorCode code = strncmp(ei->name, "SEEK_", sizeof("SEEK_") - 1) == 0 ?
			PHP_STREAM_EC(SeekFailed) : PHP_STREAM_EC(FilterFailed);

	php_stream_wrapper_error(&php_crypto_stream_wrapper, PHP_CRYPTO_G(stream_context), NULL,
			REPORT_ERRORS, ei->level, ei->level != E_NOTICE, code, "%s", message);
#else
	php_error_docref(NULL, ei->level, "%s", message);
#endif
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_stream)
{
	php_register_url_stream_wrapper(PHP_CRYPTO_STREAM_FILE_WRAPPER_NAME,
			&php_crypto_stream_wrapper);

	return SUCCESS;
}
/* }}} */

/* {{{ PHP_MSHUTDOWN_FUNCTION */
PHP_MSHUTDOWN_FUNCTION(crypto_stream)
{
	php_unregister_url_stream_wrapper(PHP_CRYPTO_STREAM_FILE_WRAPPER_NAME);

	return SUCCESS;
}
/* }}} */
