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
#include "php_crypto_pkey.h"
#include "zend_exceptions.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/store.h>
#include <openssl/ui.h>

#if PHP_VERSION_ID < 80000
#include "crypto_pkey_legacy_arginfo.h"
#else
#include "crypto_pkey_arginfo.h"
#endif

PHP_CRYPTO_EXCEPTION_DEFINE(PKey)
PHP_CRYPTO_ERROR_INFO_BEGIN(PKey)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PKEY_ALGORITHM_NOT_FOUND,
	"Key algorithm '%s' not found"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	OPERATION_NOT_SUPPORTED,
	"The operation is not supported by the key algorithm '%s'"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_NOT_SUPPORTED,
	"Parameter '%s' is not supported (supported parameters: %s)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_TYPE_INVALID,
	"Parameter '%s' has an invalid type"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_VALUE_INVALID,
	"Parameter '%s' must not contain null bytes"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PARAM_GET_FAILED,
	"Getting of the parameter '%s' failed"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	FILE_NOT_ALLOWED,
	"The file is not within the paths allowed by open_basedir"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	LOAD_FAILED,
	"The %s cannot be loaded"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_NOT_FOUND,
	"No %s found in the supplied data"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DATA_LENGTH_HIGH,
	"The data length is too high"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PASSPHRASE_REQUIRED,
	"The passphrase is required"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PASSPHRASE_INVALID,
	"The passphrase has to be a string or a callback returning a string that is not longer than %d"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	KEY_DECRYPTION_FAILED,
	"The key decryption failed (wrong passphrase or invalid data)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	GENERATE_FAILED,
	"Generating failed for the key algorithm '%s' (missing or invalid parameters)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	IMPORT_FAILED,
	"The %s cannot be created from the supplied parameters"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PRIVATE_KEY_MISSING,
	"The private key is missing"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PUBLIC_KEY_MISSING,
	"The public key is missing"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	EXPORT_FAILED,
	"The %s cannot be exported"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ENCRYPTION_NOT_SUPPORTED,
	"The encryption is not supported for the structure '%s'"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	PEER_KEY_INVALID,
	"The peer public key is invalid or it does not match the algorithm and parameters of the private key"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DERIVE_FAILED,
	"Deriving of the shared secret failed (invalid parameters or peer public key)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ENCAPSULATE_FAILED,
	"Encapsulation of the shared secret failed (invalid parameters or public key)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DECAPSULATE_FAILED,
	"Decapsulation of the shared secret failed (invalid parameters or ciphertext)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DIGEST_NOT_SUPPORTED,
	"The digest '%s' does not exist or it is not supported by the key algorithm '%s'"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	SIGN_FAILED,
	"Signing failed (invalid parameters or data)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	VERIFY_FAILED,
	"The signature cannot be verified (invalid parameters)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	ENCRYPT_FAILED,
	"Encryption failed (invalid parameters or length of the data)"
)
PHP_CRYPTO_ERROR_INFO_ENTRY(
	DECRYPT_FAILED,
	"Decryption failed (invalid parameters, data or key)"
)
PHP_CRYPTO_ERROR_INFO_END()

/* class entries */
PHP_CRYPTO_API zend_class_entry *php_crypto_pkey_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_private_key_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_public_key_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_encapsulation_ce;
PHP_CRYPTO_API zend_class_entry *php_crypto_domain_parameters_ce;

/* object handler */
static zend_object_handlers php_crypto_pkey_object_handlers;

/* method for getting of the passphrase */
static UI_METHOD *php_crypto_pkey_ui_method;

/* Properties of the class */
typedef struct {
	zend_class_entry **ce;
	const char *name;
	/* selection of the key parts that the object contains */
	int selection;
	/* type of the object in the OpenSSL store */
	int store_type;
	/* default structure for export */
	const char *structure;
} php_crypto_pkey_kind;

static const php_crypto_pkey_kind php_crypto_pkey_kind_private = {
	&php_crypto_private_key_ce, "private key",
	EVP_PKEY_KEYPAIR, OSSL_STORE_INFO_PKEY, "PrivateKeyInfo"
};

static const php_crypto_pkey_kind php_crypto_pkey_kind_public = {
	&php_crypto_public_key_ce, "public key",
	EVP_PKEY_PUBLIC_KEY, OSSL_STORE_INFO_PUBKEY, "SubjectPublicKeyInfo"
};

static const php_crypto_pkey_kind php_crypto_pkey_kind_domain = {
	&php_crypto_domain_parameters_ce, "domain parameters",
	EVP_PKEY_KEY_PARAMETERS, OSSL_STORE_INFO_PARAMS, "type-specific"
};

#define PHP_CRYPTO_PKEY_STRUCTURE_ENCRYPTED "EncryptedPrivateKeyInfo"
#define PHP_CRYPTO_PKEY_DEFAULT_CIPHER "AES-256-CBC"

/* Options for export */
static const OSSL_PARAM php_crypto_pkey_export_options[] = {
	OSSL_PARAM_utf8_string("structure", NULL, 0),
	OSSL_PARAM_END
};

static const OSSL_PARAM php_crypto_pkey_export_private_options[] = {
	OSSL_PARAM_utf8_string("structure", NULL, 0),
	OSSL_PARAM_utf8_string("cipher", NULL, 0),
	OSSL_PARAM_END
};

/* {{{ php_crypto_pkey_object_free */
static void php_crypto_pkey_object_free(zend_object *object)
{
	EVP_PKEY_free(php_crypto_pkey_from_obj(object)->pkey);
	zend_object_std_dtor(object);
}
/* }}} */

/* {{{ php_crypto_pkey_object_create */
static zend_object *php_crypto_pkey_object_create(zend_class_entry *class_type)
{
	php_crypto_pkey_object *intern = zend_object_alloc(sizeof(*intern), class_type);

	zend_object_std_init(&intern->std, class_type);
	object_properties_init(&intern->std, class_type);
	intern->std.handlers = &php_crypto_pkey_object_handlers;

	return &intern->std;
}
/* }}} */

/* {{{ php_crypto_pkey_object_clone */
static zend_object *php_crypto_pkey_object_clone(php_crypto_handler_object *handler_object)
{
	zend_object *old_object = PHP_CRYPTO_HANDLER_OBJ(handler_object);
	zend_object *new_object = php_crypto_pkey_object_create(old_object->ce);
	EVP_PKEY *pkey = php_crypto_pkey_from_obj(old_object)->pkey;

	zend_objects_clone_members(new_object, old_object);

	/* the key is never changed so it can be shared */
	if (pkey && EVP_PKEY_up_ref(pkey)) {
		php_crypto_pkey_from_obj(new_object)->pkey = pkey;
	}

	return new_object;
}
/* }}} */

/* {{{ php_crypto_pkey_object_compare
	The objects have no properties so different keys would be equal if the standard handler was
	used. It is not called if it is the same object. */
static int php_crypto_pkey_object_compare(zval *object1, zval *object2)
{
	return 1;
}
/* }}} */

/* {{{ php_crypto_pkey_object_init */
static void php_crypto_pkey_object_init(
		zval *object, const php_crypto_pkey_kind *kind, EVP_PKEY *pkey)
{
	object_init_ex(object, *kind->ce);
	Z_CRYPTO_PKEY_P(object)->pkey = pkey;
	/* the functions can leave errors even if they succeed */
	php_crypto_clear_openssl_errors();
}
/* }}} */

/* {{{ php_crypto_pkey_get
	Returns key or throws error if it is an object of the user class that was created without
	constructor. */
static EVP_PKEY *php_crypto_pkey_get(zval *object)
{
	EVP_PKEY *pkey = Z_CRYPTO_PKEY_P(object)->pkey;

	if (!pkey) {
		zend_throw_error(NULL, "The key object is not initialized");
	}
	php_crypto_clear_openssl_errors();

	return pkey;
}
/* }}} */

/* {{{ php_crypto_pkey_get_kind */
static const php_crypto_pkey_kind *php_crypto_pkey_get_kind(zval *object)
{
	if (Z_OBJCE_P(object) == php_crypto_private_key_ce) {
		return &php_crypto_pkey_kind_private;
	}
	if (Z_OBJCE_P(object) == php_crypto_public_key_ce) {
		return &php_crypto_pkey_kind_public;
	}
	return &php_crypto_pkey_kind_domain;
}
/* }}} */

/* PASSPHRASE */

/* Passphrase structure */
typedef struct {
	/* string, callable or null */
	zval *source;
	/* passphrase that was returned by the callback */
	zend_string *value;
	bool requested;
} php_crypto_pkey_passphrase;

/* {{{ php_crypto_pkey_passphrase_callback
	OpenSSL can request the passphrase more times for a single key so the value is saved. */
static int php_crypto_pkey_passphrase_callback(char *buf, int size, int rwflag, void *arg)
{
	php_crypto_pkey_passphrase *passphrase = (php_crypto_pkey_passphrase *) arg;

	passphrase->requested = true;
	if (!passphrase->source || Z_TYPE_P(passphrase->source) == IS_NULL || EG(exception)) {
		return -1;
	}

	if (!passphrase->value) {
		if (Z_TYPE_P(passphrase->source) == IS_STRING) {
			passphrase->value = zend_string_copy(Z_STR_P(passphrase->source));
		} else {
			zval retval;

			ZVAL_UNDEF(&retval);
			call_user_function(NULL, NULL, passphrase->source, &retval, 0, NULL);
			if (EG(exception)) {
				zval_ptr_dtor(&retval);
				return -1;
			}
			if (Z_TYPE(retval) != IS_STRING) {
				zval_ptr_dtor(&retval);
				php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, PASSPHRASE_INVALID), size);
				return -1;
			}
			passphrase->value = Z_STR(retval);
		}
	}
	if (ZSTR_LEN(passphrase->value) > (size_t) size) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, PASSPHRASE_INVALID), size);
		return -1;
	}
	memcpy(buf, ZSTR_VAL(passphrase->value), ZSTR_LEN(passphrase->value));

	return (int) ZSTR_LEN(passphrase->value);
}
/* }}} */

/* MODULE FUNCTIONS */

/* {{{ php_crypto_pkey_class_init */
static void php_crypto_pkey_class_init(zend_class_entry *ce)
{
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(ce);
	ce->create_object = php_crypto_pkey_object_create;
}
/* }}} */

/* {{{ PHP_MINIT_FUNCTION */
PHP_MINIT_FUNCTION(crypto_pkey)
{
	/* PKey classes */
	php_crypto_pkey_ce = register_class_Crypto_PKey();
	php_crypto_pkey_class_init(php_crypto_pkey_ce);
	php_crypto_private_key_ce = register_class_Crypto_PrivateKey(php_crypto_pkey_ce);
	php_crypto_pkey_class_init(php_crypto_private_key_ce);
	php_crypto_public_key_ce = register_class_Crypto_PublicKey(php_crypto_pkey_ce);
	php_crypto_pkey_class_init(php_crypto_public_key_ce);
	php_crypto_encapsulation_ce = register_class_Crypto_Encapsulation();
	PHP_CRYPTO_CLASS_NOT_SERIALIZABLE(php_crypto_encapsulation_ce);
	php_crypto_domain_parameters_ce = register_class_Crypto_DomainParameters();
	php_crypto_pkey_class_init(php_crypto_domain_parameters_ce);

	memcpy(&php_crypto_pkey_object_handlers, zend_get_std_object_handlers(), sizeof(zend_object_handlers));
	php_crypto_pkey_object_handlers.offset = offsetof(php_crypto_pkey_object, std);
	php_crypto_pkey_object_handlers.free_obj = php_crypto_pkey_object_free;
	php_crypto_pkey_object_handlers.clone_obj = php_crypto_pkey_object_clone;
#if PHP_VERSION_ID < 80000
	php_crypto_pkey_object_handlers.compare_objects = php_crypto_pkey_object_compare;
#else
	php_crypto_pkey_object_handlers.compare = php_crypto_pkey_object_compare;
#endif

	/* PKeyException registration */
	PHP_CRYPTO_EXCEPTION_CE(PKey) = register_class_Crypto_PKeyException(PHP_CRYPTO_EXCEPTION_CE(Crypto));
	PHP_CRYPTO_ERROR_INFO_REGISTER(PKey);

	php_crypto_pkey_ui_method =
			UI_UTIL_wrap_read_pem_callback(php_crypto_pkey_passphrase_callback, 0);

	return php_crypto_pkey_ui_method ? SUCCESS : FAILURE;
}
/* }}} */

/* {{{ PHP_MSHUTDOWN_FUNCTION */
PHP_MSHUTDOWN_FUNCTION(crypto_pkey)
{
	UI_destroy_method(php_crypto_pkey_ui_method);
	php_crypto_pkey_ui_method = NULL;

	return SUCCESS;
}
/* }}} */

/* LOADING */

/* {{{ php_crypto_pkey_get_uri_path
	Returns path if the URI is a file or NULL if it is handled by other OpenSSL store loader. */
static const char *php_crypto_pkey_get_uri_path(const char *uri)
{
	const char *p = uri;
	zend_stat_t st;

	if (!isalpha((unsigned char) *p)) {
		return uri;
	}
	while (isalnum((unsigned char) *p) || *p == '+' || *p == '-' || *p == '.') {
		p++;
	}
	/* a single letter is a drive */
	if (*p != ':' || p - uri == 1) {
		return uri;
	}

	if (p - uri == sizeof("file") - 1 && !strncasecmp(uri, "file", sizeof("file") - 1)) {
		p++;
		if (!strncmp(p, "//", 2)) {
			p += 2;
			if (!strncasecmp(p, "localhost/", sizeof("localhost/") - 1)) {
				p += sizeof("localhost") - 1;
			}
		}
#ifdef PHP_WIN32
		/* the path with a drive starts with a slash */
		if (p[0] == '/' && isalpha((unsigned char) p[1]) && p[2] == ':') {
			p++;
		}
#endif
		return p;
	}

	/* OpenSSL uses an existing file with such name before trying any other loader so it has to
	 * be handled as a file to check open_basedir. It is not done for "://" but that is not
	 * recognized if the scheme is too long so it cannot be skipped here. The current directory
	 * of the process is used by OpenSSL and it can be different from the PHP one. */
	if (VCWD_STAT(uri, &st) == 0 || php_sys_stat(uri, &st) == 0) {
		return uri;
	}

	return NULL;
}
/* }}} */

/* {{{ php_crypto_pkey_copy_bio */
static int php_crypto_pkey_copy_bio(BIO *dst, BIO *src)
{
	char buf[4096];
	int len;

	while ((len = BIO_read(src, buf, sizeof(buf))) > 0) {
		if (BIO_write(dst, buf, len) != len) {
			len = -1;
			break;
		}
	}
	OPENSSL_cleanse(buf, sizeof(buf));

	return len == 0 ? SUCCESS : FAILURE;
}
/* }}} */

/* {{{ php_crypto_pkey_read_file
	Returns memory bio with the content of the file. The store cannot use the file directly because
	it never ends if the reading fails (e.g. if it is a directory). */
static BIO *php_crypto_pkey_read_file(const php_crypto_pkey_kind *kind, const char *path)
{
	char *realpath;
	BIO *file, *bio;

	if (php_check_open_basedir_ex(path, 0)) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, FILE_NOT_ALLOWED));
		return NULL;
	}

	realpath = expand_filepath(path, NULL);
	file = realpath ? BIO_new_file(realpath, "rb") : NULL;
	if (realpath) {
		efree(realpath);
	}

	bio = file ? BIO_new(BIO_s_mem()) : NULL;
	if (bio) {
		/* it is the end of the data and not a reason for retry */
		BIO_set_mem_eof_return(bio, 0);
	}
	if (!bio || php_crypto_pkey_copy_bio(bio, file) == FAILURE) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, LOAD_FAILED), kind->name);
		BIO_free(bio);
		bio = NULL;
	}
	BIO_free(file);

	return bio;
}
/* }}} */

/* {{{ php_crypto_pkey_store_get
	Returns the first object of the requested type. */
static EVP_PKEY *php_crypto_pkey_store_get(OSSL_STORE_CTX *ctx,
		const php_crypto_pkey_kind *kind, php_crypto_pkey_passphrase *passphrase, bool *undecrypted)
{
	EVP_PKEY *pkey = NULL;

	/* it is just a hint that does not have to be supported by the loader */
	ERR_set_mark();
	OSSL_STORE_expect(ctx, kind->store_type);
	ERR_pop_to_mark();

	/* The load fails for all objects that do not have the expected type so it is necessary to
	 * continue until the end. */
	while (!pkey && !EG(exception) && !OSSL_STORE_eof(ctx)) {
		OSSL_STORE_INFO *info = OSSL_STORE_load(ctx);

		if (!info) {
			unsigned long code = ERR_peek_last_error();

			/* it is also requested for other types but then the decoding is not supported */
			if (passphrase->requested && code && ERR_GET_REASON(code) != ERR_R_UNSUPPORTED) {
				*undecrypted = true;
			}
			continue;
		}
		if (OSSL_STORE_INFO_get_type(info) == kind->store_type) {
			switch (kind->store_type) {
				case OSSL_STORE_INFO_PKEY:
					pkey = OSSL_STORE_INFO_get1_PKEY(info);
					break;
				case OSSL_STORE_INFO_PUBKEY:
					pkey = OSSL_STORE_INFO_get1_PUBKEY(info);
					break;
				case OSSL_STORE_INFO_PARAMS:
					pkey = OSSL_STORE_INFO_get1_PARAMS(info);
					break;
			}
		}
		OSSL_STORE_INFO_free(info);
	}

	return pkey;
}
/* }}} */

/* {{{ php_crypto_pkey_load
	Loads key from bio or uri if the bio is NULL. */
static EVP_PKEY *php_crypto_pkey_load(const php_crypto_pkey_kind *kind,
		BIO *bio, const char *uri, zval *passphrase_source, const char *properties)
{
	php_crypto_pkey_passphrase passphrase = { passphrase_source, NULL, false };
	OSSL_STORE_CTX *ctx;
	EVP_PKEY *pkey = NULL;
	bool undecrypted = false;

	if (bio) {
		ctx = OSSL_STORE_attach(bio, "file", NULL, properties,
				php_crypto_pkey_ui_method, &passphrase, NULL, NULL, NULL);
	} else {
		ctx = OSSL_STORE_open_ex(uri, NULL, properties,
				php_crypto_pkey_ui_method, &passphrase, NULL, NULL, NULL);
	}
	if (!ctx) {
		if (!EG(exception)) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, LOAD_FAILED), kind->name);
		}
		goto done;
	}

	pkey = php_crypto_pkey_store_get(ctx, kind, &passphrase, &undecrypted);
	if (EG(exception)) {
		EVP_PKEY_free(pkey);
		pkey = NULL;
	} else if (!pkey) {
		if (!undecrypted || kind != &php_crypto_pkey_kind_private) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, KEY_NOT_FOUND), kind->name);
		} else if (!passphrase.value) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, PASSPHRASE_REQUIRED));
		} else {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, KEY_DECRYPTION_FAILED));
		}
	}
	OSSL_STORE_close(ctx);

done:
	if (passphrase.value) {
		zend_string_release(passphrase.value);
	}

	return pkey;
}
/* }}} */

/* {{{ php_crypto_pkey_fn_load
	Implementation of load and fromString for all classes. */
static void php_crypto_pkey_fn_load(
		INTERNAL_FUNCTION_PARAMETERS, const php_crypto_pkey_kind *kind, bool is_uri)
{
	char *data, *properties = NULL;
	size_t data_len, properties_len;
	zval *passphrase = NULL;
	int data_len_int;
	BIO *bio;
	EVP_PKEY *pkey;

	if (kind == &php_crypto_pkey_kind_private) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), is_uri ? "p|z!s!" : "s|z!s!",
				&data, &data_len, &passphrase, &properties, &properties_len) == FAILURE) {
			return;
		}
	} else if (zend_parse_parameters(ZEND_NUM_ARGS(), is_uri ? "p|s!" : "s|s!",
			&data, &data_len, &properties, &properties_len) == FAILURE) {
		return;
	}
	/* a string is always the passphrase even if it is a name of some function */
	if (passphrase && Z_TYPE_P(passphrase) != IS_STRING
			&& !zend_is_callable(passphrase, 0, NULL)) {
		php_crypto_clear_openssl_errors();
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, PASSPHRASE_INVALID), PEM_BUFSIZE);
		return;
	}
	php_crypto_clear_openssl_errors();

	if (is_uri) {
		const char *path = php_crypto_pkey_get_uri_path(data);

		bio = path ? php_crypto_pkey_read_file(kind, path) : NULL;
		if (path && !bio) {
			return;
		}
	} else {
		if (php_crypto_str_size_to_int(data_len, &data_len_int) == FAILURE) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, DATA_LENGTH_HIGH));
			return;
		}
		bio = BIO_new_mem_buf(data, data_len_int);
		if (!bio) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, LOAD_FAILED), kind->name);
			return;
		}
	}

	pkey = php_crypto_pkey_load(kind, bio, data, passphrase, properties);
	BIO_free(bio);
	if (pkey) {
		php_crypto_pkey_object_init(return_value, kind, pkey);
	}
}
/* }}} */

/* PARAMETERS */

/* {{{ php_crypto_pkey_todata
	Exports the selected part of the key. The return value is true if it is exported. */
static bool php_crypto_pkey_todata(EVP_PKEY *pkey, int selection, OSSL_PARAM **params)
{
	*params = NULL;
	if (EVP_PKEY_todata(pkey, selection, params) > 0) {
		return true;
	}

	/* OpenSSL 3.0.2 and older cannot export the other parameters of EC without the key so
	 * just the domain parameters are exported */
	*params = NULL;
	return selection == EVP_PKEY_KEY_PARAMETERS
			&& EVP_PKEY_todata(pkey, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS, params) > 0;
}
/* }}} */

/* {{{ php_crypto_pkey_settable
	Returns the list of the parameters that can be imported for the selection. */
static const OSSL_PARAM *php_crypto_pkey_settable(EVP_PKEY *pkey, int selection)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	/* the list is static so it can be used after freeing of the context */
	const OSSL_PARAM *settable = ctx ? EVP_PKEY_fromdata_settable(ctx, selection) : NULL;

	EVP_PKEY_CTX_free(ctx);

	return settable;
}
/* }}} */

/* {{{ php_crypto_pkey_export_params
	Returns exported parameters and sets settable to the list of those that can be imported. */
static OSSL_PARAM *php_crypto_pkey_export_params(
		EVP_PKEY *pkey, int selection, const OSSL_PARAM **settable)
{
	OSSL_PARAM *params = NULL;

	*settable = php_crypto_pkey_settable(pkey, selection);
	if (*settable) {
		php_crypto_pkey_todata(pkey, selection, &params);
	}

	return params;
}
/* }}} */

/* {{{ php_crypto_pkey_has_selection
	Checks whether the key contains data that are specific for the selection (e.g. the private
	part for key pair) because OpenSSL does not report if they are missing. */
static bool php_crypto_pkey_has_selection(EVP_PKEY *pkey, int selection)
{
	const OSSL_PARAM *settable, *base_settable = NULL, *param;
	OSSL_PARAM *params, *base_params = NULL;
	bool found = false;

	ERR_set_mark();
	params = php_crypto_pkey_export_params(pkey, selection, &settable);
	if (selection == EVP_PKEY_KEY_PARAMETERS) {
		/* nothing is settable if the parameters cannot be used without the key (RSA-PSS) */
		found = params && params->key != NULL;
	} else if (selection == EVP_PKEY_KEYPAIR) {
		EVP_PKEY_todata(pkey, EVP_PKEY_PUBLIC_KEY, &base_params);
	} else if (EVP_PKEY_todata(pkey, EVP_PKEY_KEY_PARAMETERS, &base_params) <= 0
			&& php_crypto_pkey_todata(pkey, EVP_PKEY_KEY_PARAMETERS, &base_params)) {
		/* only the domain parameters are exported (see php_crypto_pkey_todata) so the lists
		 * of the parameters that can be imported are used to skip the other parameters */
		base_settable = php_crypto_pkey_settable(pkey, EVP_PKEY_KEY_PARAMETERS);
	}
	if (selection != EVP_PKEY_KEY_PARAMETERS) {
		for (param = params; !found && param != NULL && param->key != NULL; param++) {
			found = !base_params || !OSSL_PARAM_locate_const(base_params, param->key);
			if (found && base_settable) {
				found = OSSL_PARAM_locate_const(settable, param->key)
						&& !OSSL_PARAM_locate_const(base_settable, param->key);
			}
		}
		if (!params && !base_params && selection == EVP_PKEY_KEYPAIR) {
			/* the provider does not have to allow export so it cannot be found out */
			found = true;
		}
	}
	ERR_pop_to_mark();
	OSSL_PARAM_free(params);
	OSSL_PARAM_free(base_params);

	return found;
}
/* }}} */

/* {{{ php_crypto_pkey_check_selection
	Emits error if the key does not contain the part that is required by its kind. */
static int php_crypto_pkey_check_selection(const php_crypto_pkey_kind *kind, EVP_PKEY *pkey)
{
	if (php_crypto_pkey_has_selection(pkey, kind->selection)) {
		return SUCCESS;
	}
	php_crypto_clear_openssl_errors();
	if (kind == &php_crypto_pkey_kind_private) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, PRIVATE_KEY_MISSING));
	} else if (kind == &php_crypto_pkey_kind_public) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, PUBLIC_KEY_MISSING));
	} else {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED),
				EVP_PKEY_get0_type_name(pkey));
	}

	return FAILURE;
}
/* }}} */

/* {{{ php_crypto_pkey_ctx_create */
static EVP_PKEY_CTX *php_crypto_pkey_ctx_create(const char *algorithm, const char *properties)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, properties);

	if (!ctx) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, PKEY_ALGORITHM_NOT_FOUND), algorithm);
	}

	return ctx;
}
/* }}} */

/* {{{ php_crypto_pkey_fn_from_params
	Implementation of fromParams for all classes. */
static void php_crypto_pkey_fn_from_params(
		INTERNAL_FUNCTION_PARAMETERS, const php_crypto_pkey_kind *kind)
{
	char *algorithm, *properties = NULL;
	size_t algorithm_len, properties_len;
	HashTable *values;
	const OSSL_PARAM *settable;
	OSSL_PARAM *params;
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey = NULL;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "sh|s!",
			&algorithm, &algorithm_len, &values, &properties, &properties_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	ctx = php_crypto_pkey_ctx_create(algorithm, properties);
	if (!ctx) {
		return;
	}

	/* getting of the settable parameters resets the context so it has to be initialized after it */
	settable = EVP_PKEY_fromdata_settable(ctx, kind->selection);
	if (!settable || EVP_PKEY_fromdata_init(ctx) <= 0) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED), algorithm);
		EVP_PKEY_CTX_free(ctx);
		return;
	}

	params = php_crypto_params_create(settable, NULL, values,
			PHP_CRYPTO_ERROR_INFO_NAME(PKey), PHP_CRYPTO_EXCEPTION_CE(PKey));
	if (params) {
		if (EVP_PKEY_fromdata(ctx, &pkey, kind->selection, params) <= 0) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, IMPORT_FAILED), kind->name);
		} else if (php_crypto_pkey_check_selection(kind, pkey) == FAILURE) {
			EVP_PKEY_free(pkey);
		} else {
			php_crypto_pkey_object_init(return_value, kind, pkey);
		}
		efree(params);
	}
	EVP_PKEY_CTX_free(ctx);
}
/* }}} */

/* {{{ php_crypto_pkey_extract
	Creates object that contains only part of the key (public key or domain parameters). */
static void php_crypto_pkey_extract(
		zval *return_value, const php_crypto_pkey_kind *kind, EVP_PKEY *pkey)
{
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *new_pkey = NULL;

	if (php_crypto_pkey_check_selection(kind, pkey) == FAILURE) {
		return;
	}

	ctx = EVP_PKEY_CTX_new_from_name(NULL, EVP_PKEY_get0_type_name(pkey), NULL);
	if (ctx && php_crypto_pkey_todata(pkey, kind->selection, &params)
			&& EVP_PKEY_fromdata_init(ctx) > 0
			&& EVP_PKEY_fromdata(ctx, &new_pkey, kind->selection, params) > 0) {
		php_crypto_pkey_object_init(return_value, kind, new_pkey);
	} else {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, EXPORT_FAILED), kind->name);
	}
	OSSL_PARAM_free(params);
	EVP_PKEY_CTX_free(ctx);
}
/* }}} */

/* {{{ php_crypto_pkey_fn_get_params
	Implementation of getParams that returns only parameters accepted by fromParams. */
static void php_crypto_pkey_fn_get_params(INTERNAL_FUNCTION_PARAMETERS)
{
	const php_crypto_pkey_kind *kind;
	const OSSL_PARAM *settable, *def;
	OSSL_PARAM *params, *param;
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	kind = php_crypto_pkey_get_kind(ZEND_THIS);
	params = php_crypto_pkey_export_params(pkey, kind->selection, &settable);
	if (!params) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, EXPORT_FAILED), kind->name);
		return;
	}

	array_init(return_value);
	for (param = params; param->key != NULL; param++) {
		zval value;

		def = OSSL_PARAM_locate_const(settable, param->key);
		if (def && php_crypto_param_get_value(def, param, &value) == SUCCESS) {
			add_assoc_zval(return_value, param->key, &value);
		}
	}
	OSSL_PARAM_free(params);
	php_crypto_clear_openssl_errors();
}
/* }}} */

/* {{{ php_crypto_pkey_get_exported_param
	Gets the same value as it is returned by getParams. It has to be used first because some of
	the parameters are not gettable or their size cannot be found out in all versions. */
static int php_crypto_pkey_get_exported_param(
		EVP_PKEY *pkey, int selection, const char *name, zval *value)
{
	const OSSL_PARAM *settable, *def, *param;
	OSSL_PARAM *params;
	int result = FAILURE;

	ERR_set_mark();
	params = php_crypto_pkey_export_params(pkey, selection, &settable);
	if (params && (def = OSSL_PARAM_locate_const(settable, name)) != NULL
			&& (param = OSSL_PARAM_locate_const(params, name)) != NULL) {
		result = php_crypto_param_get_value(def, param, value);
	}
	OSSL_PARAM_free(params);
	ERR_pop_to_mark();

	return result;
}
/* }}} */

/* {{{ php_crypto_pkey_get_param */
static int php_crypto_pkey_get_param(EVP_PKEY *pkey, const OSSL_PARAM *def, zval *value)
{
	OSSL_PARAM params[2];
	int64_t number;
	char *buf;
	size_t size;
	int rc;

	if ((def->data_type == OSSL_PARAM_INTEGER || def->data_type == OSSL_PARAM_UNSIGNED_INTEGER)
			&& def->data_size != 0) {
		params[0] = OSSL_PARAM_construct_int64(def->key, &number);
		params[1] = OSSL_PARAM_construct_end();
		if (EVP_PKEY_get_params(pkey, params) <= 0) {
			return FAILURE;
		}
		if (!OSSL_PARAM_modified(&params[0])) {
			ZVAL_NULL(value);
			return SUCCESS;
		}
		return php_crypto_param_get_value(def, &params[0], value);
	}

	/* get the size first */
	params[0] = *def;
	params[0].data = NULL;
	params[0].data_size = 0;
	params[0].return_size = OSSL_PARAM_UNMODIFIED;
	params[1] = OSSL_PARAM_construct_end();
	if (EVP_PKEY_get_params(pkey, params) <= 0) {
		return FAILURE;
	}
	if (!OSSL_PARAM_modified(&params[0])) {
		ZVAL_NULL(value);
		return SUCCESS;
	}

	size = params[0].return_size;
	/* the string is terminated if there is a space for it */
	buf = safe_emalloc(size, 1, 1);
	params[0].data = buf;
	params[0].data_size = def->data_type == OSSL_PARAM_UTF8_STRING ? size + 1 : size;
	params[0].return_size = OSSL_PARAM_UNMODIFIED;
	rc = EVP_PKEY_get_params(pkey, params) > 0 && OSSL_PARAM_modified(&params[0]);
	if (rc) {
		params[0].data_size = params[0].return_size;
		rc = php_crypto_param_get_value(def, &params[0], value) == SUCCESS;
	}
	OPENSSL_cleanse(buf, size);
	efree(buf);

	return rc ? SUCCESS : FAILURE;
}
/* }}} */

/* {{{ php_crypto_pkey_fn_get_param
	Implementation of getParam. */
static void php_crypto_pkey_fn_get_param(INTERNAL_FUNCTION_PARAMETERS)
{
	const OSSL_PARAM *gettable, *def;
	zval value;
	zend_string *name;
	EVP_PKEY *pkey;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "S", &name) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	if (strlen(ZSTR_VAL(name)) == ZSTR_LEN(name) && php_crypto_pkey_get_exported_param(pkey,
			php_crypto_pkey_get_kind(ZEND_THIS)->selection, ZSTR_VAL(name), &value) == SUCCESS) {
		RETURN_ZVAL(&value, 0, 0);
	}

	gettable = EVP_PKEY_gettable_params(pkey);
	def = gettable && strlen(ZSTR_VAL(name)) == ZSTR_LEN(name) ?
			OSSL_PARAM_locate_const(gettable, ZSTR_VAL(name)) : NULL;
	if (!def) {
		php_crypto_params_error_not_supported(gettable, NULL, ZSTR_VAL(name),
				PHP_CRYPTO_ERROR_INFO_NAME(PKey), PHP_CRYPTO_EXCEPTION_CE(PKey));
		return;
	}
	if (php_crypto_pkey_get_param(pkey, def, &value) == FAILURE) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, PARAM_GET_FAILED), ZSTR_VAL(name));
		return;
	}
	php_crypto_clear_openssl_errors();
	RETURN_ZVAL(&value, 0, 0);
}
/* }}} */

/* OPERATION CONTEXT */

/* {{{ php_crypto_pkey_ctx_set_params
	Sets parameters of the initialized operation. If OpenSSL does not accept the values, then
	the operation specific error, that can use the algorithm name, is emitted. */
static int php_crypto_pkey_ctx_set_params(
		EVP_PKEY_CTX *ctx, HashTable *values, const char *error_name, const char *algorithm)
{
	OSSL_PARAM *params;
	int rc;

	if (!values || zend_hash_num_elements(values) == 0) {
		return SUCCESS;
	}

	params = php_crypto_params_create(EVP_PKEY_CTX_settable_params(ctx), NULL, values,
			PHP_CRYPTO_ERROR_INFO_NAME(PKey), PHP_CRYPTO_EXCEPTION_CE(PKey));
	if (!params) {
		return FAILURE;
	}
	rc = EVP_PKEY_CTX_set_params(ctx, params);
	efree(params);
	if (rc <= 0) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_INFO_NAME(PKey), PHP_CRYPTO_EXCEPTION_CE(PKey),
				PHP_CRYPTO_ERROR_ACTION_GLOBAL, 0, error_name, algorithm);
		return FAILURE;
	}

	return SUCCESS;
}
/* }}} */

/* GENERATING */

/* {{{ php_crypto_pkey_ctx_generate */
static void php_crypto_pkey_ctx_generate(zval *return_value, EVP_PKEY_CTX *ctx,
		const php_crypto_pkey_kind *kind, const char *algorithm, HashTable *values)
{
	EVP_PKEY *pkey = NULL;
	int rc = kind == &php_crypto_pkey_kind_private ?
			EVP_PKEY_keygen_init(ctx) : EVP_PKEY_paramgen_init(ctx);

	if (rc <= 0) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED), algorithm);
		return;
	}

	if (php_crypto_pkey_ctx_set_params(ctx, values, "GENERATE_FAILED", algorithm) == FAILURE) {
		return;
	}

	if (EVP_PKEY_generate(ctx, &pkey) <= 0) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, GENERATE_FAILED), algorithm);
	} else if (kind == &php_crypto_pkey_kind_domain
			&& php_crypto_pkey_check_selection(kind, pkey) == FAILURE) {
		/* some algorithms without parameters can generate an empty object */
		EVP_PKEY_free(pkey);
	} else {
		php_crypto_pkey_object_init(return_value, kind, pkey);
	}
}
/* }}} */

/* {{{ php_crypto_pkey_fn_generate
	Implementation of generate for all classes. */
static void php_crypto_pkey_fn_generate(
		INTERNAL_FUNCTION_PARAMETERS, const php_crypto_pkey_kind *kind)
{
	char *algorithm, *properties = NULL;
	size_t algorithm_len, properties_len;
	HashTable *values = NULL;
	EVP_PKEY_CTX *ctx;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|hs!",
			&algorithm, &algorithm_len, &values, &properties, &properties_len) == FAILURE) {
		return;
	}
	php_crypto_clear_openssl_errors();

	ctx = php_crypto_pkey_ctx_create(algorithm, properties);
	if (ctx) {
		php_crypto_pkey_ctx_generate(return_value, ctx, kind, algorithm, values);
		EVP_PKEY_CTX_free(ctx);
	}
}
/* }}} */

/* EXPORT */

/* {{{ php_crypto_pkey_export_encrypted_check
	Checks that the data were encrypted because some structures ignore the cipher. */
static bool php_crypto_pkey_export_encrypted_check(
		bool pem, const char *structure, const unsigned char *data, size_t data_len)
{
	if (!OPENSSL_strcasecmp(structure, PHP_CRYPTO_PKEY_STRUCTURE_ENCRYPTED)) {
		return true;
	}

	return pem && zend_memnstr((const char *) data, "ENCRYPTED", sizeof("ENCRYPTED") - 1,
			(const char *) data + data_len) != NULL;
}
/* }}} */

/* {{{ php_crypto_pkey_fn_export
	Implementation of toPEM and toDER for all classes. */
static void php_crypto_pkey_fn_export(INTERNAL_FUNCTION_PARAMETERS, bool pem)
{
	const php_crypto_pkey_kind *kind = php_crypto_pkey_get_kind(ZEND_THIS);
	bool is_private = kind == &php_crypto_pkey_kind_private;
	const char *structure = kind->structure, *cipher = NULL;
	char *passphrase = NULL;
	size_t passphrase_len = 0, data_len = 0;
	unsigned char *data = NULL;
	HashTable *values = NULL;
	OSSL_PARAM *options = NULL;
	const OSSL_PARAM *option;
	OSSL_ENCODER_CTX *ctx = NULL;
	EVP_PKEY *pkey;

	if (is_private) {
		if (zend_parse_parameters(ZEND_NUM_ARGS(), "|s!h",
				&passphrase, &passphrase_len, &values) == FAILURE) {
			return;
		}
	} else if (zend_parse_parameters(ZEND_NUM_ARGS(),
			kind == &php_crypto_pkey_kind_public ? "|h" : "", &values) == FAILURE) {
		return;
	}
	if (!(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	if (values) {
		options = php_crypto_params_create(
				is_private ? php_crypto_pkey_export_private_options : php_crypto_pkey_export_options,
				NULL, values, PHP_CRYPTO_ERROR_INFO_NAME(PKey), PHP_CRYPTO_EXCEPTION_CE(PKey));
		if (!options) {
			return;
		}
		if ((option = OSSL_PARAM_locate_const(options, "structure")) != NULL) {
			structure = option->data;
		}
		if ((option = OSSL_PARAM_locate_const(options, "cipher")) != NULL) {
			cipher = option->data;
		}
	}

	if (passphrase) {
		if (!cipher) {
			cipher = PHP_CRYPTO_PKEY_DEFAULT_CIPHER;
		}
		if (!OPENSSL_strcasecmp(structure, kind->structure)) {
			structure = PHP_CRYPTO_PKEY_STRUCTURE_ENCRYPTED;
		}
	} else if (cipher || (is_private
			&& !OPENSSL_strcasecmp(structure, PHP_CRYPTO_PKEY_STRUCTURE_ENCRYPTED))) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, PASSPHRASE_REQUIRED));
		goto done;
	}

	ctx = OSSL_ENCODER_CTX_new_for_pkey(
			pkey, kind->selection, pem ? "PEM" : "DER", structure, NULL);
	if (!ctx || OSSL_ENCODER_CTX_get_num_encoders(ctx) == 0
			|| (passphrase && (!OSSL_ENCODER_CTX_set_cipher(ctx, cipher, NULL)
				|| !OSSL_ENCODER_CTX_set_passphrase(
						ctx, (const unsigned char *) passphrase, passphrase_len)))
			|| !OSSL_ENCODER_to_data(ctx, &data, &data_len)) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, EXPORT_FAILED), kind->name);
		goto done;
	}
	php_crypto_clear_openssl_errors();

	if (passphrase && !php_crypto_pkey_export_encrypted_check(pem, structure, data, data_len)) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, ENCRYPTION_NOT_SUPPORTED), structure);
		goto done;
	}
	RETVAL_STRINGL((char *) data, data_len);

done:
	OPENSSL_clear_free(data, data_len);
	OSSL_ENCODER_CTX_free(ctx);
	if (options) {
		efree(options);
	}
}
/* }}} */

/* OPERATIONS */

/* {{{ php_crypto_pkey_ctx_derive
	Derives secret from the initialized context with the private key. */
static zend_string *php_crypto_pkey_ctx_derive(EVP_PKEY_CTX *ctx)
{
	zend_string *secret = NULL;
	size_t max_len = 0, len;

	if (EVP_PKEY_derive(ctx, NULL, &max_len) > 0 && max_len > 0 && max_len <= INT_MAX) {
		len = max_len;
		secret = zend_string_alloc(max_len, 0);
		/* the length is zero if a KDF is used without setting of the output length */
		if (EVP_PKEY_derive(ctx, (unsigned char *) ZSTR_VAL(secret), &len) > 0 && len > 0) {
			/* it can be shorter (e.g. DH without padding) */
			secret = zend_string_truncate(secret, len, 0);
			ZSTR_VAL(secret)[len] = '\0';
		} else {
			zend_string_release(secret);
			secret = NULL;
		}
	}
	if (!secret) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, DERIVE_FAILED));
	}

	return secret;
}
/* }}} */

/* {{{ php_crypto_pkey_ctx_set_kem_operation
	The operation has no default before OpenSSL 3.5 so set the same one that is used there. It is
	called before setting of the user parameters so it can be changed by them. */
static void php_crypto_pkey_ctx_set_kem_operation(EVP_PKEY_CTX *ctx, EVP_PKEY *pkey)
{
	const char *operation;

	if (OpenSSL_version_num() >= 0x30500000L) {
		return;
	}

	if (EVP_PKEY_is_a(pkey, "RSA")) {
		operation = OSSL_KEM_PARAM_OPERATION_RSASVE;
	} else if (EVP_PKEY_is_a(pkey, "EC") || EVP_PKEY_is_a(pkey, "X25519")
			|| EVP_PKEY_is_a(pkey, "X448")) {
		operation = "DHKEM";
	} else {
		return;
	}
	/* if it fails, then the operation is not set and the following call fails too */
	EVP_PKEY_CTX_set_kem_op(ctx, operation);
}
/* }}} */

/* {{{ php_crypto_pkey_ctx_create_kem
	Creates context that is initialized for encapsulation or decapsulation. */
static EVP_PKEY_CTX *php_crypto_pkey_ctx_create_kem(EVP_PKEY *pkey, HashTable *values,
		int (*init)(EVP_PKEY_CTX *, const OSSL_PARAM *), const char *error_name)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	int rc = ctx ? init(ctx, NULL) : -2;

	if (rc <= 0) {
		/* the private key can be without public key that is needed also for decapsulation */
		if (rc == -2
				|| php_crypto_pkey_check_selection(&php_crypto_pkey_kind_public, pkey) == SUCCESS) {
			php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED),
					EVP_PKEY_get0_type_name(pkey));
		}
	} else {
		php_crypto_pkey_ctx_set_kem_operation(ctx, pkey);
		if (php_crypto_pkey_ctx_set_params(ctx, values, error_name, NULL) == SUCCESS) {
			return ctx;
		}
	}
	EVP_PKEY_CTX_free(ctx);

	return NULL;
}
/* }}} */

/* {{{ php_crypto_pkey_ctx_encapsulate */
static int php_crypto_pkey_ctx_encapsulate(
		EVP_PKEY_CTX *ctx, zend_string **ciphertext, zend_string **secret)
{
	size_t ciphertext_len = 0, secret_len = 0, max_ciphertext_len, max_secret_len;

	if (EVP_PKEY_encapsulate(ctx, NULL, &ciphertext_len, NULL, &secret_len) <= 0
			|| ciphertext_len == 0 || ciphertext_len > INT_MAX
			|| secret_len == 0 || secret_len > INT_MAX) {
		return FAILURE;
	}

	max_ciphertext_len = ciphertext_len;
	max_secret_len = secret_len;
	*ciphertext = zend_string_alloc(max_ciphertext_len, 0);
	*secret = zend_string_alloc(max_secret_len, 0);
	if (EVP_PKEY_encapsulate(ctx, (unsigned char *) ZSTR_VAL(*ciphertext), &ciphertext_len,
				(unsigned char *) ZSTR_VAL(*secret), &secret_len) <= 0
			|| ciphertext_len == 0 || ciphertext_len > max_ciphertext_len
			|| secret_len == 0 || secret_len > max_secret_len) {
		zend_string_release(*ciphertext);
		zend_string_release(*secret);
		return FAILURE;
	}
	*ciphertext = zend_string_truncate(*ciphertext, ciphertext_len, 0);
	ZSTR_VAL(*ciphertext)[ciphertext_len] = '\0';
	*secret = zend_string_truncate(*secret, secret_len, 0);
	ZSTR_VAL(*secret)[secret_len] = '\0';

	return SUCCESS;
}
/* }}} */

/* {{{ php_crypto_pkey_ctx_decapsulate */
static zend_string *php_crypto_pkey_ctx_decapsulate(
		EVP_PKEY_CTX *ctx, const unsigned char *ciphertext, size_t ciphertext_len)
{
	zend_string *secret;
	size_t max_len = 0, len;

	if (EVP_PKEY_decapsulate(ctx, NULL, &max_len, ciphertext, ciphertext_len) <= 0
			|| max_len == 0 || max_len > INT_MAX) {
		return NULL;
	}

	len = max_len;
	secret = zend_string_alloc(max_len, 0);
	if (EVP_PKEY_decapsulate(ctx, (unsigned char *) ZSTR_VAL(secret), &len,
			ciphertext, ciphertext_len) <= 0 || len == 0 || len > max_len) {
		zend_string_release(secret);
		return NULL;
	}
	secret = zend_string_truncate(secret, len, 0);
	ZSTR_VAL(secret)[len] = '\0';

	return secret;
}
/* }}} */

/* {{{ php_crypto_pkey_ctx_crypt
	Encrypts or decrypts data using the initialized context. */
static zend_string *php_crypto_pkey_ctx_crypt(
		EVP_PKEY_CTX *ctx, const unsigned char *data, size_t data_len, bool encrypt)
{
	int (*crypt)(EVP_PKEY_CTX *, unsigned char *, size_t *, const unsigned char *, size_t) =
			encrypt ? EVP_PKEY_encrypt : EVP_PKEY_decrypt;
	zend_string *result;
	size_t max_len = 0, len;

	if (crypt(ctx, NULL, &max_len, data, data_len) <= 0 || max_len > INT_MAX) {
		return NULL;
	}

	len = max_len;
	result = zend_string_alloc(max_len, 0);
	/* the decrypted data can be empty */
	if (crypt(ctx, (unsigned char *) ZSTR_VAL(result), &len, data, data_len) <= 0
			|| (encrypt && len == 0) || len > max_len) {
		zend_string_release(result);
		return NULL;
	}
	result = zend_string_truncate(result, len, 0);
	ZSTR_VAL(result)[len] = '\0';

	return result;
}
/* }}} */

/* {{{ php_crypto_pkey_fn_crypt
	Implementation of encrypt and decrypt. */
static void php_crypto_pkey_fn_crypt(INTERNAL_FUNCTION_PARAMETERS, bool encrypt)
{
	char *data;
	size_t data_len;
	HashTable *values = NULL;
	EVP_PKEY *pkey;
	EVP_PKEY_CTX *ctx;
	zend_string *result;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|h", &data, &data_len, &values) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	/* OpenSSL converts the length to int without any check */
	if (data_len > INT_MAX) {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, DATA_LENGTH_HIGH));
		return;
	}

	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (!ctx || (encrypt ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx)) <= 0) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED),
				EVP_PKEY_get0_type_name(pkey));
	} else if (php_crypto_pkey_ctx_set_params(
			ctx, values, encrypt ? "ENCRYPT_FAILED" : "DECRYPT_FAILED", NULL) == SUCCESS) {
		result = php_crypto_pkey_ctx_crypt(ctx, (const unsigned char *) data, data_len, encrypt);
		if (result) {
			php_crypto_clear_openssl_errors();
			RETVAL_NEW_STR(result);
		} else if (encrypt) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, ENCRYPT_FAILED));
		} else {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, DECRYPT_FAILED));
		}
	}
	EVP_PKEY_CTX_free(ctx);
}
/* }}} */

/* {{{ php_crypto_pkey_signature_init
	Initializes context for signing or verifying. */
static int php_crypto_pkey_signature_init(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pkey_ctx,
		EVP_PKEY *pkey, const char *digest, bool verify)
{
	return verify ?
			EVP_DigestVerifyInit_ex(ctx, pkey_ctx, digest, NULL, NULL, pkey, NULL) :
			EVP_DigestSignInit_ex(ctx, pkey_ctx, digest, NULL, NULL, pkey, NULL);
}
/* }}} */

/* {{{ php_crypto_pkey_signature_error
	Emits error for failed initialization. OpenSSL does not differentiate between not supported
	key and digest so find out whether it works without digest. */
static void php_crypto_pkey_signature_error(EVP_PKEY *pkey, const char *digest, bool verify)
{
	bool supported = false;

	if (digest) {
		EVP_MD_CTX *ctx = EVP_MD_CTX_new();
		EVP_PKEY_CTX *pkey_ctx = NULL;

		ERR_set_mark();
		supported = ctx && php_crypto_pkey_signature_init(ctx, &pkey_ctx, pkey, NULL, verify) > 0;
		ERR_pop_to_mark();
		EVP_MD_CTX_free(ctx);
	}

	if (supported) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, DIGEST_NOT_SUPPORTED),
				digest, EVP_PKEY_get0_type_name(pkey));
	} else {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED),
				EVP_PKEY_get0_type_name(pkey));
	}
}
/* }}} */

/* {{{ php_crypto_pkey_signature_ctx_create
	Creates context that is initialized for signing or verifying. */
static EVP_MD_CTX *php_crypto_pkey_signature_ctx_create(
		EVP_PKEY *pkey, const char *digest, size_t digest_len, HashTable *values, bool verify)
{
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	/* it is owned by the digest context */
	EVP_PKEY_CTX *pkey_ctx = NULL;

	/* the empty name means no digest for some keys since OpenSSL 4.0 so it is never allowed */
	if (!ctx || (digest && (digest_len == 0 || strlen(digest) != digest_len))
			|| php_crypto_pkey_signature_init(ctx, &pkey_ctx, pkey, digest, verify) <= 0) {
		php_crypto_pkey_signature_error(pkey, digest, verify);
	} else if (php_crypto_pkey_ctx_set_params(
			pkey_ctx, values, verify ? "VERIFY_FAILED" : "SIGN_FAILED", NULL) == SUCCESS) {
		return ctx;
	}
	EVP_MD_CTX_free(ctx);

	return NULL;
}
/* }}} */

/* {{{ php_crypto_pkey_signature_ctx_sign */
static zend_string *php_crypto_pkey_signature_ctx_sign(
		EVP_MD_CTX *ctx, const unsigned char *data, size_t data_len)
{
	zend_string *signature;
	size_t max_len = 0, len;

	if (EVP_DigestSign(ctx, NULL, &max_len, data, data_len) <= 0
			|| max_len == 0 || max_len > INT_MAX) {
		return NULL;
	}

	len = max_len;
	signature = zend_string_alloc(max_len, 0);
	if (EVP_DigestSign(ctx, (unsigned char *) ZSTR_VAL(signature), &len, data, data_len) <= 0
			|| len == 0 || len > max_len) {
		zend_string_release(signature);
		return NULL;
	}
	/* it can be shorter (e.g. EC) */
	signature = zend_string_truncate(signature, len, 0);
	ZSTR_VAL(signature)[len] = '\0';

	return signature;
}
/* }}} */

/* OTHER SHARED METHODS */

/* {{{ php_crypto_pkey_fn_get_algorithm_name */
static void php_crypto_pkey_fn_get_algorithm_name(INTERNAL_FUNCTION_PARAMETERS)
{
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	RETURN_STRING(EVP_PKEY_get0_type_name(pkey));
}
/* }}} */

/* {{{ php_crypto_pkey_fn_check */
static void php_crypto_pkey_fn_check(INTERNAL_FUNCTION_PARAMETERS)
{
	const php_crypto_pkey_kind *kind = php_crypto_pkey_get_kind(ZEND_THIS);
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey;
	int rc = 0;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (ctx) {
		if (kind == &php_crypto_pkey_kind_private) {
			rc = EVP_PKEY_check(ctx);
		} else if (kind == &php_crypto_pkey_kind_public) {
			rc = EVP_PKEY_public_check(ctx);
		} else {
			rc = EVP_PKEY_param_check(ctx);
		}
		EVP_PKEY_CTX_free(ctx);
	}
	if (rc == -2) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED),
				EVP_PKEY_get0_type_name(pkey));
		return;
	}
	php_crypto_clear_openssl_errors();

	RETURN_BOOL(rc > 0);
}
/* }}} */

/* {{{ php_crypto_pkey_fn_equals */
static void php_crypto_pkey_fn_equals(INTERNAL_FUNCTION_PARAMETERS, zend_class_entry *ce)
{
	zval *object;
	EVP_PKEY *pkey, *other_pkey;
	int rc;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "O", &object, ce) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))
			|| !(other_pkey = php_crypto_pkey_get(object))) {
		return;
	}

	rc = ce == php_crypto_domain_parameters_ce ?
			EVP_PKEY_parameters_eq(pkey, other_pkey) : EVP_PKEY_eq(pkey, other_pkey);
	php_crypto_clear_openssl_errors();

	/* it is negative if the keys have different types */
	RETURN_BOOL(rc == 1);
}
/* }}} */

/* PKEY METHODS */

/* {{{ php_crypto_pkey_add_names */
static void php_crypto_pkey_add_names(EVP_KEYMGMT *keymgmt, void *arg)
{
	if (((php_crypto_names *) arg)->aliases) {
		EVP_KEYMGMT_names_do_all(keymgmt, php_crypto_names_add, arg);
	} else {
		php_crypto_names_add(EVP_KEYMGMT_get0_name(keymgmt), arg);
	}
}
/* }}} */

/* {{{ php_crypto_pkey_do_all_provided */
static void php_crypto_pkey_do_all_provided(php_crypto_names *names)
{
	EVP_KEYMGMT_do_all_provided(NULL, php_crypto_pkey_add_names, names);
}
/* }}} */

/* {{{ proto static array Crypto\PKey::getAlgorithms(bool $aliases = false,
			string $prefix = null)
	Returns key algorithms */
PHP_METHOD(Crypto_PKey, getAlgorithms)
{
	php_crypto_fn_get_provided_names(INTERNAL_FUNCTION_PARAM_PASSTHRU,
			php_crypto_pkey_do_all_provided);
}
/* }}} */

/* {{{ proto static bool Crypto\PKey::hasAlgorithm(string $algorithm)
	Finds out whether algorithm exists */
PHP_METHOD(Crypto_PKey, hasAlgorithm)
{
	char *algorithm;
	size_t algorithm_len;
	EVP_KEYMGMT *keymgmt;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s",
			&algorithm, &algorithm_len) == FAILURE) {
		return;
	}

	ERR_set_mark();
	keymgmt = EVP_KEYMGMT_fetch(NULL, algorithm, NULL);
	ERR_pop_to_mark();

	RETVAL_BOOL(keymgmt != NULL);
	EVP_KEYMGMT_free(keymgmt);
}
/* }}} */

/* {{{ proto private Crypto\PKey::__construct()
	The objects are created only by static methods */
PHP_METHOD(Crypto_PKey, __construct)
{
}
/* }}} */

/* {{{ proto string Crypto\PKey::getAlgorithmName()
	Returns name of the key algorithm */
PHP_METHOD(Crypto_PKey, getAlgorithmName)
{
	php_crypto_pkey_fn_get_algorithm_name(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto string Crypto\PKey::getProviderName()
	Returns name of the OpenSSL provider that holds the key */
PHP_METHOD(Crypto_PKey, getProviderName)
{
	const OSSL_PROVIDER *provider;
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	provider = EVP_PKEY_get0_provider(pkey);
	RETURN_STRING(provider ? OSSL_PROVIDER_get0_name(provider) : "");
}
/* }}} */

/* {{{ proto int Crypto\PKey::getBits()
	Returns size of the key in bits */
PHP_METHOD(Crypto_PKey, getBits)
{
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	RETURN_LONG(EVP_PKEY_get_bits(pkey));
}
/* }}} */

/* {{{ proto int Crypto\PKey::getSecurityBits()
	Returns security strength of the key in bits */
PHP_METHOD(Crypto_PKey, getSecurityBits)
{
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	RETURN_LONG(EVP_PKEY_get_security_bits(pkey));
}
/* }}} */

/* {{{ proto mixed Crypto\PKey::getParam(string $name)
	Returns value of the key parameter or null if the key does not contain it */
PHP_METHOD(Crypto_PKey, getParam)
{
	php_crypto_pkey_fn_get_param(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto array Crypto\PKey::getParams()
	Returns all parameters that are necessary for creating of the key */
PHP_METHOD(Crypto_PKey, getParams)
{
	php_crypto_pkey_fn_get_params(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto bool Crypto\PKey::check()
	Checks whether the key is valid */
PHP_METHOD(Crypto_PKey, check)
{
	php_crypto_pkey_fn_check(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto bool Crypto\PKey::equals(PKey $key)
	Checks whether the public parts of the keys are equal */
PHP_METHOD(Crypto_PKey, equals)
{
	php_crypto_pkey_fn_equals(INTERNAL_FUNCTION_PARAM_PASSTHRU, php_crypto_pkey_ce);
}
/* }}} */

/* {{{ proto DomainParameters Crypto\PKey::getDomainParameters()
	Returns domain parameters of the key */
PHP_METHOD(Crypto_PKey, getDomainParameters)
{
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	php_crypto_pkey_extract(return_value, &php_crypto_pkey_kind_domain, pkey);
}
/* }}} */

/* PRIVATE KEY METHODS */

/* {{{ proto static PrivateKey Crypto\PrivateKey::load(string $uri, mixed $passphrase = null,
			string $properties = null)
	Loads private key from the file or other location supported by OpenSSL store */
PHP_METHOD(Crypto_PrivateKey, load)
{
	php_crypto_pkey_fn_load(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_private, true);
}
/* }}} */

/* {{{ proto static PrivateKey Crypto\PrivateKey::fromString(string $data, mixed $passphrase = null,
			string $properties = null)
	Creates private key from the string in PEM, DER or PKCS#12 format */
PHP_METHOD(Crypto_PrivateKey, fromString)
{
	php_crypto_pkey_fn_load(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_private, false);
}
/* }}} */

/* {{{ proto static PrivateKey Crypto\PrivateKey::fromParams(string $algorithm, array $params,
			string $properties = null)
	Creates private key from the parameters */
PHP_METHOD(Crypto_PrivateKey, fromParams)
{
	php_crypto_pkey_fn_from_params(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_private);
}
/* }}} */

/* {{{ proto static PrivateKey Crypto\PrivateKey::generate(string $algorithm, array $params = [],
			string $properties = null)
	Generates private key */
PHP_METHOD(Crypto_PrivateKey, generate)
{
	php_crypto_pkey_fn_generate(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_private);
}
/* }}} */

/* {{{ proto PublicKey Crypto\PrivateKey::getPublicKey()
	Returns public key */
PHP_METHOD(Crypto_PrivateKey, getPublicKey)
{
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	php_crypto_pkey_extract(return_value, &php_crypto_pkey_kind_public, pkey);
}
/* }}} */

/* {{{ proto string Crypto\PrivateKey::derive(PublicKey $peer, array $params = [])
	Derives shared secret from the private key and public key of the other side */
PHP_METHOD(Crypto_PrivateKey, derive)
{
	zval *peer;
	HashTable *values = NULL;
	EVP_PKEY *pkey, *peer_pkey;
	EVP_PKEY_CTX *ctx;
	zend_string *secret;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "O|h",
			&peer, php_crypto_public_key_ce, &values) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))
			|| !(peer_pkey = php_crypto_pkey_get(peer))) {
		return;
	}

	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (!ctx || EVP_PKEY_derive_init(ctx) <= 0) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, OPERATION_NOT_SUPPORTED),
				EVP_PKEY_get0_type_name(pkey));
	} else if (php_crypto_pkey_ctx_set_params(
			ctx, values, "DERIVE_FAILED", NULL) == SUCCESS) {
		/* the type has to be checked here because OpenSSL requires that the types are the same */
		if (!EVP_PKEY_is_a(peer_pkey, EVP_PKEY_get0_type_name(pkey))
				|| EVP_PKEY_derive_set_peer(ctx, peer_pkey) <= 0) {
			php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, PEER_KEY_INVALID));
		} else if ((secret = php_crypto_pkey_ctx_derive(ctx)) != NULL) {
			php_crypto_clear_openssl_errors();
			RETVAL_NEW_STR(secret);
		}
	}
	EVP_PKEY_CTX_free(ctx);
}
/* }}} */

/* {{{ proto string Crypto\PrivateKey::decapsulate(string $ciphertext, array $params = [])
	Returns shared secret that was encapsulated using the public key */
PHP_METHOD(Crypto_PrivateKey, decapsulate)
{
	char *ciphertext;
	size_t ciphertext_len;
	HashTable *values = NULL;
	EVP_PKEY *pkey;
	EVP_PKEY_CTX *ctx;
	zend_string *secret;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|h",
			&ciphertext, &ciphertext_len, &values) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	ctx = php_crypto_pkey_ctx_create_kem(
			pkey, values, EVP_PKEY_decapsulate_init, "DECAPSULATE_FAILED");
	if (!ctx) {
		return;
	}

	secret = php_crypto_pkey_ctx_decapsulate(
			ctx, (const unsigned char *) ciphertext, ciphertext_len);
	if (secret) {
		php_crypto_clear_openssl_errors();
		RETVAL_NEW_STR(secret);
	} else {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, DECAPSULATE_FAILED));
	}
	EVP_PKEY_CTX_free(ctx);
}
/* }}} */

/* {{{ proto string Crypto\PrivateKey::decrypt(string $data, array $params = [])
	Decrypts data that were encrypted using the public key */
PHP_METHOD(Crypto_PrivateKey, decrypt)
{
	php_crypto_pkey_fn_crypt(INTERNAL_FUNCTION_PARAM_PASSTHRU, false);
}
/* }}} */

/* {{{ proto string Crypto\PrivateKey::sign(string $data, string $digest = null,
			array $params = [])
	Returns signature of the data */
PHP_METHOD(Crypto_PrivateKey, sign)
{
	char *data, *digest = NULL;
	size_t data_len, digest_len = 0;
	HashTable *values = NULL;
	EVP_PKEY *pkey;
	EVP_MD_CTX *ctx;
	zend_string *signature;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "s|s!h",
			&data, &data_len, &digest, &digest_len, &values) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	ctx = php_crypto_pkey_signature_ctx_create(pkey, digest, digest_len, values, false);
	if (!ctx) {
		return;
	}

	signature = php_crypto_pkey_signature_ctx_sign(ctx, (const unsigned char *) data, data_len);
	if (signature) {
		php_crypto_clear_openssl_errors();
		RETVAL_NEW_STR(signature);
	} else {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, SIGN_FAILED));
	}
	EVP_MD_CTX_free(ctx);
}
/* }}} */

/* {{{ proto string Crypto\PrivateKey::toPEM(string $passphrase = null, array $options = [])
	Returns private key in PEM format */
PHP_METHOD(Crypto_PrivateKey, toPEM)
{
	php_crypto_pkey_fn_export(INTERNAL_FUNCTION_PARAM_PASSTHRU, true);
}
/* }}} */

/* {{{ proto string Crypto\PrivateKey::toDER(string $passphrase = null, array $options = [])
	Returns private key in DER format */
PHP_METHOD(Crypto_PrivateKey, toDER)
{
	php_crypto_pkey_fn_export(INTERNAL_FUNCTION_PARAM_PASSTHRU, false);
}
/* }}} */

/* PUBLIC KEY METHODS */

/* {{{ proto static PublicKey Crypto\PublicKey::load(string $uri, string $properties = null)
	Loads public key from the file or other location supported by OpenSSL store */
PHP_METHOD(Crypto_PublicKey, load)
{
	php_crypto_pkey_fn_load(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_public, true);
}
/* }}} */

/* {{{ proto static PublicKey Crypto\PublicKey::fromString(string $data, string $properties = null)
	Creates public key from the string in PEM or DER format */
PHP_METHOD(Crypto_PublicKey, fromString)
{
	php_crypto_pkey_fn_load(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_public, false);
}
/* }}} */

/* {{{ proto static PublicKey Crypto\PublicKey::fromParams(string $algorithm, array $params,
			string $properties = null)
	Creates public key from the parameters */
PHP_METHOD(Crypto_PublicKey, fromParams)
{
	php_crypto_pkey_fn_from_params(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_public);
}
/* }}} */

/* {{{ proto Encapsulation Crypto\PublicKey::encapsulate(array $params = [])
	Creates shared secret and encapsulates it for the owner of the private key */
PHP_METHOD(Crypto_PublicKey, encapsulate)
{
	HashTable *values = NULL;
	EVP_PKEY *pkey;
	EVP_PKEY_CTX *ctx;
	zend_string *ciphertext, *secret;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "|h", &values) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	ctx = php_crypto_pkey_ctx_create_kem(
			pkey, values, EVP_PKEY_encapsulate_init, "ENCAPSULATE_FAILED");
	if (!ctx) {
		return;
	}

	if (php_crypto_pkey_ctx_encapsulate(ctx, &ciphertext, &secret) == SUCCESS) {
		php_crypto_clear_openssl_errors();
		object_init_ex(return_value, php_crypto_encapsulation_ce);
		zend_update_property_str(php_crypto_encapsulation_ce, PHP_CRYPTO_OBJ_FOR_PROP(return_value),
				"ciphertext", sizeof("ciphertext") - 1, ciphertext);
		zend_update_property_str(php_crypto_encapsulation_ce, PHP_CRYPTO_OBJ_FOR_PROP(return_value),
				"sharedSecret", sizeof("sharedSecret") - 1, secret);
		zend_string_release(ciphertext);
		zend_string_release(secret);
	} else {
		php_crypto_error(PHP_CRYPTO_ERROR_ARGS(PKey, ENCAPSULATE_FAILED));
	}
	EVP_PKEY_CTX_free(ctx);
}
/* }}} */

/* {{{ proto string Crypto\PublicKey::encrypt(string $data, array $params = [])
	Encrypts data for the owner of the private key */
PHP_METHOD(Crypto_PublicKey, encrypt)
{
	php_crypto_pkey_fn_crypt(INTERNAL_FUNCTION_PARAM_PASSTHRU, true);
}
/* }}} */

/* {{{ proto bool Crypto\PublicKey::verify(string $data, string $signature, string $digest = null,
			array $params = [])
	Checks whether the signature of the data is valid */
PHP_METHOD(Crypto_PublicKey, verify)
{
	char *data, *signature, *digest = NULL;
	size_t data_len, signature_len, digest_len = 0;
	HashTable *values = NULL;
	EVP_PKEY *pkey;
	EVP_MD_CTX *ctx;
	int rc;

	if (zend_parse_parameters(ZEND_NUM_ARGS(), "ss|s!h",
			&data, &data_len, &signature, &signature_len,
			&digest, &digest_len, &values) == FAILURE
			|| !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	ctx = php_crypto_pkey_signature_ctx_create(pkey, digest, digest_len, values, true);
	if (!ctx) {
		return;
	}

	rc = EVP_DigestVerify(ctx, (const unsigned char *) signature, signature_len,
			(const unsigned char *) data, data_len);
	EVP_MD_CTX_free(ctx);
	/* it is zero or negative for invalid signature and it depends on the key and OpenSSL version */
	php_crypto_clear_openssl_errors();

	RETURN_BOOL(rc == 1);
}
/* }}} */

/* {{{ proto string Crypto\PublicKey::toPEM(array $options = [])
	Returns public key in PEM format */
PHP_METHOD(Crypto_PublicKey, toPEM)
{
	php_crypto_pkey_fn_export(INTERNAL_FUNCTION_PARAM_PASSTHRU, true);
}
/* }}} */

/* {{{ proto string Crypto\PublicKey::toDER(array $options = [])
	Returns public key in DER format */
PHP_METHOD(Crypto_PublicKey, toDER)
{
	php_crypto_pkey_fn_export(INTERNAL_FUNCTION_PARAM_PASSTHRU, false);
}
/* }}} */

/* ENCAPSULATION METHODS */

/* {{{ proto private Crypto\Encapsulation::__construct()
	The object is created only by PublicKey::encapsulate */
PHP_METHOD(Crypto_Encapsulation, __construct)
{
}
/* }}} */

/* DOMAIN PARAMETERS METHODS */

/* {{{ proto static DomainParameters Crypto\DomainParameters::load(string $uri,
			string $properties = null)
	Loads domain parameters from the file or other location supported by OpenSSL store */
PHP_METHOD(Crypto_DomainParameters, load)
{
	php_crypto_pkey_fn_load(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_domain, true);
}
/* }}} */

/* {{{ proto static DomainParameters Crypto\DomainParameters::fromString(string $data,
			string $properties = null)
	Creates domain parameters from the string in PEM or DER format */
PHP_METHOD(Crypto_DomainParameters, fromString)
{
	php_crypto_pkey_fn_load(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_domain, false);
}
/* }}} */

/* {{{ proto static DomainParameters Crypto\DomainParameters::fromParams(string $algorithm,
			array $params, string $properties = null)
	Creates domain parameters from the parameters */
PHP_METHOD(Crypto_DomainParameters, fromParams)
{
	php_crypto_pkey_fn_from_params(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_domain);
}
/* }}} */

/* {{{ proto static DomainParameters Crypto\DomainParameters::generate(string $algorithm,
			array $params = [], string $properties = null)
	Generates domain parameters */
PHP_METHOD(Crypto_DomainParameters, generate)
{
	php_crypto_pkey_fn_generate(INTERNAL_FUNCTION_PARAM_PASSTHRU, &php_crypto_pkey_kind_domain);
}
/* }}} */

/* {{{ proto private Crypto\DomainParameters::__construct()
	The objects are created only by static methods */
PHP_METHOD(Crypto_DomainParameters, __construct)
{
}
/* }}} */

/* {{{ proto string Crypto\DomainParameters::getAlgorithmName()
	Returns name of the key algorithm */
PHP_METHOD(Crypto_DomainParameters, getAlgorithmName)
{
	php_crypto_pkey_fn_get_algorithm_name(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto mixed Crypto\DomainParameters::getParam(string $name)
	Returns value of the parameter or null if it is not set */
PHP_METHOD(Crypto_DomainParameters, getParam)
{
	php_crypto_pkey_fn_get_param(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto array Crypto\DomainParameters::getParams()
	Returns all parameters */
PHP_METHOD(Crypto_DomainParameters, getParams)
{
	php_crypto_pkey_fn_get_params(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto bool Crypto\DomainParameters::check()
	Checks whether the parameters are valid */
PHP_METHOD(Crypto_DomainParameters, check)
{
	php_crypto_pkey_fn_check(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}
/* }}} */

/* {{{ proto bool Crypto\DomainParameters::equals(DomainParameters $parameters)
	Checks whether the parameters are equal */
PHP_METHOD(Crypto_DomainParameters, equals)
{
	php_crypto_pkey_fn_equals(INTERNAL_FUNCTION_PARAM_PASSTHRU, php_crypto_domain_parameters_ce);
}
/* }}} */

/* {{{ proto PrivateKey Crypto\DomainParameters::generateKey()
	Generates private key using the parameters */
PHP_METHOD(Crypto_DomainParameters, generateKey)
{
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey;

	if (zend_parse_parameters_none() == FAILURE || !(pkey = php_crypto_pkey_get(ZEND_THIS))) {
		return;
	}

	ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	if (!ctx) {
		php_crypto_error_ex(PHP_CRYPTO_ERROR_ARGS(PKey, GENERATE_FAILED),
				EVP_PKEY_get0_type_name(pkey));
		return;
	}
	php_crypto_pkey_ctx_generate(return_value, ctx, &php_crypto_pkey_kind_private,
			EVP_PKEY_get0_type_name(pkey), NULL);
	EVP_PKEY_CTX_free(ctx);
}
/* }}} */

/* {{{ proto string Crypto\DomainParameters::toPEM()
	Returns domain parameters in PEM format */
PHP_METHOD(Crypto_DomainParameters, toPEM)
{
	php_crypto_pkey_fn_export(INTERNAL_FUNCTION_PARAM_PASSTHRU, true);
}
/* }}} */

/* {{{ proto string Crypto\DomainParameters::toDER()
	Returns domain parameters in DER format */
PHP_METHOD(Crypto_DomainParameters, toDER)
{
	php_crypto_pkey_fn_export(INTERNAL_FUNCTION_PARAM_PASSTHRU, false);
}
/* }}} */
