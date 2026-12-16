/* This is a generated file, edit crypto_pkey.stub.php instead.
 * Stub hash: c18c80a6860dbb1fcee66eb750f2b0a8646e0ed9 */

#include "zend_attributes.h"

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PKey_getAlgorithms, 0, 0, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, aliases, _IS_BOOL, 0, "false")
	ZEND_ARG_TYPE_INFO(0, prefix, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PKey_hasAlgorithm, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_PKey___construct, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PKey_getAlgorithmName, 0, 0, IS_STRING, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_PKey_getProviderName arginfo_class_Crypto_PKey_getAlgorithmName

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PKey_getBits, 0, 0, IS_LONG, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_PKey_getSecurityBits arginfo_class_Crypto_PKey_getBits

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_MASK_EX(arginfo_class_Crypto_PKey_getParam, 0, 1, MAY_BE_LONG|MAY_BE_STRING|MAY_BE_NULL)
	ZEND_ARG_TYPE_INFO(0, name, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PKey_getParams, 0, 0, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PKey_check, 0, 0, _IS_BOOL, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PKey_equals, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_OBJ_INFO(0, key, Crypto\\PKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PKey_getDomainParameters, 0, 0, Crypto\\DomainParameters, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PrivateKey_load, 0, 1, Crypto\\PrivateKey, 0)
	ZEND_ARG_TYPE_INFO(0, uri, IS_STRING, 0)
	ZEND_ARG_INFO_WITH_DEFAULT_VALUE(0, passphrase, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PrivateKey_fromString, 0, 1, Crypto\\PrivateKey, 0)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
	ZEND_ARG_INFO_WITH_DEFAULT_VALUE(0, passphrase, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PrivateKey_fromParams, 0, 2, Crypto\\PrivateKey, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, params, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PrivateKey_generate, 0, 1, Crypto\\PrivateKey, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PrivateKey_getPublicKey, 0, 0, Crypto\\PublicKey, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PrivateKey_derive, 0, 1, IS_STRING, 0)
	ZEND_ARG_OBJ_INFO(0, peer, Crypto\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PrivateKey_decapsulate, 0, 1, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, ciphertext, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PrivateKey_decrypt, 0, 1, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PrivateKey_sign, 0, 1, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, digest, IS_STRING, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PrivateKey_toPEM, 0, 0, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, passphrase, IS_STRING, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, options, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_PrivateKey_toDER arginfo_class_Crypto_PrivateKey_toPEM

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PublicKey_load, 0, 1, Crypto\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, uri, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PublicKey_fromString, 0, 1, Crypto\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PublicKey_fromParams, 0, 2, Crypto\\PublicKey, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, params, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_PublicKey_encapsulate, 0, 0, Crypto\\Encapsulation, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_PublicKey_encrypt arginfo_class_Crypto_PrivateKey_decrypt

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PublicKey_verify, 0, 2, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, signature, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, digest, IS_STRING, 1, "null")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PublicKey_toPEM, 0, 0, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, options, IS_ARRAY, 0, "[]")
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_PublicKey_toDER arginfo_class_Crypto_PublicKey_toPEM

#define arginfo_class_Crypto_Encapsulation___construct arginfo_class_Crypto_PKey___construct

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_DomainParameters_load, 0, 1, Crypto\\DomainParameters, 0)
	ZEND_ARG_TYPE_INFO(0, uri, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_DomainParameters_fromString, 0, 1, Crypto\\DomainParameters, 0)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_DomainParameters_fromParams, 0, 2, Crypto\\DomainParameters, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, params, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_DomainParameters_generate, 0, 1, Crypto\\DomainParameters, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, params, IS_ARRAY, 0, "[]")
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, properties, IS_STRING, 1, "null")
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_DomainParameters___construct arginfo_class_Crypto_PKey___construct

#define arginfo_class_Crypto_DomainParameters_getAlgorithmName arginfo_class_Crypto_PKey_getAlgorithmName

#define arginfo_class_Crypto_DomainParameters_getParam arginfo_class_Crypto_PKey_getParam

#define arginfo_class_Crypto_DomainParameters_getParams arginfo_class_Crypto_PKey_getParams

#define arginfo_class_Crypto_DomainParameters_check arginfo_class_Crypto_PKey_check

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_DomainParameters_equals, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_OBJ_INFO(0, parameters, Crypto\\DomainParameters, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_DomainParameters_generateKey, 0, 0, Crypto\\PrivateKey, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_DomainParameters_toPEM arginfo_class_Crypto_PKey_getAlgorithmName

#define arginfo_class_Crypto_DomainParameters_toDER arginfo_class_Crypto_PKey_getAlgorithmName

ZEND_METHOD(Crypto_PKey, getAlgorithms);
ZEND_METHOD(Crypto_PKey, hasAlgorithm);
ZEND_METHOD(Crypto_PKey, __construct);
ZEND_METHOD(Crypto_PKey, getAlgorithmName);
ZEND_METHOD(Crypto_PKey, getProviderName);
ZEND_METHOD(Crypto_PKey, getBits);
ZEND_METHOD(Crypto_PKey, getSecurityBits);
ZEND_METHOD(Crypto_PKey, getParam);
ZEND_METHOD(Crypto_PKey, getParams);
ZEND_METHOD(Crypto_PKey, check);
ZEND_METHOD(Crypto_PKey, equals);
ZEND_METHOD(Crypto_PKey, getDomainParameters);
ZEND_METHOD(Crypto_PrivateKey, load);
ZEND_METHOD(Crypto_PrivateKey, fromString);
ZEND_METHOD(Crypto_PrivateKey, fromParams);
ZEND_METHOD(Crypto_PrivateKey, generate);
ZEND_METHOD(Crypto_PrivateKey, getPublicKey);
ZEND_METHOD(Crypto_PrivateKey, derive);
ZEND_METHOD(Crypto_PrivateKey, decapsulate);
ZEND_METHOD(Crypto_PrivateKey, decrypt);
ZEND_METHOD(Crypto_PrivateKey, sign);
ZEND_METHOD(Crypto_PrivateKey, toPEM);
ZEND_METHOD(Crypto_PrivateKey, toDER);
ZEND_METHOD(Crypto_PublicKey, load);
ZEND_METHOD(Crypto_PublicKey, fromString);
ZEND_METHOD(Crypto_PublicKey, fromParams);
ZEND_METHOD(Crypto_PublicKey, encapsulate);
ZEND_METHOD(Crypto_PublicKey, encrypt);
ZEND_METHOD(Crypto_PublicKey, verify);
ZEND_METHOD(Crypto_PublicKey, toPEM);
ZEND_METHOD(Crypto_PublicKey, toDER);
ZEND_METHOD(Crypto_Encapsulation, __construct);
ZEND_METHOD(Crypto_DomainParameters, load);
ZEND_METHOD(Crypto_DomainParameters, fromString);
ZEND_METHOD(Crypto_DomainParameters, fromParams);
ZEND_METHOD(Crypto_DomainParameters, generate);
ZEND_METHOD(Crypto_DomainParameters, __construct);
ZEND_METHOD(Crypto_DomainParameters, getAlgorithmName);
ZEND_METHOD(Crypto_DomainParameters, getParam);
ZEND_METHOD(Crypto_DomainParameters, getParams);
ZEND_METHOD(Crypto_DomainParameters, check);
ZEND_METHOD(Crypto_DomainParameters, equals);
ZEND_METHOD(Crypto_DomainParameters, generateKey);
ZEND_METHOD(Crypto_DomainParameters, toPEM);
ZEND_METHOD(Crypto_DomainParameters, toDER);

static const zend_function_entry class_Crypto_PKey_methods[] = {
	ZEND_ME(Crypto_PKey, getAlgorithms, arginfo_class_Crypto_PKey_getAlgorithms, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PKey, hasAlgorithm, arginfo_class_Crypto_PKey_hasAlgorithm, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PKey, __construct, arginfo_class_Crypto_PKey___construct, ZEND_ACC_PRIVATE|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, getAlgorithmName, arginfo_class_Crypto_PKey_getAlgorithmName, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, getProviderName, arginfo_class_Crypto_PKey_getProviderName, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, getBits, arginfo_class_Crypto_PKey_getBits, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, getSecurityBits, arginfo_class_Crypto_PKey_getSecurityBits, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, getParam, arginfo_class_Crypto_PKey_getParam, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, getParams, arginfo_class_Crypto_PKey_getParams, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, check, arginfo_class_Crypto_PKey_check, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, equals, arginfo_class_Crypto_PKey_equals, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_ME(Crypto_PKey, getDomainParameters, arginfo_class_Crypto_PKey_getDomainParameters, ZEND_ACC_PUBLIC|ZEND_ACC_FINAL)
	ZEND_FE_END
};

static const zend_function_entry class_Crypto_PrivateKey_methods[] = {
	ZEND_ME(Crypto_PrivateKey, load, arginfo_class_Crypto_PrivateKey_load, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PrivateKey, fromString, arginfo_class_Crypto_PrivateKey_fromString, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PrivateKey, fromParams, arginfo_class_Crypto_PrivateKey_fromParams, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PrivateKey, generate, arginfo_class_Crypto_PrivateKey_generate, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PrivateKey, getPublicKey, arginfo_class_Crypto_PrivateKey_getPublicKey, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PrivateKey, derive, arginfo_class_Crypto_PrivateKey_derive, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PrivateKey, decapsulate, arginfo_class_Crypto_PrivateKey_decapsulate, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PrivateKey, decrypt, arginfo_class_Crypto_PrivateKey_decrypt, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PrivateKey, sign, arginfo_class_Crypto_PrivateKey_sign, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PrivateKey, toPEM, arginfo_class_Crypto_PrivateKey_toPEM, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PrivateKey, toDER, arginfo_class_Crypto_PrivateKey_toDER, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Crypto_PublicKey_methods[] = {
	ZEND_ME(Crypto_PublicKey, load, arginfo_class_Crypto_PublicKey_load, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PublicKey, fromString, arginfo_class_Crypto_PublicKey_fromString, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PublicKey, fromParams, arginfo_class_Crypto_PublicKey_fromParams, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_PublicKey, encapsulate, arginfo_class_Crypto_PublicKey_encapsulate, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PublicKey, encrypt, arginfo_class_Crypto_PublicKey_encrypt, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PublicKey, verify, arginfo_class_Crypto_PublicKey_verify, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PublicKey, toPEM, arginfo_class_Crypto_PublicKey_toPEM, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PublicKey, toDER, arginfo_class_Crypto_PublicKey_toDER, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Crypto_Encapsulation_methods[] = {
	ZEND_ME(Crypto_Encapsulation, __construct, arginfo_class_Crypto_Encapsulation___construct, ZEND_ACC_PRIVATE)
	ZEND_FE_END
};

static const zend_function_entry class_Crypto_DomainParameters_methods[] = {
	ZEND_ME(Crypto_DomainParameters, load, arginfo_class_Crypto_DomainParameters_load, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_DomainParameters, fromString, arginfo_class_Crypto_DomainParameters_fromString, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_DomainParameters, fromParams, arginfo_class_Crypto_DomainParameters_fromParams, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_DomainParameters, generate, arginfo_class_Crypto_DomainParameters_generate, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_DomainParameters, __construct, arginfo_class_Crypto_DomainParameters___construct, ZEND_ACC_PRIVATE)
	ZEND_ME(Crypto_DomainParameters, getAlgorithmName, arginfo_class_Crypto_DomainParameters_getAlgorithmName, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_DomainParameters, getParam, arginfo_class_Crypto_DomainParameters_getParam, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_DomainParameters, getParams, arginfo_class_Crypto_DomainParameters_getParams, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_DomainParameters, check, arginfo_class_Crypto_DomainParameters_check, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_DomainParameters, equals, arginfo_class_Crypto_DomainParameters_equals, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_DomainParameters, generateKey, arginfo_class_Crypto_DomainParameters_generateKey, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_DomainParameters, toPEM, arginfo_class_Crypto_DomainParameters_toPEM, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_DomainParameters, toDER, arginfo_class_Crypto_DomainParameters_toDER, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_PKeyException(zend_class_entry *class_entry_Crypto_CryptoException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "PKeyException", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_CryptoException, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_CryptoException);
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_PKey(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "PKey", class_Crypto_PKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_ABSTRACT|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_ABSTRACT|ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= ZEND_ACC_ABSTRACT;
#endif
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_PrivateKey(zend_class_entry *class_entry_Crypto_PKey)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "PrivateKey", class_Crypto_PrivateKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_PKey, ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_PKey);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif
#endif


	zend_string *attribute_name_SensitiveParameter_func_load_arg1_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "load", sizeof("load") - 1), 1, attribute_name_SensitiveParameter_func_load_arg1_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_load_arg1_0, true);

	zend_string *attribute_name_SensitiveParameter_func_fromstring_arg0_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "fromstring", sizeof("fromstring") - 1), 0, attribute_name_SensitiveParameter_func_fromstring_arg0_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_fromstring_arg0_0, true);

	zend_string *attribute_name_SensitiveParameter_func_fromstring_arg1_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "fromstring", sizeof("fromstring") - 1), 1, attribute_name_SensitiveParameter_func_fromstring_arg1_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_fromstring_arg1_0, true);

	zend_string *attribute_name_SensitiveParameter_func_fromparams_arg1_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "fromparams", sizeof("fromparams") - 1), 1, attribute_name_SensitiveParameter_func_fromparams_arg1_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_fromparams_arg1_0, true);

	zend_string *attribute_name_SensitiveParameter_func_generate_arg1_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "generate", sizeof("generate") - 1), 1, attribute_name_SensitiveParameter_func_generate_arg1_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_generate_arg1_0, true);

	zend_string *attribute_name_SensitiveParameter_func_decapsulate_arg1_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "decapsulate", sizeof("decapsulate") - 1), 1, attribute_name_SensitiveParameter_func_decapsulate_arg1_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_decapsulate_arg1_0, true);

	zend_string *attribute_name_SensitiveParameter_func_sign_arg2_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "sign", sizeof("sign") - 1), 2, attribute_name_SensitiveParameter_func_sign_arg2_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_sign_arg2_0, true);

	zend_string *attribute_name_SensitiveParameter_func_topem_arg0_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "topem", sizeof("topem") - 1), 0, attribute_name_SensitiveParameter_func_topem_arg0_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_topem_arg0_0, true);

	zend_string *attribute_name_SensitiveParameter_func_toder_arg0_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "toder", sizeof("toder") - 1), 0, attribute_name_SensitiveParameter_func_toder_arg0_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_toder_arg0_0, true);

	return class_entry;
}

static zend_class_entry *register_class_Crypto_PublicKey(zend_class_entry *class_entry_Crypto_PKey)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "PublicKey", class_Crypto_PublicKey_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_PKey, ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_PKey);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif
#endif


	zend_string *attribute_name_SensitiveParameter_func_encapsulate_arg0_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "encapsulate", sizeof("encapsulate") - 1), 0, attribute_name_SensitiveParameter_func_encapsulate_arg0_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_encapsulate_arg0_0, true);

	zend_string *attribute_name_SensitiveParameter_func_encrypt_arg0_0 = zend_string_init_interned("SensitiveParameter", sizeof("SensitiveParameter") - 1, true);
	zend_add_parameter_attribute(zend_hash_str_find_ptr(&class_entry->function_table, "encrypt", sizeof("encrypt") - 1), 0, attribute_name_SensitiveParameter_func_encrypt_arg0_0, 0);
	zend_string_release_ex(attribute_name_SensitiveParameter_func_encrypt_arg0_0, true);

	return class_entry;
}

static zend_class_entry *register_class_Crypto_Encapsulation(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "Encapsulation", class_Crypto_Encapsulation_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif
#endif

	zval property_ciphertext_default_value;
	ZVAL_UNDEF(&property_ciphertext_default_value);
	zend_string *property_ciphertext_name = zend_string_init("ciphertext", sizeof("ciphertext") - 1, true);
#if (PHP_VERSION_ID >= 80100)
	zend_declare_typed_property(class_entry, property_ciphertext_name, &property_ciphertext_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING));
#elif (PHP_VERSION_ID >= 80000)
	zend_declare_typed_property(class_entry, property_ciphertext_name, &property_ciphertext_default_value, ZEND_ACC_PUBLIC, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING));
#endif
	zend_string_release_ex(property_ciphertext_name, true);

	zval property_sharedSecret_default_value;
	ZVAL_UNDEF(&property_sharedSecret_default_value);
	zend_string *property_sharedSecret_name = zend_string_init("sharedSecret", sizeof("sharedSecret") - 1, true);
#if (PHP_VERSION_ID >= 80100)
	zend_declare_typed_property(class_entry, property_sharedSecret_name, &property_sharedSecret_default_value, ZEND_ACC_PUBLIC|ZEND_ACC_READONLY, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING));
#elif (PHP_VERSION_ID >= 80000)
	zend_declare_typed_property(class_entry, property_sharedSecret_name, &property_sharedSecret_default_value, ZEND_ACC_PUBLIC, NULL, (zend_type) ZEND_TYPE_INIT_MASK(MAY_BE_STRING));
#endif
	zend_string_release_ex(property_sharedSecret_name, true);

	return class_entry;
}

static zend_class_entry *register_class_Crypto_DomainParameters(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "DomainParameters", class_Crypto_DomainParameters_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, NULL, ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE);
#else
	class_entry = zend_register_internal_class_ex(&ce, NULL);
#if (PHP_VERSION_ID >= 80100)
	class_entry->ce_flags |= ZEND_ACC_FINAL|ZEND_ACC_NOT_SERIALIZABLE;
#elif (PHP_VERSION_ID >= 80000)
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif
#endif

	return class_entry;
}
