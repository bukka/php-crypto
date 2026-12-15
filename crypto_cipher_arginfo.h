/* This is a generated file, edit crypto_cipher.stub.php instead.
 * Stub hash: ddf89b3038a177065b1433d75b795cffbd9c58ec */

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_getAlgorithms, 0, 0, IS_ARRAY, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, aliases, _IS_BOOL, 0, "false")
	ZEND_ARG_TYPE_INFO(0, prefix, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_hasAlgorithm, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_hasMode, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, mode, IS_LONG, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_OBJ_INFO_EX(arginfo_class_Crypto_Cipher___callStatic, 0, 2, Crypto\\Cipher, 0)
	ZEND_ARG_TYPE_INFO(0, name, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, arguments, IS_ARRAY, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_Cipher___construct, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, algorithm, IS_STRING, 0)
	ZEND_ARG_INFO_WITH_DEFAULT_VALUE(0, mode, "null")
	ZEND_ARG_INFO_WITH_DEFAULT_VALUE(0, key_size, "null")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_getAlgorithmName, 0, 0, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_encryptInit, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, iv, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_MASK_EX(arginfo_class_Crypto_Cipher_encryptUpdate, 0, 1, MAY_BE_STRING|MAY_BE_FALSE)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_MASK_EX(arginfo_class_Crypto_Cipher_encryptFinish, 0, 0, MAY_BE_STRING|MAY_BE_FALSE)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_MASK_EX(arginfo_class_Crypto_Cipher_encrypt, 0, 2, MAY_BE_STRING|MAY_BE_FALSE)
	ZEND_ARG_TYPE_INFO(0, data, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, key, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, iv, IS_STRING, 0, "\"\"")
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_Cipher_decryptInit arginfo_class_Crypto_Cipher_encryptInit

#define arginfo_class_Crypto_Cipher_decryptUpdate arginfo_class_Crypto_Cipher_encryptUpdate

#define arginfo_class_Crypto_Cipher_decryptFinish arginfo_class_Crypto_Cipher_encryptFinish

#define arginfo_class_Crypto_Cipher_decrypt arginfo_class_Crypto_Cipher_encrypt

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_getBlockSize, 0, 0, IS_LONG, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_Cipher_getKeyLength arginfo_class_Crypto_Cipher_getBlockSize

#define arginfo_class_Crypto_Cipher_getIVLength arginfo_class_Crypto_Cipher_getBlockSize

#define arginfo_class_Crypto_Cipher_getMode arginfo_class_Crypto_Cipher_getBlockSize

#define arginfo_class_Crypto_Cipher_getTag arginfo_class_Crypto_Cipher_encryptFinish

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_setTag, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, tag, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_setTagLength, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, tag_length, IS_LONG, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_Cipher_setAAD, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, aad, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_METHOD(Crypto_Cipher, getAlgorithms);
ZEND_METHOD(Crypto_Cipher, hasAlgorithm);
ZEND_METHOD(Crypto_Cipher, hasMode);
ZEND_METHOD(Crypto_Cipher, __callStatic);
ZEND_METHOD(Crypto_Cipher, __construct);
ZEND_METHOD(Crypto_Cipher, getAlgorithmName);
ZEND_METHOD(Crypto_Cipher, encryptInit);
ZEND_METHOD(Crypto_Cipher, encryptUpdate);
ZEND_METHOD(Crypto_Cipher, encryptFinish);
ZEND_METHOD(Crypto_Cipher, encrypt);
ZEND_METHOD(Crypto_Cipher, decryptInit);
ZEND_METHOD(Crypto_Cipher, decryptUpdate);
ZEND_METHOD(Crypto_Cipher, decryptFinish);
ZEND_METHOD(Crypto_Cipher, decrypt);
ZEND_METHOD(Crypto_Cipher, getBlockSize);
ZEND_METHOD(Crypto_Cipher, getKeyLength);
ZEND_METHOD(Crypto_Cipher, getIVLength);
ZEND_METHOD(Crypto_Cipher, getMode);
ZEND_METHOD(Crypto_Cipher, getTag);
ZEND_METHOD(Crypto_Cipher, setTag);
ZEND_METHOD(Crypto_Cipher, setTagLength);
ZEND_METHOD(Crypto_Cipher, setAAD);

static const zend_function_entry class_Crypto_Cipher_methods[] = {
	ZEND_ME(Crypto_Cipher, getAlgorithms, arginfo_class_Crypto_Cipher_getAlgorithms, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Cipher, hasAlgorithm, arginfo_class_Crypto_Cipher_hasAlgorithm, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Cipher, hasMode, arginfo_class_Crypto_Cipher_hasMode, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Cipher, __callStatic, arginfo_class_Crypto_Cipher___callStatic, ZEND_ACC_PUBLIC|ZEND_ACC_STATIC)
	ZEND_ME(Crypto_Cipher, __construct, arginfo_class_Crypto_Cipher___construct, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, getAlgorithmName, arginfo_class_Crypto_Cipher_getAlgorithmName, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, encryptInit, arginfo_class_Crypto_Cipher_encryptInit, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, encryptUpdate, arginfo_class_Crypto_Cipher_encryptUpdate, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, encryptFinish, arginfo_class_Crypto_Cipher_encryptFinish, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, encrypt, arginfo_class_Crypto_Cipher_encrypt, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, decryptInit, arginfo_class_Crypto_Cipher_decryptInit, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, decryptUpdate, arginfo_class_Crypto_Cipher_decryptUpdate, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, decryptFinish, arginfo_class_Crypto_Cipher_decryptFinish, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, decrypt, arginfo_class_Crypto_Cipher_decrypt, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, getBlockSize, arginfo_class_Crypto_Cipher_getBlockSize, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, getKeyLength, arginfo_class_Crypto_Cipher_getKeyLength, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, getIVLength, arginfo_class_Crypto_Cipher_getIVLength, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, getMode, arginfo_class_Crypto_Cipher_getMode, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, getTag, arginfo_class_Crypto_Cipher_getTag, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, setTag, arginfo_class_Crypto_Cipher_setTag, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, setTagLength, arginfo_class_Crypto_Cipher_setTagLength, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_Cipher, setAAD, arginfo_class_Crypto_Cipher_setAAD, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_CipherException(zend_class_entry *class_entry_Crypto_CryptoException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "CipherException", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_CryptoException, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_CryptoException);
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_Cipher(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "Cipher", class_Crypto_Cipher_methods);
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

	zval const_MODE_ECB_value;
	ZVAL_LONG(&const_MODE_ECB_value, EVP_CIPH_ECB_MODE);
	zend_string *const_MODE_ECB_name = zend_string_init_interned("MODE_ECB", sizeof("MODE_ECB") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_ECB_name, &const_MODE_ECB_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_ECB_name, true);

	zval const_MODE_CBC_value;
	ZVAL_LONG(&const_MODE_CBC_value, EVP_CIPH_CBC_MODE);
	zend_string *const_MODE_CBC_name = zend_string_init_interned("MODE_CBC", sizeof("MODE_CBC") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_CBC_name, &const_MODE_CBC_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_CBC_name, true);

	zval const_MODE_CFB_value;
	ZVAL_LONG(&const_MODE_CFB_value, EVP_CIPH_CFB_MODE);
	zend_string *const_MODE_CFB_name = zend_string_init_interned("MODE_CFB", sizeof("MODE_CFB") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_CFB_name, &const_MODE_CFB_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_CFB_name, true);

	zval const_MODE_OFB_value;
	ZVAL_LONG(&const_MODE_OFB_value, EVP_CIPH_OFB_MODE);
	zend_string *const_MODE_OFB_name = zend_string_init_interned("MODE_OFB", sizeof("MODE_OFB") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_OFB_name, &const_MODE_OFB_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_OFB_name, true);

	zval const_MODE_CTR_value;
	ZVAL_LONG(&const_MODE_CTR_value, EVP_CIPH_CTR_MODE);
	zend_string *const_MODE_CTR_name = zend_string_init_interned("MODE_CTR", sizeof("MODE_CTR") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_CTR_name, &const_MODE_CTR_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_CTR_name, true);

	zval const_MODE_GCM_value;
	ZVAL_LONG(&const_MODE_GCM_value, EVP_CIPH_GCM_MODE);
	zend_string *const_MODE_GCM_name = zend_string_init_interned("MODE_GCM", sizeof("MODE_GCM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_GCM_name, &const_MODE_GCM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_GCM_name, true);

	zval const_MODE_CCM_value;
	ZVAL_LONG(&const_MODE_CCM_value, EVP_CIPH_CCM_MODE);
	zend_string *const_MODE_CCM_name = zend_string_init_interned("MODE_CCM", sizeof("MODE_CCM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_CCM_name, &const_MODE_CCM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_CCM_name, true);

	zval const_MODE_OCB_value;
	ZVAL_LONG(&const_MODE_OCB_value, EVP_CIPH_OCB_MODE);
	zend_string *const_MODE_OCB_name = zend_string_init_interned("MODE_OCB", sizeof("MODE_OCB") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_OCB_name, &const_MODE_OCB_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_OCB_name, true);

	zval const_MODE_GCM_SIV_value;
	ZVAL_LONG(&const_MODE_GCM_SIV_value, EVP_CIPH_GCM_SIV_MODE);
	zend_string *const_MODE_GCM_SIV_name = zend_string_init_interned("MODE_GCM_SIV", sizeof("MODE_GCM_SIV") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_GCM_SIV_name, &const_MODE_GCM_SIV_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_GCM_SIV_name, true);

	zval const_MODE_XTS_value;
	ZVAL_LONG(&const_MODE_XTS_value, EVP_CIPH_XTS_MODE);
	zend_string *const_MODE_XTS_name = zend_string_init_interned("MODE_XTS", sizeof("MODE_XTS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_XTS_name, &const_MODE_XTS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_XTS_name, true);

	zval property_algorithm_default_value;
	ZVAL_NULL(&property_algorithm_default_value);
	zend_string *property_algorithm_name = zend_string_init("algorithm", sizeof("algorithm") - 1, true);
	zend_declare_typed_property(class_entry, property_algorithm_name, &property_algorithm_default_value, ZEND_ACC_PROTECTED, NULL, (zend_type) ZEND_TYPE_INIT_NONE(0));
	zend_string_release_ex(property_algorithm_name, true);

	return class_entry;
}
