/* This is a generated file, edit crypto_kdf.stub.php instead.
 * Stub hash: 43be446a4231a4eade8e72c2c1862efdcd8a7359 */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_KDF___construct, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, length, IS_LONG, 0)
	ZEND_ARG_TYPE_INFO(0, salt, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_KDF_derive, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, password, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_KDF_getLength, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_KDF_setLength, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, length, IS_LONG, 0)
ZEND_END_ARG_INFO()

#define arginfo_class_Crypto_KDF_getSalt arginfo_class_Crypto_KDF_getLength

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_KDF_setSalt, 0, 0, 1)
	ZEND_ARG_TYPE_INFO(0, salt, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_PBKDF2___construct, 0, 0, 2)
	ZEND_ARG_TYPE_INFO(0, hashAlgorithm, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO(0, length, IS_LONG, 0)
	ZEND_ARG_TYPE_INFO(0, salt, IS_STRING, 0)
	ZEND_ARG_TYPE_INFO_WITH_DEFAULT_VALUE(0, iterations, IS_LONG, 0, "1000")
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PBKDF2_derive, 0, 1, IS_STRING, 1)
	ZEND_ARG_TYPE_INFO(0, password, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PBKDF2_getIterations, 0, 0, IS_LONG, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PBKDF2_setIterations, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, iterations, IS_LONG, 0)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PBKDF2_getHashAlgorithm, 0, 0, IS_STRING, 1)
ZEND_END_ARG_INFO()

ZEND_BEGIN_ARG_WITH_RETURN_TYPE_INFO_EX(arginfo_class_Crypto_PBKDF2_setHashAlgorithm, 0, 1, _IS_BOOL, 0)
	ZEND_ARG_TYPE_INFO(0, hashAlgorithm, IS_STRING, 0)
ZEND_END_ARG_INFO()

ZEND_METHOD(Crypto_KDF, __construct);
ZEND_METHOD(Crypto_KDF, getLength);
ZEND_METHOD(Crypto_KDF, setLength);
ZEND_METHOD(Crypto_KDF, getSalt);
ZEND_METHOD(Crypto_KDF, setSalt);
ZEND_METHOD(Crypto_PBKDF2, __construct);
ZEND_METHOD(Crypto_PBKDF2, derive);
ZEND_METHOD(Crypto_PBKDF2, getIterations);
ZEND_METHOD(Crypto_PBKDF2, setIterations);
ZEND_METHOD(Crypto_PBKDF2, getHashAlgorithm);
ZEND_METHOD(Crypto_PBKDF2, setHashAlgorithm);

static const zend_function_entry class_Crypto_KDF_methods[] = {
	ZEND_ME(Crypto_KDF, __construct, arginfo_class_Crypto_KDF___construct, ZEND_ACC_PUBLIC)
#if (PHP_VERSION_ID >= 80400)
	ZEND_RAW_FENTRY("derive", NULL, arginfo_class_Crypto_KDF_derive, ZEND_ACC_PUBLIC|ZEND_ACC_ABSTRACT, NULL, NULL)
#else
	ZEND_RAW_FENTRY("derive", NULL, arginfo_class_Crypto_KDF_derive, ZEND_ACC_PUBLIC|ZEND_ACC_ABSTRACT)
#endif
	ZEND_ME(Crypto_KDF, getLength, arginfo_class_Crypto_KDF_getLength, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_KDF, setLength, arginfo_class_Crypto_KDF_setLength, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_KDF, getSalt, arginfo_class_Crypto_KDF_getSalt, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_KDF, setSalt, arginfo_class_Crypto_KDF_setSalt, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static const zend_function_entry class_Crypto_PBKDF2_methods[] = {
	ZEND_ME(Crypto_PBKDF2, __construct, arginfo_class_Crypto_PBKDF2___construct, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PBKDF2, derive, arginfo_class_Crypto_PBKDF2_derive, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PBKDF2, getIterations, arginfo_class_Crypto_PBKDF2_getIterations, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PBKDF2, setIterations, arginfo_class_Crypto_PBKDF2_setIterations, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PBKDF2, getHashAlgorithm, arginfo_class_Crypto_PBKDF2_getHashAlgorithm, ZEND_ACC_PUBLIC)
	ZEND_ME(Crypto_PBKDF2, setHashAlgorithm, arginfo_class_Crypto_PBKDF2_setHashAlgorithm, ZEND_ACC_PUBLIC)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_KDFException(zend_class_entry *class_entry_Crypto_CryptoException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "KDFException", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_CryptoException, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_CryptoException);
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_PBKDF2Exception(zend_class_entry *class_entry_Crypto_KDFException)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "PBKDF2Exception", NULL);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_KDFException, 0);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_KDFException);
#endif

	return class_entry;
}

static zend_class_entry *register_class_Crypto_KDF(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "KDF", class_Crypto_KDF_methods);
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

static zend_class_entry *register_class_Crypto_PBKDF2(zend_class_entry *class_entry_Crypto_KDF)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "PBKDF2", class_Crypto_PBKDF2_methods);
#if (PHP_VERSION_ID >= 80400)
	class_entry = zend_register_internal_class_with_flags(&ce, class_entry_Crypto_KDF, ZEND_ACC_FINAL);
#else
	class_entry = zend_register_internal_class_ex(&ce, class_entry_Crypto_KDF);
	class_entry->ce_flags |= ZEND_ACC_FINAL;
#endif

	return class_entry;
}
