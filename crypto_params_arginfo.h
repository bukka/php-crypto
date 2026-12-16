/* This is a generated file, edit crypto_params.stub.php instead.
 * Stub hash: 9df553fec9e1cbfa63321601cd1c949c2af3f741 */

ZEND_BEGIN_ARG_INFO_EX(arginfo_class_Crypto_Param___construct, 0, 0, 0)
ZEND_END_ARG_INFO()

ZEND_METHOD(Crypto_Param, __construct);

static const zend_function_entry class_Crypto_Param_methods[] = {
	ZEND_ME(Crypto_Param, __construct, arginfo_class_Crypto_Param___construct, ZEND_ACC_PRIVATE)
	ZEND_FE_END
};

static zend_class_entry *register_class_Crypto_Param(void)
{
	zend_class_entry ce, *class_entry;

	INIT_NS_CLASS_ENTRY(ce, "Crypto", "Param", class_Crypto_Param_methods);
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

	zval const_DIGEST_value;
	zend_string *const_DIGEST_value_str = zend_string_init(OSSL_ALG_PARAM_DIGEST, strlen(OSSL_ALG_PARAM_DIGEST), 1);
	ZVAL_STR(&const_DIGEST_value, const_DIGEST_value_str);
	zend_string *const_DIGEST_name = zend_string_init_interned("DIGEST", sizeof("DIGEST") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_DIGEST_name, &const_DIGEST_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_DIGEST_name, true);

	zval const_CIPHER_value;
	zend_string *const_CIPHER_value_str = zend_string_init(OSSL_ALG_PARAM_CIPHER, strlen(OSSL_ALG_PARAM_CIPHER), 1);
	ZVAL_STR(&const_CIPHER_value, const_CIPHER_value_str);
	zend_string *const_CIPHER_name = zend_string_init_interned("CIPHER", sizeof("CIPHER") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_CIPHER_name, &const_CIPHER_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_CIPHER_name, true);

	zval const_PROPERTIES_value;
	zend_string *const_PROPERTIES_value_str = zend_string_init(OSSL_ALG_PARAM_PROPERTIES, strlen(OSSL_ALG_PARAM_PROPERTIES), 1);
	ZVAL_STR(&const_PROPERTIES_value, const_PROPERTIES_value_str);
	zend_string *const_PROPERTIES_name = zend_string_init_interned("PROPERTIES", sizeof("PROPERTIES") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PROPERTIES_name, &const_PROPERTIES_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PROPERTIES_name, true);

	zval const_SIZE_value;
	zend_string *const_SIZE_value_str = zend_string_init(OSSL_MAC_PARAM_SIZE, strlen(OSSL_MAC_PARAM_SIZE), 1);
	ZVAL_STR(&const_SIZE_value, const_SIZE_value_str);
	zend_string *const_SIZE_name = zend_string_init_interned("SIZE", sizeof("SIZE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SIZE_name, &const_SIZE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SIZE_name, true);

	zval const_SEED_value;
	zend_string *const_SEED_value_str = zend_string_init(OSSL_KDF_PARAM_SEED, strlen(OSSL_KDF_PARAM_SEED), 1);
	ZVAL_STR(&const_SEED_value, const_SEED_value_str);
	zend_string *const_SEED_name = zend_string_init_interned("SEED", sizeof("SEED") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SEED_name, &const_SEED_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SEED_name, true);

	zval const_KEY_value;
	zend_string *const_KEY_value_str = zend_string_init(OSSL_KDF_PARAM_KEY, strlen(OSSL_KDF_PARAM_KEY), 1);
	ZVAL_STR(&const_KEY_value, const_KEY_value_str);
	zend_string *const_KEY_name = zend_string_init_interned("KEY", sizeof("KEY") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KEY_name, &const_KEY_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KEY_name, true);

	zval const_PASSWORD_value;
	zend_string *const_PASSWORD_value_str = zend_string_init(OSSL_KDF_PARAM_PASSWORD, strlen(OSSL_KDF_PARAM_PASSWORD), 1);
	ZVAL_STR(&const_PASSWORD_value, const_PASSWORD_value_str);
	zend_string *const_PASSWORD_name = zend_string_init_interned("PASSWORD", sizeof("PASSWORD") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PASSWORD_name, &const_PASSWORD_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PASSWORD_name, true);

	zval const_SALT_value;
	zend_string *const_SALT_value_str = zend_string_init(OSSL_KDF_PARAM_SALT, strlen(OSSL_KDF_PARAM_SALT), 1);
	ZVAL_STR(&const_SALT_value, const_SALT_value_str);
	zend_string *const_SALT_name = zend_string_init_interned("SALT", sizeof("SALT") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SALT_name, &const_SALT_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SALT_name, true);

	zval const_INFO_value;
	zend_string *const_INFO_value_str = zend_string_init(OSSL_KDF_PARAM_INFO, strlen(OSSL_KDF_PARAM_INFO), 1);
	ZVAL_STR(&const_INFO_value, const_INFO_value_str);
	zend_string *const_INFO_name = zend_string_init_interned("INFO", sizeof("INFO") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_INFO_name, &const_INFO_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_INFO_name, true);

	zval const_ITER_value;
	zend_string *const_ITER_value_str = zend_string_init(OSSL_KDF_PARAM_ITER, strlen(OSSL_KDF_PARAM_ITER), 1);
	ZVAL_STR(&const_ITER_value, const_ITER_value_str);
	zend_string *const_ITER_name = zend_string_init_interned("ITER", sizeof("ITER") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_ITER_name, &const_ITER_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_ITER_name, true);

	zval const_SECRET_value;
	zend_string *const_SECRET_value_str = zend_string_init(OSSL_KDF_PARAM_SECRET, strlen(OSSL_KDF_PARAM_SECRET), 1);
	ZVAL_STR(&const_SECRET_value, const_SECRET_value_str);
	zend_string *const_SECRET_name = zend_string_init_interned("SECRET", sizeof("SECRET") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SECRET_name, &const_SECRET_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SECRET_name, true);

	zval const_UKM_value;
	zend_string *const_UKM_value_str = zend_string_init(OSSL_KDF_PARAM_UKM, strlen(OSSL_KDF_PARAM_UKM), 1);
	ZVAL_STR(&const_UKM_value, const_UKM_value_str);
	zend_string *const_UKM_name = zend_string_init_interned("UKM", sizeof("UKM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_UKM_name, &const_UKM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_UKM_name, true);

	zval const_MODE_value;
	zend_string *const_MODE_value_str = zend_string_init(OSSL_KDF_PARAM_MODE, strlen(OSSL_KDF_PARAM_MODE), 1);
	ZVAL_STR(&const_MODE_value, const_MODE_value_str);
	zend_string *const_MODE_name = zend_string_init_interned("MODE", sizeof("MODE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_name, &const_MODE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_name, true);

	zval const_MODE_EXTRACT_AND_EXPAND_value;
	zend_string *const_MODE_EXTRACT_AND_EXPAND_value_str = zend_string_init("EXTRACT_AND_EXPAND", strlen("EXTRACT_AND_EXPAND"), 1);
	ZVAL_STR(&const_MODE_EXTRACT_AND_EXPAND_value, const_MODE_EXTRACT_AND_EXPAND_value_str);
	zend_string *const_MODE_EXTRACT_AND_EXPAND_name = zend_string_init_interned("MODE_EXTRACT_AND_EXPAND", sizeof("MODE_EXTRACT_AND_EXPAND") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_EXTRACT_AND_EXPAND_name, &const_MODE_EXTRACT_AND_EXPAND_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_EXTRACT_AND_EXPAND_name, true);

	zval const_MODE_EXTRACT_ONLY_value;
	zend_string *const_MODE_EXTRACT_ONLY_value_str = zend_string_init("EXTRACT_ONLY", strlen("EXTRACT_ONLY"), 1);
	ZVAL_STR(&const_MODE_EXTRACT_ONLY_value, const_MODE_EXTRACT_ONLY_value_str);
	zend_string *const_MODE_EXTRACT_ONLY_name = zend_string_init_interned("MODE_EXTRACT_ONLY", sizeof("MODE_EXTRACT_ONLY") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_EXTRACT_ONLY_name, &const_MODE_EXTRACT_ONLY_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_EXTRACT_ONLY_name, true);

	zval const_MODE_EXPAND_ONLY_value;
	zend_string *const_MODE_EXPAND_ONLY_value_str = zend_string_init("EXPAND_ONLY", strlen("EXPAND_ONLY"), 1);
	ZVAL_STR(&const_MODE_EXPAND_ONLY_value, const_MODE_EXPAND_ONLY_value_str);
	zend_string *const_MODE_EXPAND_ONLY_name = zend_string_init_interned("MODE_EXPAND_ONLY", sizeof("MODE_EXPAND_ONLY") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MODE_EXPAND_ONLY_name, &const_MODE_EXPAND_ONLY_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MODE_EXPAND_ONLY_name, true);

	zval const_SCRYPT_N_value;
	zend_string *const_SCRYPT_N_value_str = zend_string_init(OSSL_KDF_PARAM_SCRYPT_N, strlen(OSSL_KDF_PARAM_SCRYPT_N), 1);
	ZVAL_STR(&const_SCRYPT_N_value, const_SCRYPT_N_value_str);
	zend_string *const_SCRYPT_N_name = zend_string_init_interned("SCRYPT_N", sizeof("SCRYPT_N") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SCRYPT_N_name, &const_SCRYPT_N_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SCRYPT_N_name, true);

	zval const_SCRYPT_R_value;
	zend_string *const_SCRYPT_R_value_str = zend_string_init(OSSL_KDF_PARAM_SCRYPT_R, strlen(OSSL_KDF_PARAM_SCRYPT_R), 1);
	ZVAL_STR(&const_SCRYPT_R_value, const_SCRYPT_R_value_str);
	zend_string *const_SCRYPT_R_name = zend_string_init_interned("SCRYPT_R", sizeof("SCRYPT_R") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SCRYPT_R_name, &const_SCRYPT_R_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SCRYPT_R_name, true);

	zval const_SCRYPT_P_value;
	zend_string *const_SCRYPT_P_value_str = zend_string_init(OSSL_KDF_PARAM_SCRYPT_P, strlen(OSSL_KDF_PARAM_SCRYPT_P), 1);
	ZVAL_STR(&const_SCRYPT_P_value, const_SCRYPT_P_value_str);
	zend_string *const_SCRYPT_P_name = zend_string_init_interned("SCRYPT_P", sizeof("SCRYPT_P") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SCRYPT_P_name, &const_SCRYPT_P_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SCRYPT_P_name, true);

	zval const_SCRYPT_MAXMEM_value;
	zend_string *const_SCRYPT_MAXMEM_value_str = zend_string_init(OSSL_KDF_PARAM_SCRYPT_MAXMEM, strlen(OSSL_KDF_PARAM_SCRYPT_MAXMEM), 1);
	ZVAL_STR(&const_SCRYPT_MAXMEM_value, const_SCRYPT_MAXMEM_value_str);
	zend_string *const_SCRYPT_MAXMEM_name = zend_string_init_interned("SCRYPT_MAXMEM", sizeof("SCRYPT_MAXMEM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SCRYPT_MAXMEM_name, &const_SCRYPT_MAXMEM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SCRYPT_MAXMEM_name, true);

	zval const_ARGON2_AD_value;
	zend_string *const_ARGON2_AD_value_str = zend_string_init("ad", strlen("ad"), 1);
	ZVAL_STR(&const_ARGON2_AD_value, const_ARGON2_AD_value_str);
	zend_string *const_ARGON2_AD_name = zend_string_init_interned("ARGON2_AD", sizeof("ARGON2_AD") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_ARGON2_AD_name, &const_ARGON2_AD_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_ARGON2_AD_name, true);

	zval const_ARGON2_LANES_value;
	zend_string *const_ARGON2_LANES_value_str = zend_string_init("lanes", strlen("lanes"), 1);
	ZVAL_STR(&const_ARGON2_LANES_value, const_ARGON2_LANES_value_str);
	zend_string *const_ARGON2_LANES_name = zend_string_init_interned("ARGON2_LANES", sizeof("ARGON2_LANES") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_ARGON2_LANES_name, &const_ARGON2_LANES_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_ARGON2_LANES_name, true);

	zval const_ARGON2_MEMCOST_value;
	zend_string *const_ARGON2_MEMCOST_value_str = zend_string_init("memcost", strlen("memcost"), 1);
	ZVAL_STR(&const_ARGON2_MEMCOST_value, const_ARGON2_MEMCOST_value_str);
	zend_string *const_ARGON2_MEMCOST_name = zend_string_init_interned("ARGON2_MEMCOST", sizeof("ARGON2_MEMCOST") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_ARGON2_MEMCOST_name, &const_ARGON2_MEMCOST_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_ARGON2_MEMCOST_name, true);

	zval const_THREADS_value;
	zend_string *const_THREADS_value_str = zend_string_init("threads", strlen("threads"), 1);
	ZVAL_STR(&const_THREADS_value, const_THREADS_value_str);
	zend_string *const_THREADS_name = zend_string_init_interned("THREADS", sizeof("THREADS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_THREADS_name, &const_THREADS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_THREADS_name, true);

	zval const_IV_value;
	zend_string *const_IV_value_str = zend_string_init(OSSL_MAC_PARAM_IV, strlen(OSSL_MAC_PARAM_IV), 1);
	ZVAL_STR(&const_IV_value, const_IV_value_str);
	zend_string *const_IV_name = zend_string_init_interned("IV", sizeof("IV") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_IV_name, &const_IV_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_IV_name, true);

	zval const_CUSTOM_value;
	zend_string *const_CUSTOM_value_str = zend_string_init(OSSL_MAC_PARAM_CUSTOM, strlen(OSSL_MAC_PARAM_CUSTOM), 1);
	ZVAL_STR(&const_CUSTOM_value, const_CUSTOM_value_str);
	zend_string *const_CUSTOM_name = zend_string_init_interned("CUSTOM", sizeof("CUSTOM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_CUSTOM_name, &const_CUSTOM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_CUSTOM_name, true);

	zval const_XOF_value;
	zend_string *const_XOF_value_str = zend_string_init(OSSL_MAC_PARAM_XOF, strlen(OSSL_MAC_PARAM_XOF), 1);
	ZVAL_STR(&const_XOF_value, const_XOF_value_str);
	zend_string *const_XOF_name = zend_string_init_interned("XOF", sizeof("XOF") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_XOF_name, &const_XOF_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_XOF_name, true);

	zval const_PUB_value;
	zend_string *const_PUB_value_str = zend_string_init(OSSL_PKEY_PARAM_PUB_KEY, strlen(OSSL_PKEY_PARAM_PUB_KEY), 1);
	ZVAL_STR(&const_PUB_value, const_PUB_value_str);
	zend_string *const_PUB_name = zend_string_init_interned("PUB", sizeof("PUB") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PUB_name, &const_PUB_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PUB_name, true);

	zval const_PRIV_value;
	zend_string *const_PRIV_value_str = zend_string_init(OSSL_PKEY_PARAM_PRIV_KEY, strlen(OSSL_PKEY_PARAM_PRIV_KEY), 1);
	ZVAL_STR(&const_PRIV_value, const_PRIV_value_str);
	zend_string *const_PRIV_name = zend_string_init_interned("PRIV", sizeof("PRIV") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PRIV_name, &const_PRIV_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PRIV_name, true);

	zval const_ENCODED_PUB_KEY_value;
	zend_string *const_ENCODED_PUB_KEY_value_str = zend_string_init(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, strlen(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY), 1);
	ZVAL_STR(&const_ENCODED_PUB_KEY_value, const_ENCODED_PUB_KEY_value_str);
	zend_string *const_ENCODED_PUB_KEY_name = zend_string_init_interned("ENCODED_PUB_KEY", sizeof("ENCODED_PUB_KEY") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_ENCODED_PUB_KEY_name, &const_ENCODED_PUB_KEY_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_ENCODED_PUB_KEY_name, true);

	zval const_BITS_value;
	zend_string *const_BITS_value_str = zend_string_init(OSSL_PKEY_PARAM_BITS, strlen(OSSL_PKEY_PARAM_BITS), 1);
	ZVAL_STR(&const_BITS_value, const_BITS_value_str);
	zend_string *const_BITS_name = zend_string_init_interned("BITS", sizeof("BITS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_BITS_name, &const_BITS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_BITS_name, true);

	zval const_GROUP_value;
	zend_string *const_GROUP_value_str = zend_string_init(OSSL_PKEY_PARAM_GROUP_NAME, strlen(OSSL_PKEY_PARAM_GROUP_NAME), 1);
	ZVAL_STR(&const_GROUP_value, const_GROUP_value_str);
	zend_string *const_GROUP_name = zend_string_init_interned("GROUP", sizeof("GROUP") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_GROUP_name, &const_GROUP_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_GROUP_name, true);

	zval const_DHKEM_IKM_value;
	zend_string *const_DHKEM_IKM_value_str = zend_string_init("dhkem-ikm", strlen("dhkem-ikm"), 1);
	ZVAL_STR(&const_DHKEM_IKM_value, const_DHKEM_IKM_value_str);
	zend_string *const_DHKEM_IKM_name = zend_string_init_interned("DHKEM_IKM", sizeof("DHKEM_IKM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_DHKEM_IKM_name, &const_DHKEM_IKM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_DHKEM_IKM_name, true);

	zval const_RSA_N_value;
	zend_string *const_RSA_N_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_N, strlen(OSSL_PKEY_PARAM_RSA_N), 1);
	ZVAL_STR(&const_RSA_N_value, const_RSA_N_value_str);
	zend_string *const_RSA_N_name = zend_string_init_interned("RSA_N", sizeof("RSA_N") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_N_name, &const_RSA_N_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_N_name, true);

	zval const_RSA_E_value;
	zend_string *const_RSA_E_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_E, strlen(OSSL_PKEY_PARAM_RSA_E), 1);
	ZVAL_STR(&const_RSA_E_value, const_RSA_E_value_str);
	zend_string *const_RSA_E_name = zend_string_init_interned("RSA_E", sizeof("RSA_E") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_E_name, &const_RSA_E_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_E_name, true);

	zval const_RSA_D_value;
	zend_string *const_RSA_D_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_D, strlen(OSSL_PKEY_PARAM_RSA_D), 1);
	ZVAL_STR(&const_RSA_D_value, const_RSA_D_value_str);
	zend_string *const_RSA_D_name = zend_string_init_interned("RSA_D", sizeof("RSA_D") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_D_name, &const_RSA_D_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_D_name, true);

	zval const_RSA_FACTOR1_value;
	zend_string *const_RSA_FACTOR1_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_FACTOR1, strlen(OSSL_PKEY_PARAM_RSA_FACTOR1), 1);
	ZVAL_STR(&const_RSA_FACTOR1_value, const_RSA_FACTOR1_value_str);
	zend_string *const_RSA_FACTOR1_name = zend_string_init_interned("RSA_FACTOR1", sizeof("RSA_FACTOR1") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_FACTOR1_name, &const_RSA_FACTOR1_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_FACTOR1_name, true);

	zval const_RSA_FACTOR2_value;
	zend_string *const_RSA_FACTOR2_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_FACTOR2, strlen(OSSL_PKEY_PARAM_RSA_FACTOR2), 1);
	ZVAL_STR(&const_RSA_FACTOR2_value, const_RSA_FACTOR2_value_str);
	zend_string *const_RSA_FACTOR2_name = zend_string_init_interned("RSA_FACTOR2", sizeof("RSA_FACTOR2") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_FACTOR2_name, &const_RSA_FACTOR2_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_FACTOR2_name, true);

	zval const_RSA_EXPONENT1_value;
	zend_string *const_RSA_EXPONENT1_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_EXPONENT1, strlen(OSSL_PKEY_PARAM_RSA_EXPONENT1), 1);
	ZVAL_STR(&const_RSA_EXPONENT1_value, const_RSA_EXPONENT1_value_str);
	zend_string *const_RSA_EXPONENT1_name = zend_string_init_interned("RSA_EXPONENT1", sizeof("RSA_EXPONENT1") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_EXPONENT1_name, &const_RSA_EXPONENT1_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_EXPONENT1_name, true);

	zval const_RSA_EXPONENT2_value;
	zend_string *const_RSA_EXPONENT2_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_EXPONENT2, strlen(OSSL_PKEY_PARAM_RSA_EXPONENT2), 1);
	ZVAL_STR(&const_RSA_EXPONENT2_value, const_RSA_EXPONENT2_value_str);
	zend_string *const_RSA_EXPONENT2_name = zend_string_init_interned("RSA_EXPONENT2", sizeof("RSA_EXPONENT2") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_EXPONENT2_name, &const_RSA_EXPONENT2_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_EXPONENT2_name, true);

	zval const_RSA_COEFFICIENT1_value;
	zend_string *const_RSA_COEFFICIENT1_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, strlen(OSSL_PKEY_PARAM_RSA_COEFFICIENT1), 1);
	ZVAL_STR(&const_RSA_COEFFICIENT1_value, const_RSA_COEFFICIENT1_value_str);
	zend_string *const_RSA_COEFFICIENT1_name = zend_string_init_interned("RSA_COEFFICIENT1", sizeof("RSA_COEFFICIENT1") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_COEFFICIENT1_name, &const_RSA_COEFFICIENT1_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_COEFFICIENT1_name, true);

	zval const_RSA_PRIMES_value;
	zend_string *const_RSA_PRIMES_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_PRIMES, strlen(OSSL_PKEY_PARAM_RSA_PRIMES), 1);
	ZVAL_STR(&const_RSA_PRIMES_value, const_RSA_PRIMES_value_str);
	zend_string *const_RSA_PRIMES_name = zend_string_init_interned("RSA_PRIMES", sizeof("RSA_PRIMES") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_RSA_PRIMES_name, &const_RSA_PRIMES_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_RSA_PRIMES_name, true);

	zval const_MGF1_DIGEST_value;
	zend_string *const_MGF1_DIGEST_value_str = zend_string_init(OSSL_PKEY_PARAM_MGF1_DIGEST, strlen(OSSL_PKEY_PARAM_MGF1_DIGEST), 1);
	ZVAL_STR(&const_MGF1_DIGEST_value, const_MGF1_DIGEST_value_str);
	zend_string *const_MGF1_DIGEST_name = zend_string_init_interned("MGF1_DIGEST", sizeof("MGF1_DIGEST") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MGF1_DIGEST_name, &const_MGF1_DIGEST_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MGF1_DIGEST_name, true);

	zval const_SALTLEN_value;
	zend_string *const_SALTLEN_value_str = zend_string_init(OSSL_PKEY_PARAM_RSA_PSS_SALTLEN, strlen(OSSL_PKEY_PARAM_RSA_PSS_SALTLEN), 1);
	ZVAL_STR(&const_SALTLEN_value, const_SALTLEN_value_str);
	zend_string *const_SALTLEN_name = zend_string_init_interned("SALTLEN", sizeof("SALTLEN") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SALTLEN_name, &const_SALTLEN_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SALTLEN_name, true);

	zval const_EC_PUB_X_value;
	zend_string *const_EC_PUB_X_value_str = zend_string_init(OSSL_PKEY_PARAM_EC_PUB_X, strlen(OSSL_PKEY_PARAM_EC_PUB_X), 1);
	ZVAL_STR(&const_EC_PUB_X_value, const_EC_PUB_X_value_str);
	zend_string *const_EC_PUB_X_name = zend_string_init_interned("EC_PUB_X", sizeof("EC_PUB_X") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EC_PUB_X_name, &const_EC_PUB_X_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EC_PUB_X_name, true);

	zval const_EC_PUB_Y_value;
	zend_string *const_EC_PUB_Y_value_str = zend_string_init(OSSL_PKEY_PARAM_EC_PUB_Y, strlen(OSSL_PKEY_PARAM_EC_PUB_Y), 1);
	ZVAL_STR(&const_EC_PUB_Y_value, const_EC_PUB_Y_value_str);
	zend_string *const_EC_PUB_Y_name = zend_string_init_interned("EC_PUB_Y", sizeof("EC_PUB_Y") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EC_PUB_Y_name, &const_EC_PUB_Y_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EC_PUB_Y_name, true);

	zval const_EC_ENCODING_value;
	zend_string *const_EC_ENCODING_value_str = zend_string_init(OSSL_PKEY_PARAM_EC_ENCODING, strlen(OSSL_PKEY_PARAM_EC_ENCODING), 1);
	ZVAL_STR(&const_EC_ENCODING_value, const_EC_ENCODING_value_str);
	zend_string *const_EC_ENCODING_name = zend_string_init_interned("EC_ENCODING", sizeof("EC_ENCODING") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EC_ENCODING_name, &const_EC_ENCODING_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EC_ENCODING_name, true);

	zval const_EC_POINT_FORMAT_value;
	zend_string *const_EC_POINT_FORMAT_value_str = zend_string_init(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, strlen(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT), 1);
	ZVAL_STR(&const_EC_POINT_FORMAT_value, const_EC_POINT_FORMAT_value_str);
	zend_string *const_EC_POINT_FORMAT_name = zend_string_init_interned("EC_POINT_FORMAT", sizeof("EC_POINT_FORMAT") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EC_POINT_FORMAT_name, &const_EC_POINT_FORMAT_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EC_POINT_FORMAT_name, true);

	zval const_FFC_P_value;
	zend_string *const_FFC_P_value_str = zend_string_init(OSSL_PKEY_PARAM_FFC_P, strlen(OSSL_PKEY_PARAM_FFC_P), 1);
	ZVAL_STR(&const_FFC_P_value, const_FFC_P_value_str);
	zend_string *const_FFC_P_name = zend_string_init_interned("FFC_P", sizeof("FFC_P") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_FFC_P_name, &const_FFC_P_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_FFC_P_name, true);

	zval const_FFC_Q_value;
	zend_string *const_FFC_Q_value_str = zend_string_init(OSSL_PKEY_PARAM_FFC_Q, strlen(OSSL_PKEY_PARAM_FFC_Q), 1);
	ZVAL_STR(&const_FFC_Q_value, const_FFC_Q_value_str);
	zend_string *const_FFC_Q_name = zend_string_init_interned("FFC_Q", sizeof("FFC_Q") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_FFC_Q_name, &const_FFC_Q_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_FFC_Q_name, true);

	zval const_FFC_G_value;
	zend_string *const_FFC_G_value_str = zend_string_init(OSSL_PKEY_PARAM_FFC_G, strlen(OSSL_PKEY_PARAM_FFC_G), 1);
	ZVAL_STR(&const_FFC_G_value, const_FFC_G_value_str);
	zend_string *const_FFC_G_name = zend_string_init_interned("FFC_G", sizeof("FFC_G") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_FFC_G_name, &const_FFC_G_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_FFC_G_name, true);

	zval const_FFC_PBITS_value;
	zend_string *const_FFC_PBITS_value_str = zend_string_init(OSSL_PKEY_PARAM_FFC_PBITS, strlen(OSSL_PKEY_PARAM_FFC_PBITS), 1);
	ZVAL_STR(&const_FFC_PBITS_value, const_FFC_PBITS_value_str);
	zend_string *const_FFC_PBITS_name = zend_string_init_interned("FFC_PBITS", sizeof("FFC_PBITS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_FFC_PBITS_name, &const_FFC_PBITS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_FFC_PBITS_name, true);

	zval const_FFC_QBITS_value;
	zend_string *const_FFC_QBITS_value_str = zend_string_init(OSSL_PKEY_PARAM_FFC_QBITS, strlen(OSSL_PKEY_PARAM_FFC_QBITS), 1);
	ZVAL_STR(&const_FFC_QBITS_value, const_FFC_QBITS_value_str);
	zend_string *const_FFC_QBITS_name = zend_string_init_interned("FFC_QBITS", sizeof("FFC_QBITS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_FFC_QBITS_name, &const_FFC_QBITS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_FFC_QBITS_name, true);

	zval const_FFC_TYPE_value;
	zend_string *const_FFC_TYPE_value_str = zend_string_init(OSSL_PKEY_PARAM_FFC_TYPE, strlen(OSSL_PKEY_PARAM_FFC_TYPE), 1);
	ZVAL_STR(&const_FFC_TYPE_value, const_FFC_TYPE_value_str);
	zend_string *const_FFC_TYPE_name = zend_string_init_interned("FFC_TYPE", sizeof("FFC_TYPE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_FFC_TYPE_name, &const_FFC_TYPE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_FFC_TYPE_name, true);

	zval const_DH_GENERATOR_value;
	zend_string *const_DH_GENERATOR_value_str = zend_string_init(OSSL_PKEY_PARAM_DH_GENERATOR, strlen(OSSL_PKEY_PARAM_DH_GENERATOR), 1);
	ZVAL_STR(&const_DH_GENERATOR_value, const_DH_GENERATOR_value_str);
	zend_string *const_DH_GENERATOR_name = zend_string_init_interned("DH_GENERATOR", sizeof("DH_GENERATOR") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_DH_GENERATOR_name, &const_DH_GENERATOR_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_DH_GENERATOR_name, true);

	zval const_DH_PRIV_LEN_value;
	zend_string *const_DH_PRIV_LEN_value_str = zend_string_init(OSSL_PKEY_PARAM_DH_PRIV_LEN, strlen(OSSL_PKEY_PARAM_DH_PRIV_LEN), 1);
	ZVAL_STR(&const_DH_PRIV_LEN_value, const_DH_PRIV_LEN_value_str);
	zend_string *const_DH_PRIV_LEN_name = zend_string_init_interned("DH_PRIV_LEN", sizeof("DH_PRIV_LEN") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_DH_PRIV_LEN_name, &const_DH_PRIV_LEN_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_DH_PRIV_LEN_name, true);

	zval const_DH_PAD_value;
	zend_string *const_DH_PAD_value_str = zend_string_init(OSSL_EXCHANGE_PARAM_PAD, strlen(OSSL_EXCHANGE_PARAM_PAD), 1);
	ZVAL_STR(&const_DH_PAD_value, const_DH_PAD_value_str);
	zend_string *const_DH_PAD_name = zend_string_init_interned("DH_PAD", sizeof("DH_PAD") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_DH_PAD_name, &const_DH_PAD_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_DH_PAD_name, true);

	zval const_ECDH_COFACTOR_MODE_value;
	zend_string *const_ECDH_COFACTOR_MODE_value_str = zend_string_init(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, strlen(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE), 1);
	ZVAL_STR(&const_ECDH_COFACTOR_MODE_value, const_ECDH_COFACTOR_MODE_value_str);
	zend_string *const_ECDH_COFACTOR_MODE_name = zend_string_init_interned("ECDH_COFACTOR_MODE", sizeof("ECDH_COFACTOR_MODE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_ECDH_COFACTOR_MODE_name, &const_ECDH_COFACTOR_MODE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_ECDH_COFACTOR_MODE_name, true);

	zval const_KDF_TYPE_value;
	zend_string *const_KDF_TYPE_value_str = zend_string_init(OSSL_EXCHANGE_PARAM_KDF_TYPE, strlen(OSSL_EXCHANGE_PARAM_KDF_TYPE), 1);
	ZVAL_STR(&const_KDF_TYPE_value, const_KDF_TYPE_value_str);
	zend_string *const_KDF_TYPE_name = zend_string_init_interned("KDF_TYPE", sizeof("KDF_TYPE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_TYPE_name, &const_KDF_TYPE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_TYPE_name, true);

	zval const_KDF_TYPE_X963_value;
	zend_string *const_KDF_TYPE_X963_value_str = zend_string_init(OSSL_KDF_NAME_X963KDF, strlen(OSSL_KDF_NAME_X963KDF), 1);
	ZVAL_STR(&const_KDF_TYPE_X963_value, const_KDF_TYPE_X963_value_str);
	zend_string *const_KDF_TYPE_X963_name = zend_string_init_interned("KDF_TYPE_X963", sizeof("KDF_TYPE_X963") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_TYPE_X963_name, &const_KDF_TYPE_X963_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_TYPE_X963_name, true);

	zval const_KDF_TYPE_X942_value;
	zend_string *const_KDF_TYPE_X942_value_str = zend_string_init(OSSL_KDF_NAME_X942KDF_ASN1, strlen(OSSL_KDF_NAME_X942KDF_ASN1), 1);
	ZVAL_STR(&const_KDF_TYPE_X942_value, const_KDF_TYPE_X942_value_str);
	zend_string *const_KDF_TYPE_X942_name = zend_string_init_interned("KDF_TYPE_X942", sizeof("KDF_TYPE_X942") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_TYPE_X942_name, &const_KDF_TYPE_X942_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_TYPE_X942_name, true);

	zval const_KDF_DIGEST_value;
	zend_string *const_KDF_DIGEST_value_str = zend_string_init(OSSL_EXCHANGE_PARAM_KDF_DIGEST, strlen(OSSL_EXCHANGE_PARAM_KDF_DIGEST), 1);
	ZVAL_STR(&const_KDF_DIGEST_value, const_KDF_DIGEST_value_str);
	zend_string *const_KDF_DIGEST_name = zend_string_init_interned("KDF_DIGEST", sizeof("KDF_DIGEST") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_DIGEST_name, &const_KDF_DIGEST_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_DIGEST_name, true);

	zval const_KDF_DIGEST_PROPS_value;
	zend_string *const_KDF_DIGEST_PROPS_value_str = zend_string_init(OSSL_EXCHANGE_PARAM_KDF_DIGEST_PROPS, strlen(OSSL_EXCHANGE_PARAM_KDF_DIGEST_PROPS), 1);
	ZVAL_STR(&const_KDF_DIGEST_PROPS_value, const_KDF_DIGEST_PROPS_value_str);
	zend_string *const_KDF_DIGEST_PROPS_name = zend_string_init_interned("KDF_DIGEST_PROPS", sizeof("KDF_DIGEST_PROPS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_DIGEST_PROPS_name, &const_KDF_DIGEST_PROPS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_DIGEST_PROPS_name, true);

	zval const_KDF_OUTLEN_value;
	zend_string *const_KDF_OUTLEN_value_str = zend_string_init(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, strlen(OSSL_EXCHANGE_PARAM_KDF_OUTLEN), 1);
	ZVAL_STR(&const_KDF_OUTLEN_value, const_KDF_OUTLEN_value_str);
	zend_string *const_KDF_OUTLEN_name = zend_string_init_interned("KDF_OUTLEN", sizeof("KDF_OUTLEN") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_OUTLEN_name, &const_KDF_OUTLEN_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_OUTLEN_name, true);

	zval const_KDF_UKM_value;
	zend_string *const_KDF_UKM_value_str = zend_string_init(OSSL_EXCHANGE_PARAM_KDF_UKM, strlen(OSSL_EXCHANGE_PARAM_KDF_UKM), 1);
	ZVAL_STR(&const_KDF_UKM_value, const_KDF_UKM_value_str);
	zend_string *const_KDF_UKM_name = zend_string_init_interned("KDF_UKM", sizeof("KDF_UKM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_UKM_name, &const_KDF_UKM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_UKM_name, true);

	zval const_KDF_CEK_ALG_value;
	zend_string *const_KDF_CEK_ALG_value_str = zend_string_init(OSSL_KDF_PARAM_CEK_ALG, strlen(OSSL_KDF_PARAM_CEK_ALG), 1);
	ZVAL_STR(&const_KDF_CEK_ALG_value, const_KDF_CEK_ALG_value_str);
	zend_string *const_KDF_CEK_ALG_name = zend_string_init_interned("KDF_CEK_ALG", sizeof("KDF_CEK_ALG") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KDF_CEK_ALG_name, &const_KDF_CEK_ALG_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KDF_CEK_ALG_name, true);

	zval const_KEM_OPERATION_value;
	zend_string *const_KEM_OPERATION_value_str = zend_string_init(OSSL_KEM_PARAM_OPERATION, strlen(OSSL_KEM_PARAM_OPERATION), 1);
	ZVAL_STR(&const_KEM_OPERATION_value, const_KEM_OPERATION_value_str);
	zend_string *const_KEM_OPERATION_name = zend_string_init_interned("KEM_OPERATION", sizeof("KEM_OPERATION") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KEM_OPERATION_name, &const_KEM_OPERATION_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KEM_OPERATION_name, true);

	zval const_KEM_OPERATION_RSASVE_value;
	zend_string *const_KEM_OPERATION_RSASVE_value_str = zend_string_init(OSSL_KEM_PARAM_OPERATION_RSASVE, strlen(OSSL_KEM_PARAM_OPERATION_RSASVE), 1);
	ZVAL_STR(&const_KEM_OPERATION_RSASVE_value, const_KEM_OPERATION_RSASVE_value_str);
	zend_string *const_KEM_OPERATION_RSASVE_name = zend_string_init_interned("KEM_OPERATION_RSASVE", sizeof("KEM_OPERATION_RSASVE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KEM_OPERATION_RSASVE_name, &const_KEM_OPERATION_RSASVE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KEM_OPERATION_RSASVE_name, true);

	zval const_KEM_OPERATION_DHKEM_value;
	zend_string *const_KEM_OPERATION_DHKEM_value_str = zend_string_init("DHKEM", strlen("DHKEM"), 1);
	ZVAL_STR(&const_KEM_OPERATION_DHKEM_value, const_KEM_OPERATION_DHKEM_value_str);
	zend_string *const_KEM_OPERATION_DHKEM_name = zend_string_init_interned("KEM_OPERATION_DHKEM", sizeof("KEM_OPERATION_DHKEM") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KEM_OPERATION_DHKEM_name, &const_KEM_OPERATION_DHKEM_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KEM_OPERATION_DHKEM_name, true);

	zval const_KEM_IKME_value;
	zend_string *const_KEM_IKME_value_str = zend_string_init("ikme", strlen("ikme"), 1);
	ZVAL_STR(&const_KEM_IKME_value, const_KEM_IKME_value_str);
	zend_string *const_KEM_IKME_name = zend_string_init_interned("KEM_IKME", sizeof("KEM_IKME") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_KEM_IKME_name, &const_KEM_IKME_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_KEM_IKME_name, true);

	zval const_PAD_MODE_value;
	zend_string *const_PAD_MODE_value_str = zend_string_init(OSSL_PKEY_PARAM_PAD_MODE, strlen(OSSL_PKEY_PARAM_PAD_MODE), 1);
	ZVAL_STR(&const_PAD_MODE_value, const_PAD_MODE_value_str);
	zend_string *const_PAD_MODE_name = zend_string_init_interned("PAD_MODE", sizeof("PAD_MODE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PAD_MODE_name, &const_PAD_MODE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PAD_MODE_name, true);

	zval const_PAD_MODE_PKCS1_value;
	zend_string *const_PAD_MODE_PKCS1_value_str = zend_string_init(OSSL_PKEY_RSA_PAD_MODE_PKCSV15, strlen(OSSL_PKEY_RSA_PAD_MODE_PKCSV15), 1);
	ZVAL_STR(&const_PAD_MODE_PKCS1_value, const_PAD_MODE_PKCS1_value_str);
	zend_string *const_PAD_MODE_PKCS1_name = zend_string_init_interned("PAD_MODE_PKCS1", sizeof("PAD_MODE_PKCS1") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PAD_MODE_PKCS1_name, &const_PAD_MODE_PKCS1_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PAD_MODE_PKCS1_name, true);

	zval const_PAD_MODE_PSS_value;
	zend_string *const_PAD_MODE_PSS_value_str = zend_string_init(OSSL_PKEY_RSA_PAD_MODE_PSS, strlen(OSSL_PKEY_RSA_PAD_MODE_PSS), 1);
	ZVAL_STR(&const_PAD_MODE_PSS_value, const_PAD_MODE_PSS_value_str);
	zend_string *const_PAD_MODE_PSS_name = zend_string_init_interned("PAD_MODE_PSS", sizeof("PAD_MODE_PSS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PAD_MODE_PSS_name, &const_PAD_MODE_PSS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PAD_MODE_PSS_name, true);

	zval const_SALTLEN_DIGEST_value;
	zend_string *const_SALTLEN_DIGEST_value_str = zend_string_init(OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST, strlen(OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST), 1);
	ZVAL_STR(&const_SALTLEN_DIGEST_value, const_SALTLEN_DIGEST_value_str);
	zend_string *const_SALTLEN_DIGEST_name = zend_string_init_interned("SALTLEN_DIGEST", sizeof("SALTLEN_DIGEST") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SALTLEN_DIGEST_name, &const_SALTLEN_DIGEST_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SALTLEN_DIGEST_name, true);

	zval const_SALTLEN_MAX_value;
	zend_string *const_SALTLEN_MAX_value_str = zend_string_init(OSSL_PKEY_RSA_PSS_SALT_LEN_MAX, strlen(OSSL_PKEY_RSA_PSS_SALT_LEN_MAX), 1);
	ZVAL_STR(&const_SALTLEN_MAX_value, const_SALTLEN_MAX_value_str);
	zend_string *const_SALTLEN_MAX_name = zend_string_init_interned("SALTLEN_MAX", sizeof("SALTLEN_MAX") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SALTLEN_MAX_name, &const_SALTLEN_MAX_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SALTLEN_MAX_name, true);

	zval const_SALTLEN_AUTO_value;
	zend_string *const_SALTLEN_AUTO_value_str = zend_string_init(OSSL_PKEY_RSA_PSS_SALT_LEN_AUTO, strlen(OSSL_PKEY_RSA_PSS_SALT_LEN_AUTO), 1);
	ZVAL_STR(&const_SALTLEN_AUTO_value, const_SALTLEN_AUTO_value_str);
	zend_string *const_SALTLEN_AUTO_name = zend_string_init_interned("SALTLEN_AUTO", sizeof("SALTLEN_AUTO") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SALTLEN_AUTO_name, &const_SALTLEN_AUTO_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SALTLEN_AUTO_name, true);

	zval const_SALTLEN_AUTO_DIGEST_MAX_value;
	zend_string *const_SALTLEN_AUTO_DIGEST_MAX_value_str = zend_string_init("auto-digestmax", strlen("auto-digestmax"), 1);
	ZVAL_STR(&const_SALTLEN_AUTO_DIGEST_MAX_value, const_SALTLEN_AUTO_DIGEST_MAX_value_str);
	zend_string *const_SALTLEN_AUTO_DIGEST_MAX_name = zend_string_init_interned("SALTLEN_AUTO_DIGEST_MAX", sizeof("SALTLEN_AUTO_DIGEST_MAX") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SALTLEN_AUTO_DIGEST_MAX_name, &const_SALTLEN_AUTO_DIGEST_MAX_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SALTLEN_AUTO_DIGEST_MAX_name, true);

	zval const_MGF1_PROPERTIES_value;
	zend_string *const_MGF1_PROPERTIES_value_str = zend_string_init(OSSL_PKEY_PARAM_MGF1_PROPERTIES, strlen(OSSL_PKEY_PARAM_MGF1_PROPERTIES), 1);
	ZVAL_STR(&const_MGF1_PROPERTIES_value, const_MGF1_PROPERTIES_value_str);
	zend_string *const_MGF1_PROPERTIES_name = zend_string_init_interned("MGF1_PROPERTIES", sizeof("MGF1_PROPERTIES") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MGF1_PROPERTIES_name, &const_MGF1_PROPERTIES_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MGF1_PROPERTIES_name, true);

	zval const_NONCE_TYPE_value;
	zend_string *const_NONCE_TYPE_value_str = zend_string_init("nonce-type", strlen("nonce-type"), 1);
	ZVAL_STR(&const_NONCE_TYPE_value, const_NONCE_TYPE_value_str);
	zend_string *const_NONCE_TYPE_name = zend_string_init_interned("NONCE_TYPE", sizeof("NONCE_TYPE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_NONCE_TYPE_name, &const_NONCE_TYPE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_NONCE_TYPE_name, true);

	zval const_SM2_DIST_ID_value;
	zend_string *const_SM2_DIST_ID_value_str = zend_string_init(OSSL_PKEY_PARAM_DIST_ID, strlen(OSSL_PKEY_PARAM_DIST_ID), 1);
	ZVAL_STR(&const_SM2_DIST_ID_value, const_SM2_DIST_ID_value_str);
	zend_string *const_SM2_DIST_ID_name = zend_string_init_interned("SM2_DIST_ID", sizeof("SM2_DIST_ID") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_SM2_DIST_ID_name, &const_SM2_DIST_ID_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_SM2_DIST_ID_name, true);

	zval const_EDDSA_INSTANCE_value;
	zend_string *const_EDDSA_INSTANCE_value_str = zend_string_init("instance", strlen("instance"), 1);
	ZVAL_STR(&const_EDDSA_INSTANCE_value, const_EDDSA_INSTANCE_value_str);
	zend_string *const_EDDSA_INSTANCE_name = zend_string_init_interned("EDDSA_INSTANCE", sizeof("EDDSA_INSTANCE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EDDSA_INSTANCE_name, &const_EDDSA_INSTANCE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EDDSA_INSTANCE_name, true);

	zval const_EDDSA_INSTANCE_ED25519CTX_value;
	zend_string *const_EDDSA_INSTANCE_ED25519CTX_value_str = zend_string_init("Ed25519ctx", strlen("Ed25519ctx"), 1);
	ZVAL_STR(&const_EDDSA_INSTANCE_ED25519CTX_value, const_EDDSA_INSTANCE_ED25519CTX_value_str);
	zend_string *const_EDDSA_INSTANCE_ED25519CTX_name = zend_string_init_interned("EDDSA_INSTANCE_ED25519CTX", sizeof("EDDSA_INSTANCE_ED25519CTX") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EDDSA_INSTANCE_ED25519CTX_name, &const_EDDSA_INSTANCE_ED25519CTX_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EDDSA_INSTANCE_ED25519CTX_name, true);

	zval const_EDDSA_INSTANCE_ED25519PH_value;
	zend_string *const_EDDSA_INSTANCE_ED25519PH_value_str = zend_string_init("Ed25519ph", strlen("Ed25519ph"), 1);
	ZVAL_STR(&const_EDDSA_INSTANCE_ED25519PH_value, const_EDDSA_INSTANCE_ED25519PH_value_str);
	zend_string *const_EDDSA_INSTANCE_ED25519PH_name = zend_string_init_interned("EDDSA_INSTANCE_ED25519PH", sizeof("EDDSA_INSTANCE_ED25519PH") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EDDSA_INSTANCE_ED25519PH_name, &const_EDDSA_INSTANCE_ED25519PH_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EDDSA_INSTANCE_ED25519PH_name, true);

	zval const_EDDSA_INSTANCE_ED448PH_value;
	zend_string *const_EDDSA_INSTANCE_ED448PH_value_str = zend_string_init("Ed448ph", strlen("Ed448ph"), 1);
	ZVAL_STR(&const_EDDSA_INSTANCE_ED448PH_value, const_EDDSA_INSTANCE_ED448PH_value_str);
	zend_string *const_EDDSA_INSTANCE_ED448PH_name = zend_string_init_interned("EDDSA_INSTANCE_ED448PH", sizeof("EDDSA_INSTANCE_ED448PH") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_EDDSA_INSTANCE_ED448PH_name, &const_EDDSA_INSTANCE_ED448PH_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_EDDSA_INSTANCE_ED448PH_name, true);

	zval const_CONTEXT_STRING_value;
	zend_string *const_CONTEXT_STRING_value_str = zend_string_init("context-string", strlen("context-string"), 1);
	ZVAL_STR(&const_CONTEXT_STRING_value, const_CONTEXT_STRING_value_str);
	zend_string *const_CONTEXT_STRING_name = zend_string_init_interned("CONTEXT_STRING", sizeof("CONTEXT_STRING") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_CONTEXT_STRING_name, &const_CONTEXT_STRING_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_CONTEXT_STRING_name, true);

	zval const_DETERMINISTIC_value;
	zend_string *const_DETERMINISTIC_value_str = zend_string_init("deterministic", strlen("deterministic"), 1);
	ZVAL_STR(&const_DETERMINISTIC_value, const_DETERMINISTIC_value_str);
	zend_string *const_DETERMINISTIC_name = zend_string_init_interned("DETERMINISTIC", sizeof("DETERMINISTIC") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_DETERMINISTIC_name, &const_DETERMINISTIC_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_DETERMINISTIC_name, true);

	zval const_MESSAGE_ENCODING_value;
	zend_string *const_MESSAGE_ENCODING_value_str = zend_string_init("message-encoding", strlen("message-encoding"), 1);
	ZVAL_STR(&const_MESSAGE_ENCODING_value, const_MESSAGE_ENCODING_value_str);
	zend_string *const_MESSAGE_ENCODING_name = zend_string_init_interned("MESSAGE_ENCODING", sizeof("MESSAGE_ENCODING") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MESSAGE_ENCODING_name, &const_MESSAGE_ENCODING_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MESSAGE_ENCODING_name, true);

	zval const_MU_value;
	zend_string *const_MU_value_str = zend_string_init("mu", strlen("mu"), 1);
	ZVAL_STR(&const_MU_value, const_MU_value_str);
	zend_string *const_MU_name = zend_string_init_interned("MU", sizeof("MU") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_MU_name, &const_MU_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_MU_name, true);

	zval const_TEST_ENTROPY_value;
	zend_string *const_TEST_ENTROPY_value_str = zend_string_init("test-entropy", strlen("test-entropy"), 1);
	ZVAL_STR(&const_TEST_ENTROPY_value, const_TEST_ENTROPY_value_str);
	zend_string *const_TEST_ENTROPY_name = zend_string_init_interned("TEST_ENTROPY", sizeof("TEST_ENTROPY") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_TEST_ENTROPY_name, &const_TEST_ENTROPY_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_TEST_ENTROPY_name, true);

	zval const_PAD_MODE_OAEP_value;
	zend_string *const_PAD_MODE_OAEP_value_str = zend_string_init(OSSL_PKEY_RSA_PAD_MODE_OAEP, strlen(OSSL_PKEY_RSA_PAD_MODE_OAEP), 1);
	ZVAL_STR(&const_PAD_MODE_OAEP_value, const_PAD_MODE_OAEP_value_str);
	zend_string *const_PAD_MODE_OAEP_name = zend_string_init_interned("PAD_MODE_OAEP", sizeof("PAD_MODE_OAEP") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PAD_MODE_OAEP_name, &const_PAD_MODE_OAEP_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PAD_MODE_OAEP_name, true);

	zval const_PAD_MODE_NONE_value;
	zend_string *const_PAD_MODE_NONE_value_str = zend_string_init(OSSL_PKEY_RSA_PAD_MODE_NONE, strlen(OSSL_PKEY_RSA_PAD_MODE_NONE), 1);
	ZVAL_STR(&const_PAD_MODE_NONE_value, const_PAD_MODE_NONE_value_str);
	zend_string *const_PAD_MODE_NONE_name = zend_string_init_interned("PAD_MODE_NONE", sizeof("PAD_MODE_NONE") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_PAD_MODE_NONE_name, &const_PAD_MODE_NONE_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_PAD_MODE_NONE_name, true);

	zval const_OAEP_LABEL_value;
	zend_string *const_OAEP_LABEL_value_str = zend_string_init(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, strlen(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL), 1);
	ZVAL_STR(&const_OAEP_LABEL_value, const_OAEP_LABEL_value_str);
	zend_string *const_OAEP_LABEL_name = zend_string_init_interned("OAEP_LABEL", sizeof("OAEP_LABEL") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_OAEP_LABEL_name, &const_OAEP_LABEL_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_OAEP_LABEL_name, true);

	zval const_OAEP_DIGEST_PROPS_value;
	zend_string *const_OAEP_DIGEST_PROPS_value_str = zend_string_init(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS, strlen(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS), 1);
	ZVAL_STR(&const_OAEP_DIGEST_PROPS_value, const_OAEP_DIGEST_PROPS_value_str);
	zend_string *const_OAEP_DIGEST_PROPS_name = zend_string_init_interned("OAEP_DIGEST_PROPS", sizeof("OAEP_DIGEST_PROPS") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_OAEP_DIGEST_PROPS_name, &const_OAEP_DIGEST_PROPS_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_OAEP_DIGEST_PROPS_name, true);

	zval const_IMPLICIT_REJECTION_value;
	zend_string *const_IMPLICIT_REJECTION_value_str = zend_string_init("implicit-rejection", strlen("implicit-rejection"), 1);
	ZVAL_STR(&const_IMPLICIT_REJECTION_value, const_IMPLICIT_REJECTION_value_str);
	zend_string *const_IMPLICIT_REJECTION_name = zend_string_init_interned("IMPLICIT_REJECTION", sizeof("IMPLICIT_REJECTION") - 1, true);
	zend_declare_class_constant_ex(class_entry, const_IMPLICIT_REJECTION_name, &const_IMPLICIT_REJECTION_value, ZEND_ACC_PUBLIC, NULL);
	zend_string_release_ex(const_IMPLICIT_REJECTION_name, true);

	return class_entry;
}
