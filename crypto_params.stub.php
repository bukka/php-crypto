<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/** @not-serializable */
final class Param
{
    /* Common */
    /**
     * @var string
     * @cvalue OSSL_ALG_PARAM_DIGEST
     */
    const DIGEST = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_ALG_PARAM_CIPHER
     */
    const CIPHER = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_ALG_PARAM_PROPERTIES
     */
    const PROPERTIES = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_MAC_PARAM_SIZE
     */
    const SIZE = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_SEED
     */
    const SEED = UNKNOWN;

    /* KDF */
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_KEY
     */
    const KEY = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_PASSWORD
     */
    const PASSWORD = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_SALT
     */
    const SALT = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_INFO
     */
    const INFO = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_ITER
     */
    const ITER = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_SECRET
     */
    const SECRET = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_UKM
     */
    const UKM = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_MODE
     */
    const MODE = UNKNOWN;
    /** @var string */
    const MODE_EXTRACT_AND_EXPAND = 'EXTRACT_AND_EXPAND';
    /** @var string */
    const MODE_EXTRACT_ONLY = 'EXTRACT_ONLY';
    /** @var string */
    const MODE_EXPAND_ONLY = 'EXPAND_ONLY';
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_SCRYPT_N
     */
    const SCRYPT_N = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_SCRYPT_R
     */
    const SCRYPT_R = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_SCRYPT_P
     */
    const SCRYPT_P = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_SCRYPT_MAXMEM
     */
    const SCRYPT_MAXMEM = UNKNOWN;
    /** @var string */
    const ARGON2_AD = 'ad';
    /** @var string */
    const ARGON2_LANES = 'lanes';
    /** @var string */
    const ARGON2_MEMCOST = 'memcost';
    /** @var string */
    const THREADS = 'threads';

    /* MAC */
    /**
     * @var string
     * @cvalue OSSL_MAC_PARAM_IV
     */
    const IV = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_MAC_PARAM_CUSTOM
     */
    const CUSTOM = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_MAC_PARAM_XOF
     */
    const XOF = UNKNOWN;

    /* Keys */
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_PUB_KEY
     */
    const PUB = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_PRIV_KEY
     */
    const PRIV = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY
     */
    const ENCODED_PUB_KEY = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_BITS
     */
    const BITS = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_GROUP_NAME
     */
    const GROUP = UNKNOWN;
    /** @var string */
    const DHKEM_IKM = 'dhkem-ikm';

    /* RSA keys */
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_N
     */
    const RSA_N = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_E
     */
    const RSA_E = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_D
     */
    const RSA_D = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_FACTOR1
     */
    const RSA_FACTOR1 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_FACTOR2
     */
    const RSA_FACTOR2 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_EXPONENT1
     */
    const RSA_EXPONENT1 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_EXPONENT2
     */
    const RSA_EXPONENT2 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_COEFFICIENT1
     */
    const RSA_COEFFICIENT1 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_PRIMES
     */
    const RSA_PRIMES = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_MGF1_DIGEST
     */
    const MGF1_DIGEST = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_RSA_PSS_SALTLEN
     */
    const SALTLEN = UNKNOWN;

    /* EC keys */
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_EC_PUB_X
     */
    const EC_PUB_X = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_EC_PUB_Y
     */
    const EC_PUB_Y = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_EC_ENCODING
     */
    const EC_ENCODING = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT
     */
    const EC_POINT_FORMAT = UNKNOWN;

    /* DH and DSA keys */
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_FFC_P
     */
    const FFC_P = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_FFC_Q
     */
    const FFC_Q = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_FFC_G
     */
    const FFC_G = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_FFC_PBITS
     */
    const FFC_PBITS = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_FFC_QBITS
     */
    const FFC_QBITS = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_FFC_TYPE
     */
    const FFC_TYPE = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_DH_GENERATOR
     */
    const DH_GENERATOR = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_DH_PRIV_LEN
     */
    const DH_PRIV_LEN = UNKNOWN;

    /* Deriving of the shared secret */
    /**
     * @var string
     * @cvalue OSSL_EXCHANGE_PARAM_PAD
     */
    const DH_PAD = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE
     */
    const ECDH_COFACTOR_MODE = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_EXCHANGE_PARAM_KDF_TYPE
     */
    const KDF_TYPE = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_NAME_X963KDF
     */
    const KDF_TYPE_X963 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_NAME_X942KDF_ASN1
     */
    const KDF_TYPE_X942 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_EXCHANGE_PARAM_KDF_DIGEST
     */
    const KDF_DIGEST = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_EXCHANGE_PARAM_KDF_DIGEST_PROPS
     */
    const KDF_DIGEST_PROPS = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_EXCHANGE_PARAM_KDF_OUTLEN
     */
    const KDF_OUTLEN = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_EXCHANGE_PARAM_KDF_UKM
     */
    const KDF_UKM = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KDF_PARAM_CEK_ALG
     */
    const KDF_CEK_ALG = UNKNOWN;

    /* Encapsulation of the shared secret */
    /**
     * @var string
     * @cvalue OSSL_KEM_PARAM_OPERATION
     */
    const KEM_OPERATION = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_KEM_PARAM_OPERATION_RSASVE
     */
    const KEM_OPERATION_RSASVE = UNKNOWN;
    /** @var string */
    const KEM_OPERATION_DHKEM = 'DHKEM';
    /** @var string */
    const KEM_IKME = 'ikme';

    /* Signatures */
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_PAD_MODE
     */
    const PAD_MODE = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_RSA_PAD_MODE_PKCSV15
     */
    const PAD_MODE_PKCS1 = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_RSA_PAD_MODE_PSS
     */
    const PAD_MODE_PSS = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST
     */
    const SALTLEN_DIGEST = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_RSA_PSS_SALT_LEN_MAX
     */
    const SALTLEN_MAX = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_RSA_PSS_SALT_LEN_AUTO
     */
    const SALTLEN_AUTO = UNKNOWN;
    /** @var string */
    const SALTLEN_AUTO_DIGEST_MAX = 'auto-digestmax';
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_MGF1_PROPERTIES
     */
    const MGF1_PROPERTIES = UNKNOWN;
    /** @var string */
    const NONCE_TYPE = 'nonce-type';
    /**
     * @var string
     * @cvalue OSSL_PKEY_PARAM_DIST_ID
     */
    const SM2_DIST_ID = UNKNOWN;
    /** @var string */
    const EDDSA_INSTANCE = 'instance';
    /** @var string */
    const EDDSA_INSTANCE_ED25519CTX = 'Ed25519ctx';
    /** @var string */
    const EDDSA_INSTANCE_ED25519PH = 'Ed25519ph';
    /** @var string */
    const EDDSA_INSTANCE_ED448PH = 'Ed448ph';
    /** @var string */
    const CONTEXT_STRING = 'context-string';
    /** @var string */
    const DETERMINISTIC = 'deterministic';
    /** @var string */
    const MESSAGE_ENCODING = 'message-encoding';
    /** @var string */
    const MU = 'mu';
    /** @var string */
    const TEST_ENTROPY = 'test-entropy';

    /* Encryption */
    /**
     * @var string
     * @cvalue OSSL_PKEY_RSA_PAD_MODE_OAEP
     */
    const PAD_MODE_OAEP = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_PKEY_RSA_PAD_MODE_NONE
     */
    const PAD_MODE_NONE = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL
     */
    const OAEP_LABEL = UNKNOWN;
    /**
     * @var string
     * @cvalue OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS
     */
    const OAEP_DIGEST_PROPS = UNKNOWN;
    /** @var string */
    const IMPLICIT_REJECTION = 'implicit-rejection';

    private function __construct() {}
}
