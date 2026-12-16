<?php

namespace Crypto;

/**
 * Base exception class
 */
class CryptoException extends \Exception {
    /**
     * Returns OpenSSL errors that were emitted when the exception was thrown
     * @return array
     */
    public function getOpenSSLErrors() {}
    
}

/**
 * Class for errors emitted by OpenSSL
 */
final class OpenSSLError {
    /**
     * Error code that contains library and reason codes
     * @var int
     */
    public $code;
    
    /**
     * Error formatted by OpenSSL
     * @var string
     */
    public $message;
    
    /**
     * Name of the OpenSSL library
     * @var string
     */
    public $library;
    
    /**
     * Reason of the error
     * @var string
     */
    public $reason;
    
    /**
     * Additional data
     * @var string
     */
    public $data;
    
    /**
     * Name of the OpenSSL function
     * @var string
     */
    public $function;
    
    /**
     * OpenSSL source file
     * @var string
     */
    public $file;
    
    /**
     * Line in the OpenSSL source file
     * @var int
     */
    public $line;
    
}

/**
 * Class providing cipher algorithms
 */
final class Cipher {
    const MODE_ECB = 1;
    const MODE_CBC = 2;
    const MODE_CFB = 3;
    const MODE_OFB = 4;
    const MODE_CTR = 5;
    const MODE_GCM = 6;
    const MODE_CCM = 7;
    const MODE_OCB = 65539;
    const MODE_GCM_SIV = 65541;
    const MODE_XTS = 65537;
    
    /**
     * Returns cipher algorithms
     * @param bool $aliases
     * @param string $prefix
     * @return string
     */
    public static function getAlgorithms($aliases = false, $prefix = null) {}
    
    /**
     * Finds out whether algorithm exists
     * @param string $algorithm
     * @return bool
     */
    public static function hasAlgorithm($algorithm) {}
    
    /**
     * Finds out whether the cipher mode is supported by the used OpenSSL library
     * @param int $mode
     * @return bool
     */
    public static function hasMode($mode) {}
    
    /**
     * Cipher magic method for calling static methods
     * @param string $name
     * @param array $arguments
     */
    public static function __callStatic($name, $arguments) {}
    
    /**
     * Cipher constructor
     * @param string $algorithm
     * @param int $mode
     * @param string $key_size
     */
    public function __construct($algorithm, $mode = NULL, $key_size = NULL) {}
    
    /**
     * Returns cipher algorithm string
     * @return string
     */
    public function getAlgorithmName() {}
    
    /**
     * Initializes cipher encryption
     * @param string $key
     * @param string $iv
     * @return bool
     */
    public function encryptInit($key, $iv = null) {}
    
    /**
     * Updates cipher encryption
     * @param string $data
     * @return string
     */
    public function encryptUpdate($data) {}
    
    /**
     * Finalizes cipher encryption
     * @return string
     */
    public function encryptFinish() {}
    
    /**
     * Encrypts text to ciphertext
     * @param string $data
     * @param string $key
     * @param string $iv
     * @return string
     */
    public function encrypt($data, $key, $iv = null) {}
    
    /**
     * Initializes cipher decryption
     * @param string $key
     * @param string $iv
     * @return null
     */
    public function decryptInit($key, $iv = null) {}
    
    /**
     * Updates cipher decryption
     * @param string $data
     * @return string
     */
    public function decryptUpdate($data) {}
    
    /**
     * Finalizes cipher decryption
     * @return string
     */
    public function decryptFinish() {}
    
    /**
     * Decrypts ciphertext to decrypted text
     * @param string $data
     * @param string $key
     * @param string $iv
     * @return string
     */
    public function decrypt($data, $key, $iv = null) {}
    
    /**
     * Returns cipher block size
     * @return int
     */
    public function getBlockSize() {}
    
    /**
     * Returns cipher key length
     * @return int
     */
    public function getKeyLength() {}
    
    /**
     * Returns cipher IV length
     * @return int
     */
    public function getIVLength() {}
    
    /**
     * Returns cipher mode
     * @return int
     */
    public function getMode() {}
    
    /**
     * Returns authentication tag
     * @return string
     */
    public function getTag() {}
    
    /**
     * Sets authentication tag
     * @param string $tag
     * @return bool
     */
    public function setTag($tag) {}
    
    /**
     * Set authentication tag length
     * @param int $tag_length
     * @return bool
     */
    public function setTagLength($tag_length) {}
    
    /**
     * Sets additional application data for authenticated encryption
     * @param string $aad
     * @return bool
     */
    public function setAAD($aad) {}
    
}

/**
 * Exception class for cipher errors
 */
class CipherException extends CryptoException {
    
    /**
     * Cipher '%s' algorithm not found
     */
    const ALGORITHM_NOT_FOUND = 1;
    
    /**
     * Cipher static method '%s' not found
     */
    const STATIC_METHOD_NOT_FOUND = 2;
    
    /**
     * Cipher static method %s can accept max two arguments
     */
    const STATIC_METHOD_TOO_MANY_ARGS = 3;
    
    /**
     * Cipher mode not found
     */
    const MODE_NOT_FOUND = 4;
    
    /**
     * Cipher mode %s is not available in installed OpenSSL library
     */
    const MODE_NOT_AVAILABLE = 5;
    
    /**
     * The authentication is not supported for %s cipher mode
     */
    const AUTHENTICATION_NOT_SUPPORTED = 6;
    
    /**
     * Invalid length of key for cipher '%s' algorithm (required length: %d)
     */
    const KEY_LENGTH_INVALID = 7;
    
    /**
     * Invalid length of initial vector for cipher '%s' algorithm (required length: %d)
     */
    const IV_LENGTH_INVALID = 8;
    
    /**
     * AAD setter has to be called before encryption or decryption
     */
    const AAD_SETTER_FORBIDDEN = 9;
    
    /**
     * AAD setter failed
     */
    const AAD_SETTER_FAILED = 10;
    
    /**
     * AAD length can't exceed max integer length
     */
    const AAD_LENGTH_HIGH = 11;
    
    /**
     * Tag getter has to be called after encryption
     */
    const TAG_GETTER_FORBIDDEN = 12;
    
    /**
     * Tag setter has to be called before decryption
     */
    const TAG_SETTER_FORBIDDEN = 13;
    
    /**
     * Tag getter failed
     */
    const TAG_GETTER_FAILED = 14;
    
    /**
     * Tag setter failed
     */
    const TAG_SETTER_FAILED = 15;
    
    /**
     * Tag length setter has to be called before encryption
     */
    const TAG_LENGTH_SETTER_FORBIDDEN = 16;
    
    /**
     * Tag length can't be lower than 32 bits (4 characters)
     */
    const TAG_LENGTH_LOW = 17;
    
    /**
     * Tag length can't exceed 128 bits (16 characters)
     */
    const TAG_LENGTH_HIGH = 18;
    
    /**
     * Tag verification failed
     */
    const TAG_VERIFY_FAILED = 19;
    
    /**
     * Initialization of cipher algorithm failed
     */
    const INIT_ALG_FAILED = 20;
    
    /**
     * Initialization of cipher context failed
     */
    const INIT_CTX_FAILED = 21;
    
    /**
     * Cipher object is already used for decryption
     */
    const INIT_ENCRYPT_FORBIDDEN = 22;
    
    /**
     * Cipher object is already used for encryption
     */
    const INIT_DECRYPT_FORBIDDEN = 23;
    
    /**
     * Updating of cipher failed
     */
    const UPDATE_FAILED = 24;
    
    /**
     * Cipher object is not initialized for encryption
     */
    const UPDATE_ENCRYPT_FORBIDDEN = 25;
    
    /**
     * Cipher object is not initialized for decryption
     */
    const UPDATE_DECRYPT_FORBIDDEN = 26;
    
    /**
     * Finalizing of cipher failed
     */
    const FINISH_FAILED = 27;
    
    /**
     * Cipher object is not initialized for encryption
     */
    const FINISH_ENCRYPT_FORBIDDEN = 28;
    
    /**
     * Cipher object is not initialized for decryption
     */
    const FINISH_DECRYPT_FORBIDDEN = 29;
    
    /**
     * Input data length can't exceed max integer length
     */
    const INPUT_DATA_LENGTH_HIGH = 30;
    
    /**
     * Tag length for %s cipher mode has to be 128 bits (16 characters)
     */
    const TAG_LENGTH_FIXED = 31;
    
}

/**
 * Class providing hash algorithms
 */
final class Hash {
    /**
     * Returns hash algorithms
     * @param bool $aliases
     * @param string $prefix
     * @return array
     */
    public static function getAlgorithms($aliases = false, $prefix = null) {}
    
    /**
     * Finds out whether algorithm exists
     * @param string $algorithm
     * @return bool
     */
    public static function hasAlgorithm($algorithm) {}
    
    /**
     * Hash magic method for calling static methods
     * @param string $name
     * @param array $arguments
     */
    public static function __callStatic($name, $arguments) {}
    
    /**
     * Hash constructor
     * @param string $algorithm
     */
    public function __construct($algorithm) {}
    
    /**
     * Returns hash algorithm string
     * @return string
     */
    public function getAlgorithmName() {}
    
    /**
     * Updates hash
     * @param string $data
     * @return Hash
     */
    public function update($data) {}
    
    /**
     * Return hash digest in raw foramt
     * @return string
     */
    public function digest() {}
    
    /**
     * Return hash digest in hex format
     * @return string
     */
    public function hexdigest() {}
    
    /**
     * Returns hash block size
     * @return int
     */
    public function getBlockSize() {}
    
    /**
     * Returns hash size
     * @return int
     */
    public function getSize() {}
    
}

/**
 * Exception class for hash errors
 */
class HashException extends CryptoException {
    
    /**
     * Hash algorithm '%s' not found
     */
    const HASH_ALGORITHM_NOT_FOUND = 1;
    
    /**
     * Hash static method '%s' not found
     */
    const STATIC_METHOD_NOT_FOUND = 2;
    
    /**
     * Hash static method %s can accept max one argument
     */
    const STATIC_METHOD_TOO_MANY_ARGS = 3;
    
    /**
     * Initialization of hash failed
     */
    const INIT_FAILED = 4;
    
    /**
     * Updating of hash context failed
     */
    const UPDATE_FAILED = 5;
    
    /**
     * Creating of hash digest failed
     */
    const DIGEST_FAILED = 6;
    
    /**
     * Input data length can't exceed max integer length
     */
    const INPUT_DATA_LENGTH_HIGH = 7;
    
}

/**
 * Class providing MAC algorithms
 */
final class MAC {
    /**
     * Returns MAC algorithms
     * @param bool $aliases
     * @param string $prefix
     * @return array
     */
    public static function getAlgorithms($aliases = false, $prefix = null) {}
    
    /**
     * Finds out whether algorithm exists
     * @param string $algorithm
     * @return bool
     */
    public static function hasAlgorithm($algorithm) {}
    
    /**
     * MAC constructor
     * @param string $algorithm
     * @param string $key
     * @param array $params
     */
    public function __construct($algorithm, $key, $params = []) {}
    
    /**
     * Returns MAC algorithm string
     * @return string
     */
    public function getAlgorithmName() {}
    
    /**
     * Updates MAC
     * @param string $data
     * @return MAC
     */
    public function update($data) {}
    
    /**
     * Returns MAC digest in raw format
     * @return string
     */
    public function digest() {}
    
    /**
     * Returns MAC digest in hex format
     * @return string
     */
    public function hexdigest() {}
    
    /**
     * Returns MAC block size
     * @return int
     */
    public function getBlockSize() {}
    
    /**
     * Returns MAC size
     * @return int
     */
    public function getSize() {}
    
}

/**
 * Exception class for MAC errors
 */
class MACException extends CryptoException {
    
    /**
     * MAC algorithm '%s' not found
     */
    const MAC_ALGORITHM_NOT_FOUND = 1;
    
    /**
     * MAC parameter '%s' is not supported by the algorithm
     */
    const PARAM_NOT_SUPPORTED = 2;
    
    /**
     * MAC parameter '%s' has an invalid type
     */
    const PARAM_TYPE_INVALID = 3;
    
    /**
     * MAC parameter '%s' must not contain null bytes
     */
    const PARAM_VALUE_INVALID = 4;
    
    /**
     * MAC algorithm '%s' requires iv parameter
     */
    const IV_REQUIRED = 5;
    
    /**
     * Initialization of MAC algorithm '%s' failed (invalid key or parameters)
     */
    const INIT_FAILED = 6;
    
    /**
     * Updating of MAC context failed
     */
    const UPDATE_FAILED = 7;
    
    /**
     * Creating of MAC digest failed
     */
    const DIGEST_FAILED = 8;
    
    /**
     * MAC object cannot be used after creating of digest
     */
    const ALREADY_FINALIZED = 9;
    
    /**
     * Cloning of MAC object failed
     */
    const CLONE_FAILED = 10;
    
}

/**
 * Class providing key derivation functions
 */
final class KDF {
    /**
     * Returns KDF algorithms
     * @param bool $aliases
     * @param string $prefix
     * @return array
     */
    public static function getAlgorithms($aliases = false, $prefix = null) {}
    
    /**
     * Finds out whether algorithm exists
     * @param string $algorithm
     * @return bool
     */
    public static function hasAlgorithm($algorithm) {}
    
    /**
     * KDF constructor
     * @param string $algorithm
     * @param array $params
     */
    public function __construct($algorithm, $params = []) {}
    
    /**
     * Returns KDF algorithm string
     * @return string
     */
    public function getAlgorithmName() {}
    
    /**
     * Derives key of the requested length
     * @param int $length
     * @param array $params
     * @return string
     */
    public function derive($length, $params = []) {}
    
}

/**
 * Exception class for KDF errors
 */
class KDFException extends CryptoException {
    
    /**
     * KDF algorithm '%s' not found
     */
    const KDF_ALGORITHM_NOT_FOUND = 1;
    
    /**
     * KDF parameter '%s' is not supported by the algorithm
     */
    const PARAM_NOT_SUPPORTED = 2;
    
    /**
     * KDF parameter '%s' has an invalid type
     */
    const PARAM_TYPE_INVALID = 3;
    
    /**
     * KDF parameter '%s' must not contain null bytes
     */
    const PARAM_VALUE_INVALID = 4;
    
    /**
     * Initialization of KDF algorithm '%s' failed (invalid parameters)
     */
    const INIT_FAILED = 5;
    
    /**
     * The key length is too low
     */
    const KEY_LENGTH_LOW = 6;
    
    /**
     * The key length is too high
     */
    const KEY_LENGTH_HIGH = 7;
    
    /**
     * KDF derivation failed (missing or invalid parameters)
     */
    const DERIVATION_FAILED = 8;
    
}

/**
 * Class containing names of the common parameters
 */
final class Param {
    const DIGEST = 'digest';
    const CIPHER = 'cipher';
    const PROPERTIES = 'properties';
    const SIZE = 'size';
    const SEED = 'seed';
    const KEY = 'key';
    const PASSWORD = 'pass';
    const SALT = 'salt';
    const INFO = 'info';
    const ITER = 'iter';
    const SECRET = 'secret';
    const UKM = 'ukm';
    const MODE = 'mode';
    const MODE_EXTRACT_AND_EXPAND = 'EXTRACT_AND_EXPAND';
    const MODE_EXTRACT_ONLY = 'EXTRACT_ONLY';
    const MODE_EXPAND_ONLY = 'EXPAND_ONLY';
    const SCRYPT_N = 'n';
    const SCRYPT_R = 'r';
    const SCRYPT_P = 'p';
    const SCRYPT_MAXMEM = 'maxmem_bytes';
    const ARGON2_AD = 'ad';
    const ARGON2_LANES = 'lanes';
    const ARGON2_MEMCOST = 'memcost';
    const THREADS = 'threads';
    const IV = 'iv';
    const CUSTOM = 'custom';
    const XOF = 'xof';
    const PUB = 'pub';
    const PRIV = 'priv';
    const ENCODED_PUB_KEY = 'encoded-pub-key';
    const BITS = 'bits';
    const GROUP = 'group';
    const DHKEM_IKM = 'dhkem-ikm';
    const RSA_N = 'n';
    const RSA_E = 'e';
    const RSA_D = 'd';
    const RSA_FACTOR1 = 'rsa-factor1';
    const RSA_FACTOR2 = 'rsa-factor2';
    const RSA_EXPONENT1 = 'rsa-exponent1';
    const RSA_EXPONENT2 = 'rsa-exponent2';
    const RSA_COEFFICIENT1 = 'rsa-coefficient1';
    const RSA_PRIMES = 'primes';
    const MGF1_DIGEST = 'mgf1-digest';
    const SALTLEN = 'saltlen';
    const EC_PUB_X = 'qx';
    const EC_PUB_Y = 'qy';
    const EC_ENCODING = 'encoding';
    const EC_POINT_FORMAT = 'point-format';
    const FFC_P = 'p';
    const FFC_Q = 'q';
    const FFC_G = 'g';
    const FFC_PBITS = 'pbits';
    const FFC_QBITS = 'qbits';
    const FFC_TYPE = 'type';
    const DH_GENERATOR = 'safeprime-generator';
    const DH_PRIV_LEN = 'priv_len';
    const DH_PAD = 'pad';
    const ECDH_COFACTOR_MODE = 'ecdh-cofactor-mode';
    const KDF_TYPE = 'kdf-type';
    const KDF_TYPE_X963 = 'X963KDF';
    const KDF_TYPE_X942 = 'X942KDF-ASN1';
    const KDF_DIGEST = 'kdf-digest';
    const KDF_DIGEST_PROPS = 'kdf-digest-props';
    const KDF_OUTLEN = 'kdf-outlen';
    const KDF_UKM = 'kdf-ukm';
    const KDF_CEK_ALG = 'cekalg';
    const KEM_OPERATION = 'operation';
    const KEM_OPERATION_RSASVE = 'RSASVE';
    const KEM_OPERATION_DHKEM = 'DHKEM';
    const KEM_IKME = 'ikme';
    const PAD_MODE = 'pad-mode';
    const PAD_MODE_PKCS1 = 'pkcs1';
    const PAD_MODE_PSS = 'pss';
    const SALTLEN_DIGEST = 'digest';
    const SALTLEN_MAX = 'max';
    const SALTLEN_AUTO = 'auto';
    const SALTLEN_AUTO_DIGEST_MAX = 'auto-digestmax';
    const MGF1_PROPERTIES = 'mgf1-properties';
    const NONCE_TYPE = 'nonce-type';
    const SM2_DIST_ID = 'distid';
    const EDDSA_INSTANCE = 'instance';
    const EDDSA_INSTANCE_ED25519CTX = 'Ed25519ctx';
    const EDDSA_INSTANCE_ED25519PH = 'Ed25519ph';
    const EDDSA_INSTANCE_ED448PH = 'Ed448ph';
    const CONTEXT_STRING = 'context-string';
    const DETERMINISTIC = 'deterministic';
    const MESSAGE_ENCODING = 'message-encoding';
    const MU = 'mu';
    const TEST_ENTROPY = 'test-entropy';
    const PAD_MODE_OAEP = 'oaep';
    const PAD_MODE_NONE = 'none';
    const OAEP_LABEL = 'oaep-label';
    const OAEP_DIGEST_PROPS = 'digest-props';
    const IMPLICIT_REJECTION = 'implicit-rejection';
    
}

/**
 * Base class for keys
 */
abstract class PKey {
    /**
     * Returns key algorithms
     * @param bool $aliases
     * @param string $prefix
     * @return array
     */
    public static function getAlgorithms($aliases = false, $prefix = null) {}
    
    /**
     * Finds out whether algorithm exists
     * @param string $algorithm
     * @return bool
     */
    public static function hasAlgorithm($algorithm) {}
    
    /**
     * Returns name of the key algorithm
     * @return string
     */
    public function getAlgorithmName() {}
    
    /**
     * Returns name of the OpenSSL provider that holds the key
     * @return string
     */
    public function getProviderName() {}
    
    /**
     * Returns size of the key in bits
     * @return int
     */
    public function getBits() {}
    
    /**
     * Returns security strength of the key in bits
     * @return int
     */
    public function getSecurityBits() {}
    
    /**
     * Returns value of the key parameter or null if the key does not contain it
     * @param string $name
     * @return mixed
     */
    public function getParam($name) {}
    
    /**
     * Returns all parameters that are necessary for creating of the key
     * @return array
     */
    public function getParams() {}
    
    /**
     * Checks whether the key is valid
     * @return bool
     */
    public function check() {}
    
    /**
     * Checks whether the public parts of the keys are equal
     * @param PKey $key
     * @return bool
     */
    public function equals($key) {}
    
    /**
     * Returns domain parameters of the key
     * @return DomainParameters
     */
    public function getDomainParameters() {}
    
}

/**
 * Class for private keys
 */
final class PrivateKey extends PKey {
    /**
     * Loads private key from the file or other location supported by OpenSSL store
     * @param string $uri
     * @param mixed $passphrase
     * @param string $properties
     * @return PrivateKey
     */
    public static function load($uri, $passphrase = null, $properties = null) {}
    
    /**
     * Creates private key from the string in PEM, DER or PKCS#12 format
     * @param string $data
     * @param mixed $passphrase
     * @param string $properties
     * @return PrivateKey
     */
    public static function fromString($data, $passphrase = null, $properties = null) {}
    
    /**
     * Creates private key from the parameters
     * @param string $algorithm
     * @param array $params
     * @param string $properties
     * @return PrivateKey
     */
    public static function fromParams($algorithm, $params, $properties = null) {}
    
    /**
     * Generates private key
     * @param string $algorithm
     * @param array $params
     * @param string $properties
     * @return PrivateKey
     */
    public static function generate($algorithm, $params = [], $properties = null) {}
    
    /**
     * Returns public key
     * @return PublicKey
     */
    public function getPublicKey() {}
    
    /**
     * Derives shared secret from the private key and public key of the other side
     * @param PublicKey $peer
     * @param array $params
     * @return string
     */
    public function derive($peer, $params = []) {}
    
    /**
     * Returns shared secret that was encapsulated using the public key
     * @param string $ciphertext
     * @param array $params
     * @return string
     */
    public function decapsulate($ciphertext, $params = []) {}
    
    /**
     * Decrypts data that were encrypted using the public key
     * @param string $data
     * @param array $params
     * @return string
     */
    public function decrypt($data, $params = []) {}
    
    /**
     * Returns signature of the data
     * @param string $data
     * @param string $digest
     * @param array $params
     * @return string
     */
    public function sign($data, $digest = null, $params = []) {}
    
    /**
     * Returns private key in PEM format
     * @param string $passphrase
     * @param array $options
     * @return string
     */
    public function toPEM($passphrase = null, $options = []) {}
    
    /**
     * Returns private key in DER format
     * @param string $passphrase
     * @param array $options
     * @return string
     */
    public function toDER($passphrase = null, $options = []) {}
    
}

/**
 * Class for public keys
 */
final class PublicKey extends PKey {
    /**
     * Loads public key from the file or other location supported by OpenSSL store
     * @param string $uri
     * @param string $properties
     * @return PublicKey
     */
    public static function load($uri, $properties = null) {}
    
    /**
     * Creates public key from the string in PEM or DER format
     * @param string $data
     * @param string $properties
     * @return PublicKey
     */
    public static function fromString($data, $properties = null) {}
    
    /**
     * Creates public key from the parameters
     * @param string $algorithm
     * @param array $params
     * @param string $properties
     * @return PublicKey
     */
    public static function fromParams($algorithm, $params, $properties = null) {}
    
    /**
     * Creates shared secret and encapsulates it for the owner of the private key
     * @param array $params
     * @return Encapsulation
     */
    public function encapsulate($params = []) {}
    
    /**
     * Encrypts data for the owner of the private key
     * @param string $data
     * @param array $params
     * @return string
     */
    public function encrypt($data, $params = []) {}
    
    /**
     * Checks whether the signature of the data is valid
     * @param string $data
     * @param string $signature
     * @param string $digest
     * @param array $params
     * @return bool
     */
    public function verify($data, $signature, $digest = null, $params = []) {}
    
    /**
     * Returns public key in PEM format
     * @param array $options
     * @return string
     */
    public function toPEM($options = []) {}
    
    /**
     * Returns public key in DER format
     * @param array $options
     * @return string
     */
    public function toDER($options = []) {}
    
}

/**
 * Class for result of the shared secret encapsulation
 */
final class Encapsulation {
    /**
     * Encapsulated secret for the owner of the private key
     * @var string
     */
    public $ciphertext;
    
    /**
     * Shared secret
     * @var string
     */
    public $sharedSecret;
    
}

/**
 * Class for domain parameters of the keys
 */
final class DomainParameters {
    /**
     * Loads domain parameters from the file or other location supported by OpenSSL
     * store
     * @param string $uri
     * @param string $properties
     * @return DomainParameters
     */
    public static function load($uri, $properties = null) {}
    
    /**
     * Creates domain parameters from the string in PEM or DER format
     * @param string $data
     * @param string $properties
     * @return DomainParameters
     */
    public static function fromString($data, $properties = null) {}
    
    /**
     * Creates domain parameters from the parameters
     * @param string $algorithm
     * @param array $params
     * @param string $properties
     * @return DomainParameters
     */
    public static function fromParams($algorithm, $params, $properties = null) {}
    
    /**
     * Generates domain parameters
     * @param string $algorithm
     * @param array $params
     * @param string $properties
     * @return DomainParameters
     */
    public static function generate($algorithm, $params = [], $properties = null) {}
    
    /**
     * Returns name of the key algorithm
     * @return string
     */
    public function getAlgorithmName() {}
    
    /**
     * Returns value of the parameter or null if it is not set
     * @param string $name
     * @return mixed
     */
    public function getParam($name) {}
    
    /**
     * Returns all parameters
     * @return array
     */
    public function getParams() {}
    
    /**
     * Checks whether the parameters are valid
     * @return bool
     */
    public function check() {}
    
    /**
     * Checks whether the parameters are equal
     * @param DomainParameters $parameters
     * @return bool
     */
    public function equals($parameters) {}
    
    /**
     * Generates private key using the parameters
     * @return PrivateKey
     */
    public function generateKey() {}
    
    /**
     * Returns domain parameters in PEM format
     * @return string
     */
    public function toPEM() {}
    
    /**
     * Returns domain parameters in DER format
     * @return string
     */
    public function toDER() {}
    
}

/**
 * Exception class for key errors
 */
class PKeyException extends CryptoException {
    
    /**
     * Key algorithm '%s' not found
     */
    const PKEY_ALGORITHM_NOT_FOUND = 1;
    
    /**
     * The operation is not supported by the key algorithm '%s'
     */
    const OPERATION_NOT_SUPPORTED = 2;
    
    /**
     * Parameter '%s' is not supported (supported parameters: %s)
     */
    const PARAM_NOT_SUPPORTED = 3;
    
    /**
     * Parameter '%s' has an invalid type
     */
    const PARAM_TYPE_INVALID = 4;
    
    /**
     * Parameter '%s' must not contain null bytes
     */
    const PARAM_VALUE_INVALID = 5;
    
    /**
     * Getting of the parameter '%s' failed
     */
    const PARAM_GET_FAILED = 6;
    
    /**
     * The file is not within the paths allowed by open_basedir
     */
    const FILE_NOT_ALLOWED = 7;
    
    /**
     * The %s cannot be loaded
     */
    const LOAD_FAILED = 8;
    
    /**
     * No %s found in the supplied data
     */
    const KEY_NOT_FOUND = 9;
    
    /**
     * The data length is too high
     */
    const DATA_LENGTH_HIGH = 10;
    
    /**
     * The passphrase is required
     */
    const PASSPHRASE_REQUIRED = 11;
    
    /**
     * The passphrase has to be a string or a callback returning a string that is not
     * longer than %d
     */
    const PASSPHRASE_INVALID = 12;
    
    /**
     * The key decryption failed (wrong passphrase or invalid data)
     */
    const KEY_DECRYPTION_FAILED = 13;
    
    /**
     * Generating failed for the key algorithm '%s' (missing or invalid parameters)
     */
    const GENERATE_FAILED = 14;
    
    /**
     * The %s cannot be created from the supplied parameters
     */
    const IMPORT_FAILED = 15;
    
    /**
     * The private key is missing
     */
    const PRIVATE_KEY_MISSING = 16;
    
    /**
     * The public key is missing
     */
    const PUBLIC_KEY_MISSING = 17;
    
    /**
     * The %s cannot be exported
     */
    const EXPORT_FAILED = 18;
    
    /**
     * The encryption is not supported for the structure '%s'
     */
    const ENCRYPTION_NOT_SUPPORTED = 19;
    
    /**
     * The peer public key is invalid or it does not match the algorithm and parameters
     * of the private key
     */
    const PEER_KEY_INVALID = 20;
    
    /**
     * Deriving of the shared secret failed (invalid parameters or peer public key)
     */
    const DERIVE_FAILED = 21;
    
    /**
     * Encapsulation of the shared secret failed (invalid parameters or public key)
     */
    const ENCAPSULATE_FAILED = 22;
    
    /**
     * Decapsulation of the shared secret failed (invalid parameters or ciphertext)
     */
    const DECAPSULATE_FAILED = 23;
    
    /**
     * The digest '%s' does not exist or it is not supported by the key algorithm '%s'
     */
    const DIGEST_NOT_SUPPORTED = 24;
    
    /**
     * Signing failed (invalid parameters or data)
     */
    const SIGN_FAILED = 25;
    
    /**
     * The signature cannot be verified (invalid parameters)
     */
    const VERIFY_FAILED = 26;
    
    /**
     * Encryption failed (invalid parameters or length of the data)
     */
    const ENCRYPT_FAILED = 27;
    
    /**
     * Decryption failed (invalid parameters, data or key)
     */
    const DECRYPT_FAILED = 28;
    
}

/**
 * Class for base64 encoding and docoding
 */
final class Base64 {
    /**
     * Encodes string $data to base64 encoding
     * @param string $data
     * @return string
     */
    public function encode($data) {}
    
    /**
     * Decodes base64 string $data to raw encoding
     * @param string $data
     * @return string
     */
    public function decode($data) {}
    
    /**
     * Base64 constructor
     */
    public function __construct() {}
    
    /**
     * Encodes block of characters from $data and saves the reminder of the last block
     * to the encoding context
     * @param string $data
     */
    public function encodeUpdate($data) {}
    
    /**
     * Encodes characters that left in the encoding context
     */
    public function encodeFinish() {}
    
    /**
     * Decodes block of characters from $data and saves the reminder of the last block
     * to the encoding context
     * @param string $data
     */
    public function decodeUpdate($data) {}
    
    /**
     * Decodes characters that left in the encoding context
     */
    public function decodeFinish() {}
    
}

/**
 * Exception class for base64 errors
 */
class Base64Exception extends CryptoException {
    
    /**
     * The object is already used for decoding
     */
    const ENCODE_UPDATE_FORBIDDEN = 1;
    
    /**
     * The object has not been intialized for encoding
     */
    const ENCODE_FINISH_FORBIDDEN = 2;
    
    /**
     * The object is already used for encoding
     */
    const DECODE_UPDATE_FORBIDDEN = 3;
    
    /**
     * The object has not been intialized for decoding
     */
    const DECODE_FINISH_FORBIDDEN = 4;
    
    /**
     * Base64 decoded string does not contain valid characters
     */
    const DECODE_UPDATE_FAILED = 5;
    
    /**
     * Input data length can't exceed max integer length
     */
    const INPUT_DATA_LENGTH_HIGH = 6;
    
    /**
     * Base64 decoded string is not complete
     */
    const DECODE_FINISH_FAILED = 7;
    
}

/**
 * Class for generating random numbers
 */
final class Rand {
    /**
     * Generates pseudo random bytes
     * @param int $num
     * @param bool $must_be_strong
     * @param bool $returned_strong_result
     * @return string
     */
    public static function generate($num, $must_be_strong = true, &$returned_strong_result = true) {}
    
    /**
     * Mixes bytes in $buf into PRNG state
     * @param string $buf
     * @param float $entropy
     * @return null
     */
    public static function seed($buf, $entropy = (float) strlen($buf)) {}
    
    /**
     * Cleans up PRNG state
     * @return null
     */
    public static function cleanup() {}
    
    /**
     * Reads a number of bytes from file $filename and adds them to the PRNG. If
     * max_bytes is non-negative, up to to max_bytes are read; if $max_bytes is
     * negative, the complete file is read
     * @param string $filename
     * @param int $max_bytes
     * @return int
     */
    public static function loadFile($filename, $max_bytes = -1) {}
    
    /**
     * Writes a number of random bytes (currently 1024) to file $filename which can be
     * used to initializethe PRNG by calling Crypto\Rand::loadFile() in a later session
     * @param string $filename
     * @return int
     */
    public static function writeFile($filename) {}
    
}

/**
 * Exception class for rand errors
 */
class RandException extends CryptoException {
    
    /**
     * The PRNG state is not yet unpredictable
     */
    const GENERATE_PREDICTABLE = 1;
    
    /**
     * The bytes written were generated without appropriate seed
     */
    const FILE_WRITE_PREDICTABLE = 2;
    
    /**
     * The requested number of bytes is too high
     */
    const REQUESTED_BYTES_NUMBER_TOO_HIGH = 3;
    
    /**
     * The supplied seed length is too high
     */
    const SEED_LENGTH_TOO_HIGH = 4;
    
    /**
     * Loading of the random data from the file failed
     */
    const FILE_LOAD_FAILED = 5;
    
    /**
     * Writing of the random data to the file failed
     */
    const FILE_WRITE_FAILED = 6;
    
    /**
     * The file is not within the paths allowed by open_basedir
     */
    const FILE_NOT_ALLOWED = 7;
    
}

