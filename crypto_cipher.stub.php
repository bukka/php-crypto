<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/* The exception constants are registered from the error info list */
class CipherException extends CryptoException
{
}

/** @not-serializable */
class Cipher
{
    /**
     * @var int
     * @cvalue EVP_CIPH_ECB_MODE
     */
    const MODE_ECB = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_CBC_MODE
     */
    const MODE_CBC = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_CFB_MODE
     */
    const MODE_CFB = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_OFB_MODE
     */
    const MODE_OFB = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_CTR_MODE
     */
    const MODE_CTR = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_GCM_MODE
     */
    const MODE_GCM = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_CCM_MODE
     */
    const MODE_CCM = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_XTS_MODE
     */
    const MODE_XTS = UNKNOWN;

    /** @var string|null */
    protected $algorithm = null;

    /** @return array */
    public static function getAlgorithms(bool $aliases = false, string $prefix = UNKNOWN) {}

    /** @return bool */
    public static function hasAlgorithm(string $algorithm) {}

    /** @return bool */
    public static function hasMode(int $mode) {}

    /** @return Cipher */
    public static function __callStatic(string $name, array $arguments) {}

    /**
     * @param int|string|null $mode
     * @param int|string|null $key_size
     */
    public function __construct(string $algorithm, $mode = null, $key_size = null) {}

    /** @return string */
    public function getAlgorithmName() {}

    /** @return bool */
    public function encryptInit(string $key, string $iv = "") {}

    /** @return string|false */
    public function encryptUpdate(string $data) {}

    /** @return string|false */
    public function encryptFinish() {}

    /** @return string|false */
    public function encrypt(string $data, string $key, string $iv = "") {}

    /** @return bool */
    public function decryptInit(string $key, string $iv = "") {}

    /** @return string|false */
    public function decryptUpdate(string $data) {}

    /** @return string|false */
    public function decryptFinish() {}

    /** @return string|false */
    public function decrypt(string $data, string $key, string $iv = "") {}

    /** @return int */
    public function getBlockSize() {}

    /** @return int */
    public function getKeyLength() {}

    /** @return int */
    public function getIVLength() {}

    /** @return int */
    public function getMode() {}

    /** @return string|false */
    public function getTag() {}

    /** @return bool */
    public function setTag(string $tag) {}

    /** @return bool */
    public function setTagLength(int $tag_length) {}

    /** @return bool */
    public function setAAD(string $aad) {}
}
