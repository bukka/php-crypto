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
final class Cipher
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
     * @cvalue EVP_CIPH_OCB_MODE
     */
    const MODE_OCB = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_GCM_SIV_MODE
     */
    const MODE_GCM_SIV = UNKNOWN;
    /**
     * @var int
     * @cvalue EVP_CIPH_XTS_MODE
     */
    const MODE_XTS = UNKNOWN;

    /** @var string|null */
    protected $algorithm = null;

    public static function getAlgorithms(bool $aliases = false, string $prefix = UNKNOWN): array {}

    public static function hasAlgorithm(string $algorithm): bool {}

    public static function hasMode(int $mode): bool {}

    public static function __callStatic(string $name, array $arguments): Cipher {}

    /**
     * @param int|string|null $mode
     * @param int|string|null $key_size
     */
    public function __construct(string $algorithm, $mode = null, $key_size = null) {}

    public function getAlgorithmName(): string {}

    public function encryptInit(string $key, string $iv = ""): bool {}

    public function encryptUpdate(string $data): string|false {}

    public function encryptFinish(): string|false {}

    public function encrypt(string $data, string $key, string $iv = ""): string|false {}

    public function decryptInit(string $key, string $iv = ""): bool {}

    public function decryptUpdate(string $data): string|false {}

    public function decryptFinish(): string|false {}

    public function decrypt(string $data, string $key, string $iv = ""): string|false {}

    public function getBlockSize(): int {}

    public function getKeyLength(): int {}

    public function getIVLength(): int {}

    public function getMode(): int {}

    public function getTag(): string|false {}

    public function setTag(string $tag): bool {}

    public function setTagLength(int $tag_length): bool {}

    public function setAAD(string $aad): bool {}
}
