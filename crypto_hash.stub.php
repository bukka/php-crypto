<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/* The exception constants are registered from the error info list */
class HashException extends CryptoException
{
}

class MACException extends HashException
{
}

/** @not-serializable */
class Hash
{
    /** @var string|null */
    protected $algorithm = null;

    /** @return array */
    public static function getAlgorithms(bool $aliases = false, string $prefix = UNKNOWN) {}

    /** @return bool */
    public static function hasAlgorithm(string $algorithm) {}

    /** @return Hash|false|null */
    public static function __callStatic(string $name, array $arguments) {}

    public function __construct(string $algorithm) {}

    /** @return string */
    public function getAlgorithmName() {}

    /** @return Hash */
    public function update(string $data) {}

    /** @return string|false */
    public function digest() {}

    /** @return string|false */
    public function hexdigest() {}

    /** @return int */
    public function getBlockSize() {}

    /** @return int */
    public function getSize() {}
}

abstract class MAC extends Hash
{
    public function __construct(string $key, string $algorithm) {}
}

final class HMAC extends MAC
{
}

final class CMAC extends MAC
{
}
