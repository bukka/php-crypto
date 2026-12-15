<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/* The exception constants are registered from the error info list */
class MACException extends CryptoException
{
}

/** @not-serializable */
final class MAC
{
    /** @var string|null */
    protected $algorithm = null;

    public static function getAlgorithms(bool $aliases = false, string $prefix = UNKNOWN): array {}

    public static function hasAlgorithm(string $algorithm): bool {}

    public function __construct(string $algorithm, string $key, array $params = []) {}

    public function getAlgorithmName(): string {}

    public function update(string $data): MAC {}

    public function digest(): string {}

    public function hexdigest(): string {}

    public function getBlockSize(): int {}

    public function getSize(): int {}
}
