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

/** @not-serializable */
final class Hash
{
    /** @var string|null */
    protected $algorithm = null;

    public static function getAlgorithms(bool $aliases = false, string $prefix = UNKNOWN): array {}

    public static function hasAlgorithm(string $algorithm): bool {}

    public static function __callStatic(string $name, array $arguments): Hash {}

    public function __construct(string $algorithm) {}

    public function getAlgorithmName(): string {}

    public function update(string $data): Hash {}

    public function digest(): string {}

    public function hexdigest(): string {}

    public function getBlockSize(): int {}

    public function getSize(): int {}
}
