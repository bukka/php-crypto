<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/* The exception constants are registered from the error info list */
class KDFException extends CryptoException
{
}

/** @not-serializable */
final class KDF
{
    /** @var string|null */
    protected $algorithm = null;

    public static function getAlgorithms(bool $aliases = false, string $prefix = UNKNOWN): array {}

    public static function hasAlgorithm(string $algorithm): bool {}

    public function __construct(string $algorithm, array $params = []) {}

    public function getAlgorithmName(): string {}

    public function derive(int $length, array $params = []): string {}
}
