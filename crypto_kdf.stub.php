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

class PBKDF2Exception extends KDFException
{
}

/** @not-serializable */
abstract class KDF
{
    public function __construct(int $length, string $salt = UNKNOWN) {}

    /** @return string|null */
    abstract public function derive(string $password);

    /** @return int */
    public function getLength() {}

    /** @return bool */
    public function setLength(int $length) {}

    /** @return string|null */
    public function getSalt() {}

    /** @return bool */
    public function setSalt(string $salt) {}
}

final class PBKDF2 extends KDF
{
    public function __construct(string $hashAlgorithm, int $length, string $salt = UNKNOWN, int $iterations = 1000) {}

    public function derive(string $password): string|null {}

    public function getIterations(): int {}

    public function setIterations(int $iterations): bool {}

    public function getHashAlgorithm(): string|null {}

    public function setHashAlgorithm(string $hashAlgorithm): bool {}
}
