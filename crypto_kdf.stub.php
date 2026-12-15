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

class PBKDF2 extends KDF
{
    public function __construct(string $hashAlgorithm, int $length, string $salt = UNKNOWN, int $iterations = 1000) {}

    /** @return string|null */
    public function derive(string $password) {}

    /** @return int */
    public function getIterations() {}

    /** @return bool */
    public function setIterations(int $iterations) {}

    /** @return string|null */
    public function getHashAlgorithm() {}

    /** @return bool */
    public function setHashAlgorithm(string $hashAlgorithm) {}
}
