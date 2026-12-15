<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/* The exception constants are registered from the error info list */
class RandException extends CryptoException
{
}

/** @not-serializable */
class Rand
{
    /**
     * @param bool $returned_strong_result
     * @return string|false
     */
    public static function generate(int $num, bool $must_be_strong = true, &$returned_strong_result = null) {}

    /** @return void */
    public static function seed(string $buf, float $entropy = UNKNOWN) {}

    /** @return void */
    public static function cleanup() {}

    /** @return int|false */
    public static function loadFile(string $filename, int $max_bytes = -1) {}

    /** @return int|false */
    public static function writeFile(string $filename) {}
}
