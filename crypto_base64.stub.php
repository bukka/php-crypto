<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/* The exception constants are registered from the error info list */
class Base64Exception extends CryptoException
{
}

/** @not-serializable */
class Base64
{
    /** @return string|null */
    public static function encode(string $data) {}

    /** @return string|false */
    public static function decode(string $data) {}

    public function __construct() {}

    /** @return string|false|null */
    public function encodeUpdate(string $data) {}

    /** @return string|false */
    public function encodeFinish() {}

    /** @return string|false */
    public function decodeUpdate(string $data) {}

    /** @return string|false */
    public function decodeFinish() {}
}
