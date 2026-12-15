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
final class Base64
{
    public static function encode(string $data): string|null {}

    public static function decode(string $data): string|false {}

    public function __construct() {}

    public function encodeUpdate(string $data): string|false|null {}

    public function encodeFinish(): string|false {}

    public function decodeUpdate(string $data): string|false {}

    public function decodeFinish(): string|false {}
}
