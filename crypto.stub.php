<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

final class OpenSSLError
{
    public readonly int $code;

    public readonly string $message;

    public readonly string $library;

    public readonly string $reason;

    public readonly string $data;

    public readonly string $function;

    public readonly string $file;

    public readonly int $line;
}

class CryptoException extends \Exception
{
    /* Default value cannot be an array in PHP 7.4 */
    private ?array $openSSLErrors = null;

    /** @return array<int, OpenSSLError> */
    final public function getOpenSSLErrors(): array {}
}
