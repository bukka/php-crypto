<?php

/**
 * @generate-class-entries
 * @generate-legacy-arginfo 70000
 */

namespace Crypto;

/* The exception constants are registered from the error info list */
class PKeyException extends CryptoException
{
}

/** @not-serializable */
abstract class PKey
{
    public static function getAlgorithms(bool $aliases = false, string $prefix = UNKNOWN): array {}

    public static function hasAlgorithm(string $algorithm): bool {}

    final private function __construct() {}

    final public function getAlgorithmName(): string {}

    final public function getProviderName(): string {}

    final public function getBits(): int {}

    final public function getSecurityBits(): int {}

    final public function getParam(string $name): int|string|null {}

    final public function getParams(): array {}

    final public function check(): bool {}

    final public function equals(PKey $key): bool {}

    final public function getDomainParameters(): DomainParameters {}
}

/** @not-serializable */
final class PrivateKey extends PKey
{
    /**
     * @param string|callable|null $passphrase
     */
    public static function load(string $uri, #[\SensitiveParameter] $passphrase = null, ?string $properties = null): PrivateKey {}

    /**
     * @param string|callable|null $passphrase
     */
    public static function fromString(#[\SensitiveParameter] string $data, #[\SensitiveParameter] $passphrase = null, ?string $properties = null): PrivateKey {}

    public static function fromParams(string $algorithm, #[\SensitiveParameter] array $params, ?string $properties = null): PrivateKey {}

    public static function generate(string $algorithm, #[\SensitiveParameter] array $params = [], ?string $properties = null): PrivateKey {}

    public function getPublicKey(): PublicKey {}

    public function derive(PublicKey $peer, array $params = []): string {}

    public function decapsulate(string $ciphertext, #[\SensitiveParameter] array $params = []): string {}

    public function decrypt(string $data, array $params = []): string {}

    public function sign(string $data, ?string $digest = null, #[\SensitiveParameter] array $params = []): string {}

    public function toPEM(#[\SensitiveParameter] ?string $passphrase = null, array $options = []): string {}

    public function toDER(#[\SensitiveParameter] ?string $passphrase = null, array $options = []): string {}
}

/** @not-serializable */
final class PublicKey extends PKey
{
    public static function load(string $uri, ?string $properties = null): PublicKey {}

    public static function fromString(string $data, ?string $properties = null): PublicKey {}

    public static function fromParams(string $algorithm, array $params, ?string $properties = null): PublicKey {}

    public function encapsulate(#[\SensitiveParameter] array $params = []): Encapsulation {}

    public function encrypt(#[\SensitiveParameter] string $data, array $params = []): string {}

    public function verify(string $data, string $signature, ?string $digest = null, array $params = []): bool {}

    public function toPEM(array $options = []): string {}

    public function toDER(array $options = []): string {}
}

/** @not-serializable */
final class Encapsulation
{
    public readonly string $ciphertext;

    public readonly string $sharedSecret;

    private function __construct() {}
}

/** @not-serializable */
final class DomainParameters
{
    public static function load(string $uri, ?string $properties = null): DomainParameters {}

    public static function fromString(string $data, ?string $properties = null): DomainParameters {}

    public static function fromParams(string $algorithm, array $params, ?string $properties = null): DomainParameters {}

    public static function generate(string $algorithm, array $params = [], ?string $properties = null): DomainParameters {}

    private function __construct() {}

    public function getAlgorithmName(): string {}

    public function getParam(string $name): int|string|null {}

    public function getParams(): array {}

    public function check(): bool {}

    public function equals(DomainParameters $parameters): bool {}

    public function generateKey(): PrivateKey {}

    public function toPEM(): string {}

    public function toDER(): string {}
}
