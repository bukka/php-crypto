--TEST--
Crypto\PrivateKey::derive with too high length.
--SKIPIF--
<?php if (PHP_INT_SIZE < 8) die('Skip: 64bit only'); ?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$key = Crypto\PrivateKey::fromString(PKEY_EC_PRIVATE);
pkey_test('high length', function() use ($key) {
	return $key->derive($key->getPublicKey(), array(
		'kdf-type' => 'X963KDF', 'kdf-digest' => 'sha256', 'kdf-outlen' => PHP_INT_MAX));
});
?>
--EXPECT--
high length: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
