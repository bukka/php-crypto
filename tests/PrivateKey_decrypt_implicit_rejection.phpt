--TEST--
Crypto\PrivateKey::decrypt with implicit rejection for PKCS#1 v1.5 padding.
--SKIPIF--
<?php
try {
	Crypto\PrivateKey::generate('RSA')->getPublicKey()->encrypt('', array('implicit-rejection' => 1));
} catch (Crypto\PKeyException $e) {
	die('skip implicit rejection not supported (OpenSSL 3.2+ required)');
}
?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;

$key = pkey_rsa_1024();
// first two bytes are not 0 and 2
$encrypted = $key->getPublicKey()->encrypt(str_repeat("\1", 128), array(Param::PAD_MODE => Param::PAD_MODE_NONE));

// the result is random but it is always the same for the same data
$result = $key->decrypt($encrypted);
var_dump(strlen($result) <= 117, $key->decrypt($encrypted) === $result);

pkey_test('disabled', function() use ($key, $encrypted) {
	return $key->decrypt($encrypted, array(Param::IMPLICIT_REJECTION => false));
});
?>
--EXPECT--
bool(true)
bool(true)
disabled: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
