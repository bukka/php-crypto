--TEST--
Crypto\PrivateKey::load with the key on a PKCS#11 token without PIN.
--SKIPIF--
<?php
require __DIR__ . "/pkcs11.inc";
pkcs11_skipif();
?>
--FILE--
<?php
require __DIR__ . '/pkcs11.inc';
pkcs11_start();

use Crypto\PrivateKey;

// the provider asks for PIN on its own but the terminal and the standard input are never used

pkey_test('no PIN', function() {
	return PrivateKey::load('pkcs11:object=ec;type=private');
});
pkey_test('null', function() {
	return PrivateKey::load('pkcs11:object=ec;type=private', null);
});
pkey_test('callback', function() {
	return PrivateKey::load('pkcs11:object=ec;type=private', function() {
		return null;
	});
});
try {
	PrivateKey::load('pkcs11:object=ec;type=private', function() {
		throw new Exception('callback');
	});
} catch (Exception $e) {
	echo get_class($e) . ': ' . $e->getMessage() . "\n";
}
// the key cannot be generated on the token that is not logged in
pkey_test('generate', function() {
	return PrivateKey::generate('EC', array('group' => 'P-256'), 'provider=pkcs11');
});
// the request for PIN does not have an effect on the other keys
pkey_test('generate by other provider', function() {
	return PrivateKey::generate('EC', array('group' => 'nnn'));
});
// PIN is not needed for the public key
pkey_test('public key', function() {
	return Crypto\PublicKey::load('pkcs11:object=ec;type=public');
});
?>
--EXPECT--
no PIN: PASSPHRASE_REQUIRED: The passphrase is required
null: PASSPHRASE_REQUIRED: The passphrase is required
callback: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 33
Exception: callback
generate: PASSPHRASE_REQUIRED: The passphrase is required
generate by other provider: GENERATE_FAILED: Generating failed for the key algorithm 'EC' (missing or invalid parameters)
public key: PublicKey EC
