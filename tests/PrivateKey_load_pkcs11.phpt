--TEST--
Crypto\PrivateKey::load with the key on a PKCS#11 token.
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

// it has to be the first because the token stays logged in after the right PIN
try {
	PrivateKey::load('pkcs11:object=ec;type=private', 'nnnn');
	echo "wrong PIN: loaded\n";
} catch (Crypto\PKeyException $e) {
	echo "wrong PIN: not loaded\n";
}

$callback = function() {
	echo '(callback) ';
	return PKCS11_PIN;
};
$tests = array(
	// it is called only if the token is not logged in
	'callback' => array('pkcs11:object=ec;type=private', $callback),
	'PIN' => array('pkcs11:object=ec;type=private', PKCS11_PIN),
	'PIN in URI' => array('pkcs11:object=ec;type=private?pin-value=' . PKCS11_PIN),
	'token' => array('pkcs11:token=' . PKCS11_TOKEN . ';object=rsa;type=private', PKCS11_PIN),
	'id' => array('pkcs11:id=%01;type=private', PKCS11_PIN),
	'without type' => array('pkcs11:object=ec', PKCS11_PIN),
	'properties' => array('pkcs11:object=ec;type=private', PKCS11_PIN, 'provider=pkcs11'),
	'other provider' => array('pkcs11:object=ec;type=private', PKCS11_PIN, 'provider=default'),
	'public key' => array('pkcs11:object=ec;type=public', PKCS11_PIN),
	'unknown object' => array('pkcs11:object=nnn;type=private', PKCS11_PIN),
	'unknown token' => array('pkcs11:token=nnn;object=ec;type=private', PKCS11_PIN),
);
foreach ($tests as $name => $args) {
	pkey_test($name, function() use ($args) {
		$key = call_user_func_array('Crypto\PrivateKey::load', $args);
		return $key->getAlgorithmName() . ' ' . $key->getBits() . ' ' . $key->getProviderName();
	});
}
?>
--EXPECT--
wrong PIN: not loaded
callback: (callback) EC 256 pkcs11
PIN: EC 256 pkcs11
PIN in URI: EC 256 pkcs11
token: RSA 2048 pkcs11
id: RSA 2048 pkcs11
without type: EC 256 pkcs11
properties: EC 256 pkcs11
other provider: LOAD_FAILED: The private key cannot be loaded
public key: KEY_NOT_FOUND: No private key found in the supplied data
unknown object: KEY_NOT_FOUND: No private key found in the supplied data
unknown token: KEY_NOT_FOUND: No private key found in the supplied data
