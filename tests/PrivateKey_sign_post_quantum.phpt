--TEST--
Crypto\PrivateKey::sign and Crypto\PublicKey::verify with post-quantum keys.
--SKIPIF--
<?php
if (!Crypto\PKey::hasAlgorithm('ML-DSA-65')) die('skip ML-DSA not supported (OpenSSL 3.5+ required)');
?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

foreach (array('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128f') as $algorithm) {
	$key = PrivateKey::generate($algorithm);
	$public = $key->getPublicKey();
	$signature = $key->sign('data');
	echo "$algorithm: " . strlen($signature) . "\n";
	var_dump($public->verify('data', $signature), $public->verify('Data', $signature));

	// random by default
	var_dump($key->sign('data') === $signature);
	$params = array(Param::DETERMINISTIC => true);
	var_dump($key->sign('data', null, $params) === $key->sign('data', null, $params));

	$params = array(Param::CONTEXT_STRING => 'context');
	$signature = $key->sign('data', null, $params);
	var_dump($public->verify('data', $signature, null, $params), $public->verify('data', $signature));
}
pkey_test('digest', function() use ($key) {
	return $key->sign('data', 'sha256');
});
pkey_test('ML-KEM', function() {
	return PrivateKey::generate('ML-KEM-512')->sign('data');
});
?>
--EXPECT--
ML-DSA-44: 2420
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
ML-DSA-65: 3309
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
ML-DSA-87: 4627
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
SLH-DSA-SHA2-128f: 17088
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
digest: DIGEST_NOT_SUPPORTED: The digest 'sha256' does not exist or it is not supported by the key algorithm 'SLH-DSA-SHA2-128f'
ML-KEM: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'ML-KEM-512'
