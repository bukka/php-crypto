--TEST--
Crypto\PrivateKey::sign and Crypto\PublicKey::verify with EdDSA instances.
--SKIPIF--
<?php
try {
	Crypto\PrivateKey::generate('ED25519')->sign('', null, array('instance' => 'Ed25519ph'));
} catch (Crypto\PKeyException $e) {
	die('skip EdDSA instances not supported (OpenSSL 3.2+ required)');
}
?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

// RFC 8032
$key = PrivateKey::fromParams('ED25519', array(
	'priv' => hex2bin('0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6')));
$data = hex2bin('f726936d19c800494e3fdaff20b276a8');
$params = array(Param::EDDSA_INSTANCE => Param::EDDSA_INSTANCE_ED25519CTX, Param::CONTEXT_STRING => 'foo');
$signature = $key->sign($data, null, $params);
echo bin2hex($signature) . "\n";
var_dump($key->getPublicKey()->verify($data, $signature, null, $params));
var_dump($key->getPublicKey()->verify($data, $signature, null, array(Param::CONTEXT_STRING => 'bar') + $params));
var_dump($key->getPublicKey()->verify($data, $signature));

$key = PrivateKey::fromParams('ED25519', array(
	'priv' => hex2bin('833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42')));
$params = array(Param::EDDSA_INSTANCE => Param::EDDSA_INSTANCE_ED25519PH);
$signature = $key->sign('abc', null, $params);
echo bin2hex($signature) . "\n";
var_dump($key->getPublicKey()->verify('abc', $signature, null, $params));
var_dump($key->getPublicKey()->verify('abc', $signature));

$key = PrivateKey::generate('ED448');
$params = array(Param::EDDSA_INSTANCE => Param::EDDSA_INSTANCE_ED448PH, Param::CONTEXT_STRING => 'foo');
$signature = $key->sign('abc', null, $params);
var_dump($key->getPublicKey()->verify('abc', $signature, null, $params));
var_dump($key->getPublicKey()->verify('abc', $signature));

pkey_test('unknown instance', function() use ($key) {
	return $key->sign('abc', null, array('instance' => 'nnn'));
});
pkey_test('long context', function() use ($key) {
	return $key->getPublicKey()->verify('abc', '', null, array('context-string' => str_repeat('c', 256)));
});
?>
--EXPECT--
55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d
bool(true)
bool(false)
bool(false)
98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406
bool(true)
bool(false)
bool(true)
bool(false)
unknown instance: SIGN_FAILED: Signing failed (invalid parameters or data)
long context: VERIFY_FAILED: The signature cannot be verified (invalid parameters)
