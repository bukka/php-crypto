--TEST--
Crypto\PublicKey::load with the key on a PKCS#11 token.
--SKIPIF--
<?php
require __DIR__ . "/pkcs11.inc";
pkcs11_skipif();
?>
--FILE--
<?php
require __DIR__ . '/pkcs11.inc';
pkcs11_start();

use Crypto\PublicKey;

function result($value) {
	return $value ? 'ok' : 'failed';
}

$tests = array(
	'object' => 'pkcs11:object=ec;type=public',
	'token' => 'pkcs11:token=' . PKCS11_TOKEN . ';object=rsa;type=public',
	'id' => 'pkcs11:id=%01;type=public',
	'without type' => 'pkcs11:object=ec',
	'unknown object' => 'pkcs11:object=nnn;type=public',
	'unknown token' => 'pkcs11:token=nnn;object=ec;type=public',
);
foreach ($tests as $name => $uri) {
	pkey_test($name, function() use ($uri) {
		$key = PublicKey::load($uri);
		return $key->getAlgorithmName() . ' ' . $key->getBits();
	});
}
pkey_test('domain parameters', function() {
	return Crypto\DomainParameters::load('pkcs11:object=ec;type=public');
});

foreach (array('rsa', 'ec') as $label) {
	echo "# $label\n";
	$public = pkcs11_public($label);
	// the same key that is not on the token
	$key = pkcs11_key($label);

	echo 'equals: ' . result($public->equals($key)) . ' ' . result($key->equals($public)) . "\n";
	echo 'toPEM: ' . result($public->toPEM() === $key->getPublicKey()->toPEM()) . "\n";
	echo 'getParams: ' . result($public->getParams() == $key->getPublicKey()->getParams()) . "\n";
	echo 'check: ' . result($public->check()) . "\n";
	$signature = $key->sign('data', 'SHA256');
	echo 'verify: ' . result($public->verify('data', $signature, 'SHA256')) . ' ' . result(!$public->verify('data.', $signature, 'SHA256')) . "\n";
}
echo 'encrypt: ' . pkcs11_key('rsa')->decrypt(pkcs11_public('rsa')->encrypt('secret')) . "\n";
?>
--EXPECT--
object: EC 256
token: RSA 2048
id: RSA 2048
without type: EC 256
unknown object: KEY_NOT_FOUND: No public key found in the supplied data
unknown token: KEY_NOT_FOUND: No public key found in the supplied data
domain parameters: KEY_NOT_FOUND: No domain parameters found in the supplied data
# rsa
equals: ok ok
toPEM: ok
getParams: ok
check: ok
verify: ok ok
# ec
equals: ok ok
toPEM: ok
getParams: ok
check: ok
verify: ok ok
encrypt: secret
