--TEST--
Operations with the private key on a PKCS#11 token.
--SKIPIF--
<?php
require __DIR__ . "/pkcs11.inc";
pkcs11_skipif();
?>
--FILE--
<?php
require __DIR__ . '/pkcs11.inc';
pkcs11_start();

function result($value) {
	return $value ? 'ok' : 'failed';
}

foreach (array('rsa', 'ec') as $label) {
	echo "# $label\n";
	$key = pkcs11_private($label);
	// the same key that is not on the token
	$public = pkcs11_key($label)->getPublicKey();

	echo $key->getAlgorithmName() . ' ' . $key->getBits() . ' ' . $key->getSecurityBits() . ' ' . $key->getProviderName() . "\n";
	echo 'equals: ' . result($key->equals($public)) . ' ' . result($public->equals($key))
		. ' ' . result($key->equals(clone $key)) . ' ' . result(!$key->equals(pkcs11_public($label === 'ec' ? 'rsa' : 'ec'))) . "\n";

	echo "sign:";
	foreach (array(null, 'SHA256', 'SHA512') as $digest) {
		$signature = $key->sign('data', $digest);
		echo ' ' . result($public->verify('data', $signature, $digest)) . ' ' . result(!$public->verify('data.', $signature, $digest));
	}
	echo "\n";

	// the public key is exported from the token
	pkey_test('getPublicKey', function() use ($key, $public) {
		$exported = $key->getPublicKey();
		return $exported->getProviderName() . ' ' . result($exported->toPEM() === $public->toPEM());
	});
	// the private key cannot leave the token
	pkey_test('toPEM', function() use ($key) {
		return $key->toPEM();
	});
	pkey_test('toDER', function() use ($key) {
		return $key->toDER('secret');
	});
	pkey_test('getParams', function() use ($key) {
		return $key->getParams();
	});
}

echo "# RSA\n";
$rsa = pkcs11_private('rsa');
$public = pkcs11_key('rsa')->getPublicKey();
$signature = $rsa->sign('data', 'SHA256', array('pad-mode' => 'pss'));
echo 'PSS: ' . result($public->verify('data', $signature, 'SHA256', array('pad-mode' => 'pss')))
	. ' ' . result(!$public->verify('data', $signature, 'SHA256')) . "\n";
echo 'decrypt: ' . $rsa->decrypt($public->encrypt('secret')) . "\n";
pkey_test('getDomainParameters', function() use ($rsa) {
	return $rsa->getDomainParameters();
});

echo "# EC\n";
$ec = pkcs11_private('ec');
pkey_test('getDomainParameters', function() use ($ec) {
	return $ec->getDomainParameters()->getParam('group');
});
pkey_test('toPEM', function() use ($ec) {
	return result($ec->getPublicKey()->toPEM() === PKEY_EC_PUBLIC);
});
?>
--EXPECT--
# rsa
RSA 2048 112 pkcs11
equals: ok ok ok ok
sign: ok ok ok ok ok ok
getPublicKey: default ok
toPEM: EXPORT_FAILED: The private key cannot be exported
toDER: EXPORT_FAILED: The private key cannot be exported
getParams: EXPORT_FAILED: The private key cannot be exported
# ec
EC 256 128 pkcs11
equals: ok ok ok ok
sign: ok ok ok ok ok ok
getPublicKey: default ok
toPEM: EXPORT_FAILED: The private key cannot be exported
toDER: EXPORT_FAILED: The private key cannot be exported
getParams: EXPORT_FAILED: The private key cannot be exported
# RSA
PSS: ok ok
decrypt: secret
getDomainParameters: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA'
# EC
getDomainParameters: prime256v1
toPEM: ok
