--TEST--
Crypto\PrivateKey::generate with the key on a PKCS#11 token.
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

function result($value) {
	return $value ? 'ok' : 'failed';
}

// PIN is in the URI that sets the attributes of the key
$uri = 'pkcs11:object=generated;id=%10?pin-value=' . PKCS11_PIN;
$key = PrivateKey::generate('EC', array('group' => 'P-256', 'pkcs11_uri' => $uri), 'provider=pkcs11');
echo $key->getAlgorithmName() . ' ' . $key->getBits() . ' ' . $key->getProviderName() . "\n";
$public = $key->getPublicKey();
echo 'getPublicKey: ' . $public->getProviderName() . ' ' . result($key->equals($public)) . "\n";
pkey_test('toPEM', function() use ($key) {
	return $key->toPEM();
});
echo 'sign: ' . result($public->verify('data', $key->sign('data', 'SHA256'), 'SHA256')) . "\n";

// the key is stored on the token
$loaded = PrivateKey::load('pkcs11:object=generated;type=private', PKCS11_PIN);
echo 'load: ' . result($loaded->equals($public)) . ' ' . result($public->verify('data', $loaded->sign('data'))) . "\n";
echo 'load public key: ' . result(Crypto\PublicKey::load('pkcs11:id=%10;type=public')->equals($public)) . "\n";

// the token is logged in so PIN is not needed
$rsa = PrivateKey::generate('RSA', array('bits' => 2048), 'provider=pkcs11');
echo $rsa->getAlgorithmName() . ' ' . $rsa->getBits() . ' ' . $rsa->getProviderName() . "\n";
echo 'decrypt: ' . $rsa->decrypt($rsa->getPublicKey()->encrypt('secret')) . "\n";
?>
--EXPECT--
EC 256 pkcs11
getPublicKey: default ok
toPEM: EXPORT_FAILED: The private key cannot be exported
sign: ok
load: ok ok
load public key: ok
RSA 2048 pkcs11
decrypt: secret
