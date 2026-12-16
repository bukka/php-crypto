--TEST--
Crypto\PrivateKey::derive errors.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PrivateKey;
use Crypto\PublicKey;

$ec = PrivateKey::fromString(PKEY_EC_PRIVATE);
$x25519 = PrivateKey::generate('X25519');
$dh = PrivateKey::generate('DH', array('group' => 'ffdhe2048'));

echo "# not supported\n";
foreach (array('RSA' => array('bits' => 1024), 'ED25519' => array(), 'SM2' => array()) as $algorithm => $params) {
	$key = PrivateKey::generate($algorithm, $params);
	pkey_test($algorithm, function() use ($key) {
		return $key->derive($key->getPublicKey());
	});
}

echo "# peer\n";
$tests = array(
	'other curve' => array($ec, PrivateKey::generate('EC', array('group' => 'P-384'))->getPublicKey()),
	'other algorithm' => array($ec, $x25519->getPublicKey()),
	'similar algorithm' => array($x25519, PrivateKey::generate('X448')->getPublicKey()),
	'key without exchange' => array($x25519, PrivateKey::generate('ED25519')->getPublicKey()),
	'other group' => array($dh, PrivateKey::generate('DH', array('group' => 'ffdhe3072'))->getPublicKey()),
	'invalid DH key' => array($dh, PublicKey::fromParams('DH', array('group' => 'ffdhe2048', 'pub' => 1))),
	'low order X25519 key' => array($x25519, PublicKey::fromParams('X25519', array('pub' => str_repeat("\0", 32)))),
);
foreach ($tests as $name => $keys) {
	pkey_test($name, function() use ($keys) {
		return $keys[0]->derive($keys[1]);
	});
}

echo "# params\n";
$kdf = array('kdf-type' => 'X963KDF', 'kdf-digest' => 'sha256', 'kdf-outlen' => 32);
$tests = array(
	'unknown' => array('nnn' => 1),
	'type' => array('kdf-outlen' => '32'),
	'null byte' => array('kdf-type' => "X963KDF\0"),
	'unknown kdf' => array('kdf-type' => 'nnn') + $kdf,
	'unknown digest' => array('kdf-digest' => 'nnn') + $kdf,
	'missing length' => array_diff_key($kdf, array('kdf-outlen' => 1)),
	'zero length' => array('kdf-outlen' => 0) + $kdf,
	'negative length' => array('kdf-outlen' => -1) + $kdf,
	'high length' => array('kdf-outlen' => PHP_INT_MAX) + $kdf,
	'missing digest' => array_diff_key($kdf, array('kdf-digest' => 1)),
);
foreach ($tests as $name => $params) {
	pkey_test($name, function() use ($ec, $params) {
		return $ec->derive($ec->getPublicKey(), $params);
	});
}
pkey_test('X25519', function() use ($x25519) {
	return $x25519->derive($x25519->getPublicKey(), array('kdf-type' => 'X963KDF'));
});
?>
--EXPECT--
# not supported
RSA: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA'
ED25519: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'ED25519'
SM2: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'SM2'
# peer
other curve: PEER_KEY_INVALID: The peer public key is invalid or it does not match the algorithm and parameters of the private key
other algorithm: PEER_KEY_INVALID: The peer public key is invalid or it does not match the algorithm and parameters of the private key
similar algorithm: PEER_KEY_INVALID: The peer public key is invalid or it does not match the algorithm and parameters of the private key
key without exchange: PEER_KEY_INVALID: The peer public key is invalid or it does not match the algorithm and parameters of the private key
other group: PEER_KEY_INVALID: The peer public key is invalid or it does not match the algorithm and parameters of the private key
invalid DH key: PEER_KEY_INVALID: The peer public key is invalid or it does not match the algorithm and parameters of the private key
low order X25519 key: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
# params
unknown: PARAM_NOT_SUPPORTED: Parameter 'nnn' is not supported (supported parameters: ecdh-cofactor-mode, kdf-type, kdf-digest, kdf-digest-props, kdf-outlen, kdf-ukm)
type: PARAM_TYPE_INVALID: Parameter 'kdf-outlen' has an invalid type
null byte: PARAM_VALUE_INVALID: Parameter 'kdf-type' must not contain null bytes
unknown kdf: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
unknown digest: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
missing length: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
zero length: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
negative length: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
high length: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
missing digest: DERIVE_FAILED: Deriving of the shared secret failed (invalid parameters or peer public key)
X25519: PARAM_NOT_SUPPORTED: Parameter 'kdf-type' is not supported (supported parameters: none)
