--TEST--
Crypto\PublicKey::encapsulate and Crypto\PrivateKey::decapsulate with DHKEM.
--SKIPIF--
<?php
try {
	Crypto\PrivateKey::generate('X25519')->getPublicKey()->encapsulate();
} catch (Crypto\PKeyException $e) {
	die('skip DHKEM not supported (OpenSSL 3.2+ required)');
}
?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;
use Crypto\PublicKey;

echo "# test vectors\n";
// RFC 9180 (A.1.1 and A.3.1)
$x25519 = PrivateKey::fromParams('X25519', array(
	'priv' => hex2bin('4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8')));
$x25519_public = PublicKey::fromParams('X25519', array(
	'pub' => hex2bin('3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d')));
$ec_point = hex2bin('04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a82'
	. '6a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0');
$ec = PrivateKey::fromParams('EC', array('group' => 'P-256', 'pub' => $ec_point,
	'priv' => hex2bin('f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2')));
$ec_public = PublicKey::fromParams('EC', array('group' => 'P-256', 'pub' => $ec_point));
$tests = array(
	array($x25519, $x25519_public, '7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234'),
	array($ec, $ec_public, '4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e'),
);
foreach ($tests as list($private, $public, $ikme)) {
	$encapsulation = $public->encapsulate(array(Param::KEM_IKME => hex2bin($ikme)));
	echo bin2hex($encapsulation->ciphertext) . "\n";
	echo bin2hex($encapsulation->sharedSecret) . "\n";
	var_dump($private->decapsulate($encapsulation->ciphertext) === $encapsulation->sharedSecret);
}

echo "# all keys\n";
$algorithms = array(
	'X25519' => array(),
	'X448' => array(),
	'P-256' => array('group' => 'P-256'),
	'P-384' => array('group' => 'P-384'),
	'P-521' => array('group' => 'P-521'),
);
$params = array(Param::KEM_OPERATION => Param::KEM_OPERATION_DHKEM);
foreach ($algorithms as $name => $key_params) {
	$private = PrivateKey::generate($key_params ? 'EC' : $name, $key_params);
	$encapsulation = $private->getPublicKey()->encapsulate();
	echo "$name: " . strlen($encapsulation->ciphertext) . ' ' . strlen($encapsulation->sharedSecret) . ' ';
	var_dump($private->decapsulate($encapsulation->ciphertext, $params) === $encapsulation->sharedSecret);
}

echo "# errors\n";
pkey_test('not supported curve', function() {
	return PrivateKey::generate('EC', array('group' => 'secp256k1'))->getPublicKey()->encapsulate();
});
pkey_test('operation', function() use ($x25519_public) {
	return $x25519_public->encapsulate(array(Param::KEM_OPERATION => Param::KEM_OPERATION_RSASVE));
});
pkey_test('parameter', function() use ($x25519_public) {
	return $x25519_public->encapsulate(array('nnn' => 1));
});
pkey_test('short ikme', function() use ($x25519_public) {
	return $x25519_public->encapsulate(array(Param::KEM_IKME => 'short'));
});
$low_order_point = str_repeat("\0", 32);
pkey_test('low order public key', function() use ($low_order_point) {
	return PublicKey::fromParams('X25519', array('pub' => $low_order_point))->encapsulate();
});
pkey_test('low order ciphertext', function() use ($x25519, $low_order_point) {
	return $x25519->decapsulate($low_order_point);
});
pkey_test('point not on curve', function() use ($ec, $ec_point) {
	$ec_point[64] = "\xa1";
	return $ec->decapsulate($ec_point);
});
pkey_test('ciphertext length', function() use ($x25519) {
	return $x25519->decapsulate(str_repeat('a', 33));
});

echo "# private key without public key\n";
$private = PrivateKey::fromParams('EC', array('group' => 'P-256', 'priv' => $ec->getParam('priv')));
$encapsulation = $ec_public->encapsulate();
try {
	// OpenSSL 4.0+ calculates the public key
	var_dump($private->decapsulate($encapsulation->ciphertext) === $encapsulation->sharedSecret);
} catch (Crypto\PKeyException $e) {
	var_dump($e->getCode() === Crypto\PKeyException::PUBLIC_KEY_MISSING);
}
?>
--EXPECT--
# test vectors
37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431
fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc
bool(true)
04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4
c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8
bool(true)
# all keys
X25519: 32 32 bool(true)
X448: 56 64 bool(true)
P-256: 65 32 bool(true)
P-384: 97 48 bool(true)
P-521: 133 64 bool(true)
# errors
not supported curve: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'EC'
operation: ENCAPSULATE_FAILED: Encapsulation of the shared secret failed (invalid parameters or public key)
parameter: PARAM_NOT_SUPPORTED: Parameter 'nnn' is not supported (supported parameters: operation, ikme)
short ikme: ENCAPSULATE_FAILED: Encapsulation of the shared secret failed (invalid parameters or public key)
low order public key: ENCAPSULATE_FAILED: Encapsulation of the shared secret failed (invalid parameters or public key)
low order ciphertext: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
point not on curve: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
ciphertext length: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
# private key without public key
bool(true)
