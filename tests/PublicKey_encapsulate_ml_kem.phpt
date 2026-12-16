--TEST--
Crypto\PublicKey::encapsulate and Crypto\PrivateKey::decapsulate with ML-KEM.
--SKIPIF--
<?php
if (!Crypto\PKey::hasAlgorithm('ML-KEM-768')) die('skip ML-KEM not supported (OpenSSL 3.5+ required)');
?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;

echo "# test vector\n";
// the first vector from the BoringSSL tests
$private = PrivateKey::fromParams('ML-KEM-768', array('seed' => hex2bin(
	'7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d'
	. '8626ed79d451140800e03b59b956f8210e556067407d13dc90fa9e8b872bfb8f')));
$public = $private->getPublicKey();
$encapsulation = $public->encapsulate(array(
	Param::KEM_IKME => hex2bin('147c03f7a5bebba406c8fae1874d7f13c80efe79a3a9a874cc09fe76f6997615')));
echo hash('sha256', $encapsulation->ciphertext) . "\n";
echo bin2hex($encapsulation->sharedSecret) . "\n";
var_dump($private->decapsulate($encapsulation->ciphertext) === $encapsulation->sharedSecret);

echo "# all keys\n";
$algorithms = array('ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'X25519MLKEM768', 'X448MLKEM1024',
	'SecP256r1MLKEM768', 'SecP384r1MLKEM1024');
foreach ($algorithms as $algorithm) {
	$key = PrivateKey::generate($algorithm);
	$result = $key->getPublicKey()->encapsulate();
	echo "$algorithm: " . strlen($result->ciphertext) . ' ' . strlen($result->sharedSecret) . ' ';
	var_dump($key->decapsulate($result->ciphertext) === $result->sharedSecret);
}

echo "# changed ciphertext\n";
$ciphertext = $encapsulation->ciphertext;
$ciphertext[0] = chr(ord($ciphertext[0]) ^ 1);
$secret = $private->decapsulate($ciphertext);
echo strlen($secret) . "\n";
var_dump($secret === $encapsulation->sharedSecret, $secret === $private->decapsulate($ciphertext));

echo "# errors\n";
pkey_test('operation', function() use ($public) {
	return $public->encapsulate(array(Param::KEM_OPERATION => Param::KEM_OPERATION_DHKEM));
});
pkey_test('short ikme', function() use ($public) {
	return $public->encapsulate(array(Param::KEM_IKME => 'short'));
});
pkey_test('empty ciphertext', function() use ($private) {
	return $private->decapsulate('');
});
pkey_test('short ciphertext', function() use ($private, $ciphertext) {
	return $private->decapsulate(substr($ciphertext, 1));
});
pkey_test('long ciphertext', function() use ($private, $ciphertext) {
	return $private->decapsulate($ciphertext . 'a');
});
pkey_test('ML-DSA', function() {
	return PrivateKey::generate('ML-DSA-44')->getPublicKey()->encapsulate();
});
?>
--EXPECT--
# test vector
36829a2f35cbf4deb62c0a12a15c22dae9f8d2c252566fc24f88abe805cb575e
e7184a0975ee3470878d2d159ec83129c8aec253d4ee17b4810311d198cd0368
bool(true)
# all keys
ML-KEM-512: 768 32 bool(true)
ML-KEM-768: 1088 32 bool(true)
ML-KEM-1024: 1568 32 bool(true)
X25519MLKEM768: 1120 64 bool(true)
X448MLKEM1024: 1624 88 bool(true)
SecP256r1MLKEM768: 1153 64 bool(true)
SecP384r1MLKEM1024: 1665 80 bool(true)
# changed ciphertext
32
bool(false)
bool(true)
# errors
operation: PARAM_NOT_SUPPORTED: Parameter 'operation' is not supported (supported parameters: ikme)
short ikme: ENCAPSULATE_FAILED: Encapsulation of the shared secret failed (invalid parameters or public key)
empty ciphertext: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
short ciphertext: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
long ciphertext: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
ML-DSA: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'ML-DSA-44'
