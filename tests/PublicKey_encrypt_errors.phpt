--TEST--
Crypto\PublicKey::encrypt and Crypto\PrivateKey::decrypt errors.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\Param;
use Crypto\PrivateKey;

$key = pkey_rsa_1024();
$public = $key->getPublicKey();
$oaep = array(Param::PAD_MODE => Param::PAD_MODE_OAEP);
$encrypted = $public->encrypt('data', $oaep);

echo "# not supported\n";
$algorithms = array('EC' => array('group' => 'P-256'), 'X25519' => array(), 'RSA-PSS' => array('bits' => 1024));
foreach ($algorithms as $algorithm => $params) {
	$other_key = PrivateKey::generate($algorithm, $params);
	pkey_test($algorithm, function() use ($other_key) {
		return $other_key->getPublicKey()->encrypt('data');
	});
	pkey_test($algorithm, function() use ($other_key) {
		return $other_key->decrypt('data');
	});
}

echo "# params\n";
function code($name, $callback) {
	// the list of the supported parameters depends on the OpenSSL version
	ob_start();
	pkey_test($name, $callback);
	echo implode(':', array_slice(explode(':', trim(ob_get_clean())), 0, 2)) . "\n";
}
$tests = array(
	'unknown' => array('nnn' => 1),
	'type' => array('oaep-label' => 1),
	'null byte' => array('pad-mode' => "oaep\0"),
	'unknown padding' => array('pad-mode' => 'nnn'),
	'signature padding' => array('pad-mode' => 'pss'),
	'unknown digest' => array('pad-mode' => 'oaep', 'digest' => 'nnn'),
	'unknown MGF1 digest' => array('pad-mode' => 'oaep', 'mgf1-digest' => 'nnn'),
);
foreach ($tests as $name => $params) {
	code($name, function() use ($public, $params) {
		return $public->encrypt('data', $params);
	});
	code($name, function() use ($key, $encrypted, $params) {
		return $key->decrypt($encrypted, $params);
	});
}

echo "# data\n";
$tests = array(
	'empty' => '',
	'short' => substr($encrypted, 0, -1),
	'long' => $encrypted . 'a',
	'changed' => substr_replace($encrypted, chr(ord($encrypted[60]) ^ 1), 60, 1),
	'higher than modulus' => str_repeat("\xff", 128),
);
foreach ($tests as $name => $data) {
	pkey_test($name, function() use ($key, $data, $oaep) {
		return $key->decrypt($data, $oaep);
	});
}
pkey_test('other label', function() use ($key, $encrypted, $oaep) {
	return $key->decrypt($encrypted, $oaep + array('oaep-label' => 'label'));
});
pkey_test('other digest', function() use ($key, $encrypted, $oaep) {
	return $key->decrypt($encrypted, $oaep + array('digest' => 'sha256'));
});
pkey_test('other key', function() use ($encrypted, $oaep) {
	return PrivateKey::generate('RSA', array('bits' => 1024))->decrypt($encrypted, $oaep);
});
$sm2 = PrivateKey::generate('SM2');
$sm2_encrypted = $sm2->getPublicKey()->encrypt('data');
pkey_test('SM2 empty', function() use ($sm2) {
	return $sm2->getPublicKey()->encrypt('');
});
pkey_test('SM2 changed', function() use ($sm2, $sm2_encrypted) {
	$last = strlen($sm2_encrypted) - 1;
	$sm2_encrypted[$last] = chr(ord($sm2_encrypted[$last]) ^ 1);
	return $sm2->decrypt($sm2_encrypted);
});
pkey_test('SM2 invalid', function() use ($sm2) {
	return $sm2->decrypt('data');
});
?>
--EXPECT--
# not supported
EC: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'EC'
EC: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'EC'
X25519: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
X25519: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'X25519'
RSA-PSS: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA-PSS'
RSA-PSS: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA-PSS'
# params
unknown: PARAM_NOT_SUPPORTED
unknown: PARAM_NOT_SUPPORTED
type: PARAM_TYPE_INVALID
type: PARAM_TYPE_INVALID
null byte: PARAM_VALUE_INVALID
null byte: PARAM_VALUE_INVALID
unknown padding: ENCRYPT_FAILED
unknown padding: DECRYPT_FAILED
signature padding: ENCRYPT_FAILED
signature padding: DECRYPT_FAILED
unknown digest: ENCRYPT_FAILED
unknown digest: DECRYPT_FAILED
unknown MGF1 digest: ENCRYPT_FAILED
unknown MGF1 digest: DECRYPT_FAILED
# data
empty: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
short: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
long: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
changed: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
higher than modulus: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
other label: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
other digest: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
other key: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
SM2 empty: ENCRYPT_FAILED: Encryption failed (invalid parameters or length of the data)
SM2 changed: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
SM2 invalid: DECRYPT_FAILED: Decryption failed (invalid parameters, data or key)
