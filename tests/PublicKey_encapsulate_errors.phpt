--TEST--
Crypto\PublicKey::encapsulate and Crypto\PrivateKey::decapsulate errors.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PrivateKey;

echo "# not supported\n";
$algorithms = array(
	'RSA-PSS' => array('bits' => 1024),
	'DH' => array('group' => 'ffdhe2048'),
	'ED25519' => array(),
	'SM2' => array(),
);
foreach ($algorithms as $algorithm => $params) {
	$key = PrivateKey::generate($algorithm, $params);
	pkey_test('encapsulate', function() use ($key) {
		return $key->getPublicKey()->encapsulate();
	});
	pkey_test('decapsulate', function() use ($key) {
		return $key->decapsulate('a');
	});
}

$private = PrivateKey::generate('RSA', array('bits' => 1024));
$public = $private->getPublicKey();
$ciphertext = $public->encapsulate()->ciphertext;

echo "# params\n";
$tests = array(
	'unknown' => array('nnn' => 1),
	'type' => array('operation' => 1),
	'null byte' => array('operation' => "RSASVE\0"),
	'unknown operation' => array('operation' => 'nnn'),
	'empty operation' => array('operation' => ''),
	'operation of other keys' => array('operation' => 'DHKEM'),
);
foreach ($tests as $name => $params) {
	pkey_test($name, function() use ($public, $params) {
		return $public->encapsulate($params);
	});
	pkey_test($name, function() use ($private, $ciphertext, $params) {
		return $private->decapsulate($ciphertext, $params);
	});
}

echo "# ciphertext\n";
$tests = array(
	'empty' => '',
	'short' => substr($ciphertext, 1),
	'long' => $ciphertext . 'a',
	'higher than modulus' => str_repeat("\xff", strlen($ciphertext)),
);
foreach ($tests as $name => $value) {
	pkey_test($name, function() use ($private, $value) {
		return $private->decapsulate($value);
	});
}
?>
--EXPECT--
# not supported
encapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA-PSS'
decapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'RSA-PSS'
encapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'DH'
decapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'DH'
encapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'ED25519'
decapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'ED25519'
encapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'SM2'
decapsulate: OPERATION_NOT_SUPPORTED: The operation is not supported by the key algorithm 'SM2'
# params
unknown: PARAM_NOT_SUPPORTED: Parameter 'nnn' is not supported (supported parameters: operation)
unknown: PARAM_NOT_SUPPORTED: Parameter 'nnn' is not supported (supported parameters: operation)
type: PARAM_TYPE_INVALID: Parameter 'operation' has an invalid type
type: PARAM_TYPE_INVALID: Parameter 'operation' has an invalid type
null byte: PARAM_VALUE_INVALID: Parameter 'operation' must not contain null bytes
null byte: PARAM_VALUE_INVALID: Parameter 'operation' must not contain null bytes
unknown operation: ENCAPSULATE_FAILED: Encapsulation of the shared secret failed (invalid parameters or public key)
unknown operation: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
empty operation: ENCAPSULATE_FAILED: Encapsulation of the shared secret failed (invalid parameters or public key)
empty operation: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
operation of other keys: ENCAPSULATE_FAILED: Encapsulation of the shared secret failed (invalid parameters or public key)
operation of other keys: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
# ciphertext
empty: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
short: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
long: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
higher than modulus: DECAPSULATE_FAILED: Decapsulation of the shared secret failed (invalid parameters or ciphertext)
