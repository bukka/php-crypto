--TEST--
Crypto\KDF::derive basic usage.
--FILE--
<?php
$codes = array_flip((new ReflectionClass('Crypto\KDFException'))->getConstants());

function test($callback) {
	global $codes;
	try {
		$result = $callback();
		echo is_string($result) ? 'DERIVED ' . strlen($result) . "\n" : "CREATED\n";
	}
	catch (Crypto\KDFException $e) {
		echo $codes[$e->getCode()] . ': ' . $e->getMessage() . "\n";
	}
}

$params = array('digest' => 'sha256', 'salt' => 'salt', 'iter' => 2);
$expected = hash_pbkdf2('sha256', 'pass', 'salt', 2, 40, true);

// parameters can be passed to constructor, derive or both
$kdf = new Crypto\KDF('PBKDF2', $params + array('pass' => 'pass'));
var_dump($kdf->derive(40) === $expected);
$kdf = new Crypto\KDF('PBKDF2');
var_dump($kdf->derive(40, $params + array('pass' => 'pass')) === $expected);
$kdf = new Crypto\KDF('PBKDF2', $params);
var_dump($kdf->derive(40, array('pass' => 'pass')) === $expected);

// the derive parameters have precedence but they are used just for a single call
var_dump($kdf->derive(16, array('pass' => 'other', 'digest' => 'sha512', 'salt' => 'other'))
	=== hash_pbkdf2('sha512', 'other', 'other', 2, 16, true));
test(function() use ($kdf) {
	return $kdf->derive(40);
});
var_dump($kdf->derive(40, array('pass' => 'pass')) === $expected);

// empty password
var_dump($kdf->derive(40, array('pass' => '')) === hash_pbkdf2('sha256', '', 'salt', 2, 40, true));

// changing of the references later does not have any effect
$salt = 'salt';
$params['salt'] = &$salt;
$kdf = new Crypto\KDF('PBKDF2', $params);
$salt = 'other';
var_dump($kdf->derive(40, array('pass' => 'pass')) === $expected);

// errors
foreach (array(0, -1) as $length) {
	test(function() use ($kdf, $length) {
		return $kdf->derive($length, array('pass' => 'pass'));
	});
}
foreach (array(array('password' => 'pass'), array('pass'), array('pass' => 1), array('digest' => 'nnn')) as $params) {
	test(function() use ($kdf, $params) {
		return $kdf->derive(16, $params);
	});
}
// the object is still usable
var_dump($kdf->derive(40, array('pass' => 'pass')) === $expected);
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
DERIVATION_FAILED: KDF derivation failed (missing or invalid parameters)
bool(true)
bool(true)
bool(true)
KEY_LENGTH_LOW: The key length is too low
KEY_LENGTH_LOW: The key length is too low
PARAM_NOT_SUPPORTED: KDF parameter 'password' is not supported by the algorithm
PARAM_NOT_SUPPORTED: KDF parameter '0' is not supported by the algorithm
PARAM_TYPE_INVALID: KDF parameter 'pass' has an invalid type
DERIVATION_FAILED: KDF derivation failed (missing or invalid parameters)
bool(true)
