--TEST--
Crypto\MAC::__construct parameters check.
--FILE--
<?php
$codes = array_flip((new ReflectionClass('Crypto\MACException'))->getConstants());

function test($algorithm, $params) {
	global $codes;
	try {
		$mac = new Crypto\MAC($algorithm, str_repeat('k', 16), $params);
		echo "CREATED {$mac->getSize()}\n";
	}
	catch (Crypto\MACException $e) {
		echo $codes[$e->getCode()] . ': ' . $e->getMessage() . "\n";
	}
}

$digest = 'sha256';
test('HMAC', array('digest' => &$digest));

echo "# not supported\n";
test('HMAC', array('digest' => 'sha256', 'cipher' => 'aes-128-cbc'));
test('HMAC', array('digets' => 'sha256'));
test('HMAC', array("digest\0" => 'sha256'));
test('HMAC', array('sha256'));
test('HMAC', array(-1 => 'sha256'));
// the key is always passed as an argument and the rest is internal
test('HMAC', array('digest' => 'sha256', 'key' => 'other'));
test('HMAC', array('digest' => 'sha256', 'tls-data-size' => 64));
test('HMAC', array('digest' => 'sha256', 'digest-noinit' => 1));
test('HMAC', array('digest' => 'sha256', 'digest-oneshot' => 1));

echo "# type\n";
test('HMAC', array('digest' => 256));
test('HMAC', array('digest' => null));
test('HMAC', array('digest' => array('sha256')));
test('KMAC128', array('size' => '16'));
test('KMAC128', array('size' => 16.0));
test('KMAC128', array('custom' => 1));

echo "# value\n";
test('HMAC', array('digest' => "sha256\0"));
test('KMAC128', array('size' => -1));
test('KMAC128', array('size' => 0));
test('KMAC128', array('size' => 20));
test('KMAC128', array('size' => 20, 'xof' => true, 'custom' => "a\0b"));

echo "# iv\n";
test('GMAC', array('cipher' => 'aes-128-gcm'));
test('GMAC', array('cipher' => 'aes-128-gcm', 'iv' => ''));
test('GMAC', array('cipher' => 'aes-128-gcm', 'iv' => str_repeat('i', 12)));
?>
--EXPECT--
CREATED 32
# not supported
PARAM_NOT_SUPPORTED: MAC parameter 'cipher' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter 'digets' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter 'digest' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter '0' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter '-1' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter 'key' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter 'tls-data-size' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter 'digest-noinit' is not supported by the algorithm
PARAM_NOT_SUPPORTED: MAC parameter 'digest-oneshot' is not supported by the algorithm
# type
PARAM_TYPE_INVALID: MAC parameter 'digest' has an invalid type
PARAM_TYPE_INVALID: MAC parameter 'digest' has an invalid type
PARAM_TYPE_INVALID: MAC parameter 'digest' has an invalid type
PARAM_TYPE_INVALID: MAC parameter 'size' has an invalid type
PARAM_TYPE_INVALID: MAC parameter 'size' has an invalid type
PARAM_TYPE_INVALID: MAC parameter 'custom' has an invalid type
# value
PARAM_VALUE_INVALID: MAC parameter 'digest' must not contain null bytes
INIT_FAILED: Initialization of MAC algorithm 'KMAC128' failed (invalid key or parameters)
INIT_FAILED: Initialization of MAC algorithm 'KMAC128' failed (invalid key or parameters)
CREATED 20
CREATED 20
# iv
IV_REQUIRED: MAC algorithm 'GMAC' requires iv parameter
INIT_FAILED: Initialization of MAC algorithm 'GMAC' failed (invalid key or parameters)
CREATED 16
