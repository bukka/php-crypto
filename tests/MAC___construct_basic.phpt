--TEST--
Crypto\MAC::__construct basic usage.
--FILE--
<?php
$mac = new Crypto\MAC('HMAC', 'key', array('digest' => 'sha256'));
var_dump($mac instanceof Crypto\MAC, $mac instanceof Crypto\Hash);
// names are case insensitive
$mac = new Crypto\MAC('cmac', str_repeat('k', 16), array('cipher' => 'aes-128-cbc'));
var_dump($mac instanceof Crypto\MAC);

function test($algorithm, $key, $params = array()) {
	try {
		new Crypto\MAC($algorithm, $key, $params);
		echo "CREATED\n";
	}
	catch (Crypto\MACException $e) {
		switch ($e->getCode()) {
			case Crypto\MACException::MAC_ALGORITHM_NOT_FOUND:
				echo "NOT FOUND: ";
				break;
			case Crypto\MACException::INIT_FAILED:
				echo "INIT FAILED: ";
				break;
		}
		echo $e->getMessage() . "\n";
	}
}

test('nnn', 'key');
test('HMAC', 'key');
test('HMAC', 'key', array('digest' => 'nnn'));
test('HMAC', '', array('digest' => 'sha256'));
test('CMAC', str_repeat('k', 16));
test('CMAC', 'key', array('cipher' => 'aes-128-cbc'));
test('CMAC', str_repeat('k', 16), array('cipher' => 'aes-256-cbc'));
test('CMAC', str_repeat('k', 32), array('cipher' => 'aes-256-cbc'));

// the existing object can be initialized again but it is not changed by the failure
$mac = new Crypto\MAC('HMAC', 'key', array('digest' => 'sha256'));
try {
	$mac->__construct('HMAC', 'key', array('digest' => 'nnn'));
}
catch (Crypto\MACException $e) {
	echo $mac->getSize() . "\n";
}
$mac->__construct('CMAC', str_repeat('k', 16), array('cipher' => 'aes-128-cbc'));
echo $mac->getAlgorithmName() . ' ' . $mac->getSize() . "\n";
?>
--EXPECT--
bool(true)
bool(false)
bool(true)
NOT FOUND: MAC algorithm 'nnn' not found
INIT FAILED: Initialization of MAC algorithm 'HMAC' failed (invalid key or parameters)
INIT FAILED: Initialization of MAC algorithm 'HMAC' failed (invalid key or parameters)
CREATED
INIT FAILED: Initialization of MAC algorithm 'CMAC' failed (invalid key or parameters)
INIT FAILED: Initialization of MAC algorithm 'CMAC' failed (invalid key or parameters)
INIT FAILED: Initialization of MAC algorithm 'CMAC' failed (invalid key or parameters)
CREATED
32
CMAC 16
