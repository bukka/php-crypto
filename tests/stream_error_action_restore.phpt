--TEST--
Stream crypto.file open does not change exceptions to warnings
--FILE--
<?php
function check_exception() {
	try {
		new Crypto\Cipher('unknown');
		echo "NO EXCEPTION\n";
	} catch (Crypto\CipherException $e) {
		echo get_class($e) . ": " . $e->getMessage() . "\n";
	}
}

function open($filters) {
	return fopen('crypto.file://' . __FILE__, 'r', false, stream_context_create(array(
		'crypto' => array('filters' => $filters)
	)));
}

$filter = array(
	'type' => 'cipher',
	'action' => 'encrypt',
	'algorithm' => 'AES-128-CBC',
	'key' => str_repeat('k', 16),
	'iv' => str_repeat('i', 16),
);

// no filter
$stream = open(array());
check_exception();
stream_get_contents($stream);
fclose($stream);
check_exception();

// cipher filter
$stream = open(array($filter));
check_exception();
stream_get_contents($stream);
fclose($stream);
check_exception();

// cipher errors are still warnings in stream
$filter['algorithm'] = 'unknown';
var_dump(open(array($filter)));
check_exception();
?>
--EXPECTF--
Crypto\CipherException: Cipher 'unknown' algorithm not found
Crypto\CipherException: Cipher 'unknown' algorithm not found
Crypto\CipherException: Cipher 'unknown' algorithm not found
Crypto\CipherException: Cipher 'unknown' algorithm not found

Warning: fopen(): Cipher 'unknown' algorithm not found in %s on line %d

Warning: fopen(%S): %cailed to open stream: operation failed in %s on line %d
bool(false)
Crypto\CipherException: Cipher 'unknown' algorithm not found
