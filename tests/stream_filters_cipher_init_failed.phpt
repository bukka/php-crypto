--TEST--
Stream cipher initialization failure
--SKIPIF--
<?php
if (!Crypto\Cipher::hasAlgorithm('bf-cbc')) die('Skip: BF-CBC is not supported');
try {
	(new Crypto\Cipher('bf-cbc'))->encryptInit(str_repeat('k', 16), str_repeat('i', 8));
	die('Skip: legacy provider is loaded');
} catch (Crypto\CipherException $e) {}
?>
--FILE--
<?php
$context = stream_context_create(array(
	'crypto' => array(
		'filters' => array(
			array(
				'type' => 'cipher',
				'action' => 'encrypt',
				'algorithm' => 'bf-cbc',
				'key' => str_repeat('k', 16),
				'iv'  => str_repeat('i', 8),
			)
		)
	),
));
var_dump(fopen("crypto.file://" . __FILE__, "r", false, $context));
?>
--EXPECTF--
Warning: fopen(): The cipher initialization failed (unsupported) in %s on line %d

Warning: fopen(%S): %cailed to open stream: operation failed in %s on line %d
bool(false)
