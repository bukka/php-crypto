--TEST--
Stream cipher gcm-siv error
--SKIPIF--
<?php
if (!Crypto\Cipher::hasMode(Crypto\Cipher::MODE_GCM_SIV))
	die("Skip: GCM-SIV mode not supported (update OpenSSL version)");
?>
--FILE--
<?php
$context = stream_context_create(array(
	'crypto' => array(
		'filters' => array(
			array(
				'type' => 'cipher',
				'action' => 'encrypt',
				'algorithm' => 'aes-256-gcm-siv',
				'key' => str_repeat('k', 32),
				'iv'  => str_repeat('i', 12),
			)
		)
	),
));
var_dump(fopen("crypto.file://" . __FILE__, "r", false, $context));
?>
--EXPECTF--
Warning: fopen(): The GCM-SIV mode is not supported in stream in %s on line %d

Warning: fopen(%S): %cailed to open stream: operation failed in %s on line %d
bool(false)
