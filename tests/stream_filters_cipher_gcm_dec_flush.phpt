--TEST--
Stream cipher gcm failed authentication is not changed by the next flush
--FILE--
<?php
$filename = __DIR__ . "/stream_filters_cipher_gcm_dec_flush.tmp";
$context = stream_context_create(array(
	'crypto' => array(
		'filters' => array(
			array(
				'type' => 'cipher',
				'action' => 'decrypt',
				'algorithm' => 'aes-256-gcm',
				'key' => str_repeat('x', 32),
				'iv'  => str_repeat('i', 12),
				'tag' => str_repeat('t', 16),
			)
		)
	),
));
$stream = fopen("crypto.file://" . $filename, "w", false, $context);
fwrite($stream, 'forged data');
for ($i = 0; $i < 2; $i++) {
	var_dump(fflush($stream));
	$meta = stream_get_meta_data($stream);
	var_dump($meta['wrapper_data']);
}
fclose($stream);
?>
--CLEAN--
<?php
@unlink(__DIR__ . "/stream_filters_cipher_gcm_dec_flush.tmp");
?>
--EXPECTF--
Warning: fflush(): Flushing of the crypto stream failed (authentication failed) in %s on line %d
bool(false)
array(1) {
  [0]=>
  string(33) "X-PHP-Crypto-Auth-Result: failure"
}
bool(false)
array(1) {
  [0]=>
  string(33) "X-PHP-Crypto-Auth-Result: failure"
}
