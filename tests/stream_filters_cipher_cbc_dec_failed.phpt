--TEST--
Stream cipher cbc failed decryption
--FILE--
<?php
$filename = __DIR__ . "/stream_filters_cipher_cbc_dec_failed.tmp";
$algorithm = 'aes-256-cbc';
$key = str_repeat('x', 32);
$iv = str_repeat('i', 16);

function context($key) {
	return stream_context_create(array(
		'crypto' => array(
			'filters' => array(
				array(
					'type' => 'cipher',
					'action' => 'decrypt',
					'algorithm' => $GLOBALS['algorithm'],
					'key' => $key,
					'iv'  => $GLOBALS['iv'],
				)
			)
		),
	));
}

// the last block is not complete
$cipher = new Crypto\Cipher($algorithm);
$data = substr($cipher->encrypt(str_repeat('d', 10000), $key, $iv), 0, -1);

echo "read\n";
file_put_contents($filename, $data);
$stream = fopen("crypto.file://" . $filename, "r", false, context($key));
$result = '';
while (!feof($stream)) {
	$result .= fread($stream, 1000);
}
var_dump(strlen($result) > 8000, trim($result, 'd'));
// the failure is reported just once
var_dump((string) fread($stream, 1000));
fclose($stream);

echo "partial read\n";
$stream = fopen("crypto.file://" . $filename, "r", false, context($key));
var_dump(fread($stream, 10));
fclose($stream);

echo "flush\n";
$stream = fopen("crypto.file://" . $filename, "w", false, context($key));
var_dump(fwrite($stream, $data) === strlen($data));
var_dump(fflush($stream));
fclose($stream);

echo "close\n";
$stream = fopen("crypto.file://" . $filename, "w", false, context($key));
fwrite($stream, $data);
// the result depends on the PHP version
fclose($stream);

// nothing is left in the queue
try {
	$cipher->setAAD('aad');
}
catch (Crypto\CipherException $e) {
	var_dump($e->getOpenSSLErrors());
}
?>
--CLEAN--
<?php
@unlink(__DIR__ . "/stream_filters_cipher_cbc_dec_failed.tmp");
?>
--EXPECTF--
read

Warning: fread(): Reading from the crypto stream failed (wrong final block length) in %s on line %d
bool(true)
string(0) ""
string(0) ""
partial read
string(10) "dddddddddd"
flush
bool(true)

Warning: fflush(): Flushing of the crypto stream failed (wrong final block length) in %s on line %d
bool(false)
close

Warning: fclose(): Flushing of the crypto stream failed (wrong final block length) in %s on line %d
array(0) {
}
