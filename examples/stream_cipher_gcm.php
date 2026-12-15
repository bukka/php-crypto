<?php

// INIT

// temporary file
$filename = tempnam(sys_get_temp_dir(), 'php_crypto_');
// use AES with GCM mode
$algorithm = 'aes-256-gcm';
$key = str_repeat('x', 32);
$iv = str_repeat('i', 16);
$data = str_repeat('a', 16);


// ---------------------------
// WRITE to the encrypted file

// create a stream context with cipher filter
$context_write = stream_context_create(array(
	'crypto' => array(
		'filters' => array(
			array(
				'type' => 'cipher',
				'action' => 'encrypt',
				'algorithm' => $algorithm,
				'key' => $key,
				'iv'  => $iv,
			)
		)
	),
));
$stream_write = fopen("crypto.file://" . $filename, "w", false, $context_write);
if (!$stream_write) {
	exit;
}
fwrite($stream_write, $data);
fflush($stream_write);
echo "FILE '$filename' encrypted (base64):" . PHP_EOL;
echo base64_encode(file_get_contents($filename));
echo PHP_EOL;
echo "META FIELDS:" . PHP_EOL;
$meta_write = stream_get_meta_data($stream_write);
print_r($meta_write);
echo PHP_EOL;
// the tag is in hex format and has to be stored with the encrypted file
$tag = hex2bin(substr($meta_write['wrapper_data'][0], strlen('X-PHP-Crypto-Auth-Tag: ')));
fclose($stream_write);


// ---------------------------
// READ encrypted file

// create a stream context with cipher filter
$context_read = stream_context_create(array(
	'crypto' => array(
		'filters' => array(
			array(
				'type' => 'cipher',
				'action' => 'decrypt',
				'algorithm' => $algorithm,
				'key' => $key,
				'iv'  => $iv,
				'tag' => $tag,
			)
		)
	),
));
echo "FILE '$filename' decrypted (plain):" . PHP_EOL;
$stream_read = fopen("crypto.file://" . $filename, "r", false, $context_read);
if (!$stream_read) {
	exit;
}
// the data should not be used before everything is read and the tag is verified
$result = '';
while (!feof($stream_read)) {
	$data = fread($stream_read, 5);
	if ($data === false) {
		// the authentication failed
		$result = false;
		break;
	}
	$result .= $data;
}
var_dump($result);
echo "META FIELDS:" . PHP_EOL;
print_r(stream_get_meta_data($stream_read));
echo PHP_EOL;


// ---------------------------
// DELETE the temporary file
if (unlink($filename)) {
	echo "FILE '$filename' deleted" . PHP_EOL;
}