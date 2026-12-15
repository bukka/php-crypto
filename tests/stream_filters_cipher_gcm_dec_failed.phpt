--TEST--
Stream cipher gcm failed authentication
--FILE--
<?php
$filename = __DIR__ . "/stream_filters_cipher_gcm_dec_failed.tmp";
$key = str_repeat('x', 32);
$iv = str_repeat('i', 12);

function context($options) {
	return stream_context_create(array(
		'crypto' => array(
			'filters' => array(
				array(
					'type' => 'cipher',
					'action' => 'decrypt',
					'algorithm' => 'aes-256-gcm',
					'key' => $GLOBALS['key'],
					'iv'  => $GLOBALS['iv'],
				) + $options
			)
		),
	));
}

function encrypt($data) {
	$cipher = new Crypto\Cipher('aes-256-gcm');
	$result = $cipher->encrypt($data, $GLOBALS['key'], $GLOBALS['iv']);
	$result[0] = $result[0] ^ 'x';
	file_put_contents($GLOBALS['filename'], $result);
	return array('tag' => $cipher->getTag());
}

echo "SMALL FILE\n";
$context = context(encrypt('data'));
var_dump((string) file_get_contents("crypto.file://" . $filename, false, $context));
$stream = fopen("crypto.file://" . $filename, "r", false, $context);
$result = '';
while (!feof($stream)) {
	$result .= fread($stream, 2);
}
var_dump($result);
// it is reported just once
var_dump((string) fread($stream, 2));
$meta = stream_get_meta_data($stream);
var_dump($meta['wrapper_data'][0]);
fclose($stream);

echo "LARGE FILE\n";
$context = context(encrypt(str_repeat('d', 100000)));
var_dump(strlen(file_get_contents("crypto.file://" . $filename, false, $context)) < 100000);

echo "WRITE\n";
$stream = fopen("crypto.file://" . $filename, "w", false, $context);
fwrite($stream, 'data');
fclose($stream);

echo "OPTIONS\n";
foreach (array(
	array(),
	array('tag' => null),
	array('tag' => 1234),
	array('tag' => ''),
	array('tag' => 'abc'),
	array('tag' => str_repeat('a', 17)),
	array('tag' => str_repeat('a', 16), 'aad' => 1),
) as $options) {
	var_dump(@fopen("crypto.file://" . $filename, "r", false, context($options)));
	set_error_handler(function($no, $message) {
		echo "$message\n";
		restore_error_handler();
		return true;
	});
	@fopen("crypto.file://" . $filename, "r", false, context($options));
}
?>
--CLEAN--
<?php
@unlink(__DIR__ . "/stream_filters_cipher_gcm_dec_failed.tmp");
?>
--EXPECTF--
SMALL FILE

Warning: file_get_contents(): Reading from the crypto stream failed (authentication failed) in %s on line %d
string(0) ""

Warning: fread(): Reading from the crypto stream failed (authentication failed) in %s on line %d
string(0) ""
string(0) ""
string(33) "X-PHP-Crypto-Auth-Result: failure"
LARGE FILE

Warning: file_get_contents(): Reading from the crypto stream failed (authentication failed) in %s on line %d
bool(true)
WRITE

Warning: fclose(): Flushing of the crypto stream failed (authentication failed) in %s on line %d
OPTIONS
bool(false)
fopen(): The cipher context parameter 'tag' is required for decryption in authenticated mode
bool(false)
fopen(): The cipher tag has to be a string
bool(false)
fopen(): The cipher tag has to be a string
bool(false)
fopen(): Tag length can't be lower than 32 bits (4 characters)
bool(false)
fopen(): Tag length can't be lower than 32 bits (4 characters)
bool(false)
fopen(): Tag length can't exceed 128 bits (16 characters)
bool(false)
fopen(): The cipher AAD has to be a string
