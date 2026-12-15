--TEST--
Stream cipher filter with ChaCha20-Poly1305 and AES-OCB.
--FILE--
<?php
$filename = __DIR__ . "/stream_filters_cipher_aead.tmp";

function create_context($options) {
	return stream_context_create(array(
		'crypto' => array('filters' => array(array('type' => 'cipher') + $options))
	));
}

function get_meta($stream) {
	$meta = stream_get_meta_data($stream);
	list(, $value) = explode(': ', $meta['wrapper_data'][0]);
	return $value;
}

$algorithms = array(
	'chacha20-poly1305' => str_repeat('k', 32),
	'aes-256-ocb' => str_repeat('k', 32),
);

foreach ($algorithms as $algorithm => $key) {
	// empty, not aligned and larger than any used buffer
	foreach (array(0, 21, 50001) as $size) {
		echo "$algorithm $size\n";
		$data = substr(str_repeat('0123456789abcdef', 4000), 0, $size);
		$options = array(
			'algorithm' => $algorithm,
			'key' => $key,
			'iv' => str_repeat('i', 12),
			'aad' => 'aad',
		);

		// the same result as using of cipher
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setAAD('aad');
		$ct = $cipher->encrypt($data, $key, $options['iv']);
		$tag = $cipher->getTag();

		$stream = fopen("crypto.file://$filename", "w", false,
			create_context(array('action' => 'encrypt') + $options));
		fwrite($stream, $data);
		fflush($stream);
		var_dump(get_meta($stream) === bin2hex($tag));
		fclose($stream);
		var_dump(file_get_contents($filename) === $ct);

		$stream = fopen("crypto.file://$filename", "r", false,
			create_context(array('action' => 'decrypt', 'tag' => $tag) + $options));
		var_dump(stream_get_contents($stream) === $data);
		var_dump(get_meta($stream));
		fclose($stream);
	}

	file_put_contents($filename, 'forged data');
	$context = create_context(array('action' => 'decrypt', 'tag' => $tag) + $options);
	var_dump(file_get_contents("crypto.file://$filename", false, $context));

	$context = create_context(array('action' => 'decrypt') + $options);
	var_dump(@fopen("crypto.file://$filename", "r", false, $context));

	// shorter tag
	$cipher = new Crypto\Cipher($algorithm);
	$cipher->setTagLength(12);
	file_put_contents($filename, $cipher->encrypt('short tag', $key, $options['iv']));
	$context = create_context(array(
		'action' => 'decrypt', 'tag' => $cipher->getTag(), 'aad' => '') + $options);
	var_dump(file_get_contents("crypto.file://$filename", false, $context));
}

// invalid IV length
$context = create_context(array(
	'action' => 'encrypt',
	'algorithm' => 'chacha20-poly1305',
	'key' => $key,
	'iv' => 'nonce123',
));
var_dump(fopen("crypto.file://$filename", "r", false, $context));

// stream cipher and unsupported mode
$options = array('algorithm' => 'chacha20', 'key' => $key, 'iv' => str_repeat('i', 16));
file_put_contents("crypto.file://$filename", $data, 0,
	create_context(array('action' => 'encrypt') + $options));
var_dump(file_get_contents($filename) === $data);
var_dump(file_get_contents("crypto.file://$filename", false,
	create_context(array('action' => 'decrypt') + $options)) === $data);
$options['algorithm'] = 'aes256-wrap';
var_dump(fopen("crypto.file://$filename", "r", false,
	create_context(array('action' => 'encrypt') + $options)));
?>
--CLEAN--
<?php
@unlink(__DIR__ . "/stream_filters_cipher_aead.tmp");
?>
--EXPECTF--
chacha20-poly1305 0
bool(true)
bool(true)
bool(true)
string(7) "success"
chacha20-poly1305 21
bool(true)
bool(true)
bool(true)
string(7) "success"
chacha20-poly1305 50001
bool(true)
bool(true)
bool(true)
string(7) "success"

Warning: file_get_contents(): Reading from the crypto stream failed (authentication failed) in %s on line %d
string(0) ""
bool(false)
string(9) "short tag"
aes-256-ocb 0
bool(true)
bool(true)
bool(true)
string(7) "success"
aes-256-ocb 21
bool(true)
bool(true)
bool(true)
string(7) "success"
aes-256-ocb 50001
bool(true)
bool(true)
bool(true)
string(7) "success"

Warning: file_get_contents(): Reading from the crypto stream failed (authentication failed) in %s on line %d
string(0) ""
bool(false)
string(9) "short tag"

Warning: fopen(): The cipher IV length must be 12 characters in %s on line %d

Warning: fopen(%S): %cailed to open stream: operation failed in %s on line %d
bool(false)
bool(false)
bool(true)

Warning: fopen(): Cipher mode not found in %s on line %d

Warning: fopen(%S): %cailed to open stream: operation failed in %s on line %d
bool(false)
