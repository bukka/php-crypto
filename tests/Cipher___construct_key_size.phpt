--TEST--
Crypto\Cipher::__construct with string and int key size.
--FILE--
<?php
foreach (array(256, '256') as $key_size) {
	$cipher = new Crypto\Cipher('aes', Crypto\Cipher::MODE_CBC, $key_size);
	echo $cipher->getAlgorithmName() . "\n";
	$cipher = new Crypto\Cipher('aes', 'ctr', $key_size);
	echo $cipher->getAlgorithmName() . "\n";
	$cipher = Crypto\Cipher::aes(Crypto\Cipher::MODE_CBC, $key_size);
	echo $cipher->getAlgorithmName() . "\n";
}

// empty key size is the same as no key size
foreach (array(null, '') as $key_size) {
	$cipher = new Crypto\Cipher('aes-128', 'cbc', $key_size);
	echo $cipher->getAlgorithmName() . "\n";
}

// invalid key size
foreach (array(111, '111') as $key_size) {
	try {
		new Crypto\Cipher('aes', 'cbc', $key_size);
	} catch (Crypto\CipherException $e) {
		echo $e->getMessage() . "\n";
	}
}

// stream
foreach (array(128, '128') as $key_size) {
	$context = stream_context_create(array('crypto' => array('filters' => array(array(
		'type' => 'cipher',
		'action' => 'encrypt',
		'algorithm' => 'AES',
		'mode' => 'CBC',
		'key_size' => $key_size,
		'key' => str_repeat('k', 16),
		'iv' => str_repeat('i', 16),
	)))));
	var_dump(is_resource(fopen('crypto.file://' . __FILE__, 'r', false, $context)));
}
?>
--EXPECT--
AES-256-CBC
AES-256-CTR
AES-256-CBC
AES-256-CBC
AES-256-CTR
AES-256-CBC
AES-128-CBC
AES-128-CBC
Cipher 'aes-111-cbc' algorithm not found
Cipher 'aes-111-cbc' algorithm not found
bool(true)
bool(true)
