--TEST--
Supplied algorithm name is not changed and it is case insensitive.
--FILE--
<?php
function check($description, $value, $expected) {
	echo $description, ": ", $value === $expected ? "OK" : "CHANGED to $value", "\n";
}

// the string is created in runtime so it is shared just by those variables
$cipher_name = str_replace('_', '-', 'Aes_128_Cbc');
$cipher_copy = $cipher_name;
$unknown = str_replace('_', '-', 'Unknown_Name');

var_dump(Crypto\Cipher::hasAlgorithm($cipher_name));
check('Cipher::hasAlgorithm', $cipher_name, 'Aes-128-Cbc');
var_dump(Crypto\Cipher::hasAlgorithm($unknown));
check('Cipher::hasAlgorithm unknown', $unknown, 'Unknown-Name');

$cipher = new Crypto\Cipher($cipher_name);
var_dump($cipher->getAlgorithmName());
check('Cipher::__construct', $cipher_name, 'Aes-128-Cbc');
try {
	new Crypto\Cipher($unknown);
} catch (Crypto\CipherException $e) {
	echo $e->getMessage(), "\n";
}
check('Cipher::__construct unknown', $unknown, 'Unknown-Name');

$static_name = str_replace('_', '', 'A_e_s');
$mode = str_replace('_', '', 'C_b_c');
var_dump(Crypto\Cipher::$static_name($mode, 128)->getAlgorithmName());
check('Cipher::__callStatic', $static_name, 'Aes');
check('Cipher::__callStatic mode', $mode, 'Cbc');
var_dump(Crypto\Cipher::$cipher_name()->getAlgorithmName());
check('Cipher::__callStatic without arguments', $cipher_name, 'Aes-128-Cbc');

$hash_name = str_replace('_', '', 'Sha_256');
var_dump(Crypto\Hash::hasAlgorithm($hash_name));
var_dump((new Crypto\Hash($hash_name))->getAlgorithmName());
check('Hash::__construct', $hash_name, 'Sha256');
var_dump(Crypto\Hash::$hash_name()->getAlgorithmName());
check('Hash::__callStatic', $hash_name, 'Sha256');

$context = stream_context_create(array(
	'crypto' => array(
		'filters' => array(
			array(
				'type' => 'cipher',
				'action' => 'encrypt',
				'algorithm' => $cipher_name,
				'key' => str_repeat('k', 16),
				'iv' => str_repeat('i', 16),
			)
		)
	),
));
var_dump(is_resource(fopen('crypto.file://' . __FILE__, 'r', false, $context)));
check('stream', $cipher_name, 'Aes-128-Cbc');
check('copy', $cipher_copy, 'Aes-128-Cbc');
?>
--EXPECT--
bool(true)
Cipher::hasAlgorithm: OK
bool(false)
Cipher::hasAlgorithm unknown: OK
string(11) "AES-128-CBC"
Cipher::__construct: OK
Cipher 'Unknown-Name' algorithm not found
Cipher::__construct unknown: OK
string(11) "AES-128-CBC"
Cipher::__callStatic: OK
Cipher::__callStatic mode: OK
string(11) "AES-128-CBC"
Cipher::__callStatic without arguments: OK
bool(true)
string(6) "SHA256"
Hash::__construct: OK
string(6) "SHA256"
Hash::__callStatic: OK
bool(true)
stream: OK
copy: OK
