--TEST--
Crypto\Cipher::getAlgorithms in CCM mode basic usage.
--FILE--
<?php
$algorithms = array_map('strtolower', Crypto\Cipher::getAlgorithms());
foreach ([128, 192, 256] as $key_size) {
	$algorithm = "aes-$key_size-ccm";
	echo $algorithm . ': ' . (in_array($algorithm, $algorithms, true) ? 'found' : 'missing') . "\n";
}
?>
--EXPECT--
aes-128-ccm: found
aes-192-ccm: found
aes-256-ccm: found
