--TEST--
Crypto\Cipher with stream ciphers and unsupported modes.
--FILE--
<?php
function check($name, $callback) {
	echo $name, ": ";
	try {
		var_dump($callback());
	} catch (Crypto\CipherException $e) {
		echo $e->getMessage(), "\n";
	}
}

// RFC 8439 2.4.2 - the IV is a block counter (32 bits little endian) and nonce
$key = hex2bin('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
$iv = hex2bin('01000000' . '000000000000004a00000000');
$text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip " .
	"for the future, sunscreen would be it.";
$ct = hex2bin(
	'6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b' .
	'f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8' .
	'07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736' .
	'5af90bbf74a35be6b40b8eedf2785e42874d'
);

$cipher = new Crypto\Cipher('chacha20');
var_dump($cipher->getMode());
var_dump($cipher->encrypt($text, $key, $iv) === $ct);
$cipher = new Crypto\Cipher('chacha20');
$cipher->decryptInit($key, $iv);
var_dump($cipher->decryptUpdate($ct) . $cipher->decryptFinish() === $text);

check('tag', function () {
	$cipher = new Crypto\Cipher('chacha20');
	return $cipher->setTag(str_repeat('t', 16));
});
check('short IV', function () use ($key) {
	$cipher = new Crypto\Cipher('chacha20');
	return $cipher->encrypt('data', $key, str_repeat('i', 12));
});

// unsupported mode
check('wrap encrypt', function () {
	$cipher = new Crypto\Cipher('aes128-wrap');
	return $cipher->encrypt(str_repeat('d', 16), str_repeat('k', 16), str_repeat('i', 8));
});
check('wrap decryptInit', function () {
	$cipher = new Crypto\Cipher('aes128-wrap');
	return $cipher->decryptInit(str_repeat('k', 16), str_repeat('i', 8));
});
check('wrap decryptUpdate', function () {
	$cipher = new Crypto\Cipher('aes128-wrap');
	return $cipher->decryptUpdate('data');
});
check('wrap tag', function () {
	$cipher = new Crypto\Cipher('aes128-wrap');
	return $cipher->setTag(str_repeat('t', 16));
});
check('wrap AAD', function () {
	$cipher = new Crypto\Cipher('aes128-wrap');
	return $cipher->setAAD('aad');
});
?>
--EXPECT--
int(0)
bool(true)
bool(true)
tag: The authentication is not supported for stream cipher mode
short IV: Invalid length of initial vector for cipher 'CHACHA20' algorithm (required length: 16)
wrap encrypt: Cipher mode not found
wrap decryptInit: Cipher mode not found
wrap decryptUpdate: Cipher object is not initialized for decryption
wrap tag: Cipher mode not found
wrap AAD: Cipher mode not found
