--TEST--
Crypto\Cipher::__clone with AAD, tag and tag length set.
--SKIPIF--
<?php
// copying of AEAD cipher context is supported since OpenSSL 3.0.13, 3.1.5 and 3.2.0
ini_set('display_errors', '0');
register_shutdown_function(function () {
	$error = error_get_last();
	if ($error && strpos($error['message'], 'Cloning of Cipher object failed') !== false) {
		echo 'skip GCM context copying is not supported (update OpenSSL version)';
	}
});
$cipher = new Crypto\Cipher('aes-128-gcm');
$cipher->encryptInit(str_repeat('k', 16), str_repeat('i', 12));
clone $cipher;
?>
--FILE--
<?php
$key = str_repeat('k', 16);
$iv = str_repeat('i', 12);

// AAD and tag length
$cipher = new Crypto\Cipher('aes-128-gcm');
$cipher->setAAD('additional data');
$cipher->setTagLength(8);
$cipher->encryptInit($key, $iv);
$clone = clone $cipher;

$ct = $cipher->encryptUpdate('data') . $cipher->encryptFinish();
$tag = $cipher->getTag();
var_dump($ct === $clone->encryptUpdate('data') . $clone->encryptFinish());
var_dump(strlen($tag), $tag === $clone->getTag());

// tag
$cipher = new Crypto\Cipher('aes-128-gcm');
$cipher->setAAD('additional data');
$cipher->setTag($tag);
$cipher->decryptInit($key, $iv);
$clone = clone $cipher;
unset($cipher);
var_dump($clone->decryptUpdate($ct) . $clone->decryptFinish());
?>
--EXPECT--
bool(true)
int(8)
bool(true)
string(4) "data"
