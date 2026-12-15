--TEST--
Crypto\Cipher in GCM-SIV mode with empty data.
--SKIPIF--
<?php
if (!Crypto\Cipher::hasMode(Crypto\Cipher::MODE_GCM_SIV))
	die("Skip: GCM-SIV mode not supported (update OpenSSL version)");
try {
	$cipher = new Crypto\Cipher('aes-128-gcm-siv');
	$cipher->encrypt('', str_repeat('k', 16), str_repeat('i', 12));
} catch (Crypto\CipherException $e) {
	die("Skip: GCM-SIV mode does not support empty data (update OpenSSL version)");
}
?>
--FILE--
<?php
// RFC 8452 Appendix C
$key = hex2bin('01000000000000000000000000000000');
$iv = hex2bin('030000000000000000000000');
$tag = hex2bin('dc20e2d83f25705bb49e439eca56de25');

$cipher = new Crypto\Cipher('aes-128-gcm-siv');
var_dump($cipher->encrypt('', $key, $iv), $cipher->getTag() === $tag);

$cipher = new Crypto\Cipher('aes-128-gcm-siv');
$cipher->encryptInit($key, $iv);
var_dump($cipher->encryptFinish(), $cipher->getTag() === $tag);

$cipher = new Crypto\Cipher('aes-128-gcm-siv');
$cipher->setTag($tag);
var_dump($cipher->decrypt('', $key, $iv));

$cipher = new Crypto\Cipher('aes-128-gcm-siv');
$cipher->setTag($tag);
$cipher->decryptInit($key, $iv);
var_dump($cipher->decryptFinish());

// with AAD
$cipher = new Crypto\Cipher('aes-128-gcm-siv');
$cipher->setAAD('aad');
$cipher->encrypt('', $key, $iv);
$tag = $cipher->getTag();
foreach (array('aad', 'bad') as $aad) {
	try {
		$cipher = new Crypto\Cipher('aes-128-gcm-siv');
		$cipher->setAAD($aad);
		$cipher->setTag($tag);
		$cipher->decryptInit($key, $iv);
		var_dump($cipher->decryptFinish());
	} catch (Crypto\CipherException $e) {
		echo $e->getMessage(), "\n";
	}
}
?>
--EXPECT--
string(0) ""
bool(true)
string(0) ""
bool(true)
string(0) ""
string(0) ""
string(0) ""
Tag verification failed
