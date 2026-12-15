--TEST--
Crypto\CryptoException::getOpenSSLErrors for failed decryption.
--FILE--
<?php
$cipher = new Crypto\Cipher('aes-128-cbc');
$key = str_repeat('k', 16);
$iv = str_repeat('i', 16);
// the length is not multiple of the block size
try {
	$cipher->decrypt('data', $key, $iv);
}
catch (Crypto\CipherException $e) {
	var_dump($e->getCode() === Crypto\CipherException::FINISH_FAILED);
	var_dump($e->getOpenSSLErrors()[0]->reason);
}
?>
--EXPECT--
bool(true)
string(24) "wrong final block length"
