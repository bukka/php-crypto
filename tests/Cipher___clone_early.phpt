--TEST--
Crypto\Cipher::__clone before the cipher is initialized.
--FILE--
<?php
$key = str_repeat('k', 16);
$iv = str_repeat('i', 16);

function encrypt($cipher, $key, $iv) {
	$cipher->encryptInit($key, $iv);
	return $cipher->encryptUpdate('data') . $cipher->encryptFinish();
}

// clone has to be independent and usable after the original is freed
$cipher = new Crypto\Cipher('aes-128-cbc');
$clone = clone $cipher;
$clone2 = clone $clone;
echo $clone->getAlgorithmName() . "\n";
var_dump($clone->getBlockSize(), $clone->getKeyLength(), $clone->getIVLength());
$expected = encrypt($cipher, $key, $iv);
unset($cipher);
var_dump(encrypt($clone, $key, $iv) === $expected);
$clone2->decryptInit($key, $iv);
var_dump($clone2->decryptUpdate($expected) . $clone2->decryptFinish());

// failed init
$cipher = new Crypto\Cipher('aes-128-cbc');
try {
	$cipher->encryptInit('short', $iv);
} catch (Crypto\CipherException $e) {
	echo $e->getMessage() . "\n";
}
$clone = clone $cipher;
var_dump(encrypt($clone, $key, $iv) === $expected);

// AAD and tag length set before init
$cipher = new Crypto\Cipher('aes-128-gcm');
$cipher->setAAD('additional data');
$cipher->setTagLength(8);
$clone = clone $cipher;
var_dump(encrypt($clone, $key, substr($iv, 0, 12)) === encrypt($cipher, $key, substr($iv, 0, 12)));
var_dump(strlen($clone->getTag()), $clone->getTag() === $cipher->getTag());
?>
--EXPECT--
AES-128-CBC
int(16)
int(16)
int(16)
bool(true)
string(4) "data"
Invalid length of key for cipher 'AES-128-CBC' algorithm (required length: 16)
bool(true)
bool(true)
int(8)
bool(true)
