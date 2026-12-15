--TEST--
Crypto\Cipher in GCM-SIV mode.
--SKIPIF--
<?php
if (!Crypto\Cipher::hasMode(Crypto\Cipher::MODE_GCM_SIV))
	die("Skip: GCM-SIV mode not supported (update OpenSSL version)");
?>
--FILE--
<?php
use Crypto\Cipher;

function check($name, $callback) {
	echo $name, ": ";
	try {
		var_dump($callback());
	} catch (Crypto\CipherException $e) {
		echo $e->getMessage(), "\n";
	}
}

// RFC 8452 Appendix C
$key = hex2bin('01000000000000000000000000000000');
$iv = hex2bin('030000000000000000000000');
$pt = hex2bin('0200000000000000');
$aad = hex2bin('01');
$ct = hex2bin('1e6daba35669f427');
$tag = hex2bin('3b0a1a2560969cdf790d99759abd1508');

var_dump(Cipher::hasAlgorithm('aes-128-gcm-siv'));
var_dump(count(Cipher::getAlgorithms(false, 'aes-128-gcm-siv')));

$cipher = new Cipher('aes', Cipher::MODE_GCM_SIV, 128);
var_dump($cipher->getAlgorithmName());
var_dump($cipher->getMode() === Cipher::MODE_GCM_SIV);
var_dump($cipher->getKeyLength(), $cipher->getIVLength(), $cipher->getBlockSize());

$cipher->setAAD($aad);
var_dump($cipher->encrypt($pt, $key, $iv) === $ct, $cipher->getTag() === $tag);
// the object can be used again
var_dump($cipher->encrypt($pt, $key, $iv) === $ct, $cipher->getTag() === $tag);

$cipher = Cipher::aes(Cipher::MODE_GCM_SIV, 128);
$cipher->encryptInit($key, $iv);
$cipher->setAAD($aad);
$clone = clone $cipher;
unset($cipher);
var_dump($clone->encryptUpdate($pt) . $clone->encryptFinish() === $ct, $clone->getTag() === $tag);

check('decrypt', function () use ($key, $iv, $aad, $ct, $tag) {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->setAAD($aad);
	$cipher->setTag($tag);
	return bin2hex($cipher->decrypt($ct, $key, $iv));
});
check('decrypt update', function () use ($key, $iv, $aad, $ct, $tag) {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->decryptInit($key, $iv);
	$cipher->setAAD($aad);
	$cipher->setTag($tag);
	return bin2hex($cipher->decryptUpdate($ct) . $cipher->decryptFinish());
});
check('invalid tag', function () use ($key, $iv, $aad, $ct, $tag) {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->setAAD($aad);
	$cipher->setTag(strrev($tag));
	return $cipher->decrypt($ct, $key, $iv);
});
check('invalid AAD', function () use ($key, $iv, $ct, $tag) {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->setTag($tag);
	return $cipher->decrypt($ct, $key, $iv);
});
check('no tag', function () use ($key, $iv, $aad, $ct) {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->setAAD($aad);
	return $cipher->decrypt($ct, $key, $iv);
});

// some OpenSSL versions would accept it for empty data
foreach (array('update', 'no update', 'decrypt', 'tag after init') as $type) {
	check("zero tag ($type)", function () use ($key, $iv, $type) {
		$zero_tag = str_repeat("\0", 16);
		$cipher = new Cipher('aes-128-gcm-siv');
		$cipher->setAAD('forged');
		if ($type === 'tag after init') {
			$cipher->decryptInit($key, $iv);
			$cipher->setTag($zero_tag);
			return $cipher->decryptFinish();
		}
		$cipher->setTag($zero_tag);
		if ($type === 'decrypt') {
			return $cipher->decrypt('', $key, $iv);
		}
		$cipher->decryptInit($key, $iv);
		if ($type === 'update') {
			$cipher->decryptUpdate('');
		}
		return $cipher->decryptFinish();
	});
}

// limitations
check('second encrypt update', function () use ($key, $iv) {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->encryptInit($key, $iv);
	$cipher->encryptUpdate('data');
	return $cipher->encryptUpdate('data');
});
check('second decrypt update', function () use ($key, $iv, $tag) {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->setTag($tag);
	$cipher->decryptInit($key, $iv);
	$cipher->decryptUpdate('data');
	return $cipher->decryptUpdate('data');
});
check('tag', function () use ($tag) {
	$cipher = new Cipher('aes-128-gcm-siv');
	return $cipher->setTag(substr($tag, 0, 12));
});
check('tag length', function () {
	$cipher = new Cipher('aes-128-gcm-siv');
	$cipher->setTagLength(16);
	return $cipher->setTagLength(12);
});
check('short IV', function () use ($key) {
	$cipher = new Cipher('aes-128-gcm-siv');
	return $cipher->encrypt('data', $key, 'nonce123');
});
check('long IV', function () use ($key) {
	$cipher = new Cipher('aes-128-gcm-siv');
	return $cipher->encrypt('data', $key, str_repeat('i', 16));
});
?>
--EXPECT--
bool(true)
int(1)
string(15) "AES-128-GCM-SIV"
bool(true)
int(16)
int(12)
int(1)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
decrypt: string(16) "0200000000000000"
decrypt update: string(16) "0200000000000000"
invalid tag: Tag verification failed
invalid AAD: Tag verification failed
no tag: Tag verification failed
zero tag (update): Tag verification failed
zero tag (no update): Tag verification failed
zero tag (decrypt): Tag verification failed
zero tag (tag after init): Tag verification failed
second encrypt update: Updating of cipher failed
second decrypt update: Updating of cipher failed
tag: Tag length for GCM-SIV cipher mode has to be 128 bits (16 characters)
tag length: Tag length for GCM-SIV cipher mode has to be 128 bits (16 characters)
short IV: Invalid length of initial vector for cipher 'AES-128-GCM-SIV' algorithm (required length: 12)
long IV: Invalid length of initial vector for cipher 'AES-128-GCM-SIV' algorithm (required length: 12)
