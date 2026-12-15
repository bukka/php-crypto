--TEST--
Crypto\Cipher finishing of AEAD modes without any update.
--FILE--
<?php
$key = str_repeat('k', 16);

function try_decrypt($algorithm, $key, $iv, $aad, $tag) {
	try {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setAAD($aad);
		$cipher->setTag($tag);
		$cipher->decryptInit($key, $iv);
		var_dump($cipher->decryptFinish());
	} catch (Crypto\CipherException $e) {
		echo $e->getMessage(), "\n";
	}
}

foreach (array('aes-128-gcm' => 12, 'aes-128-ccm' => 7) as $algorithm => $iv_len) {
	echo $algorithm, "\n";
	$iv = str_repeat('i', $iv_len);

	$cipher = new Crypto\Cipher($algorithm);
	$cipher->setAAD('aad');
	$cipher->encrypt('', $key, $iv);
	$tag = $cipher->getTag();

	// the tag is the same as for empty data
	$cipher = new Crypto\Cipher($algorithm);
	$cipher->setAAD('aad');
	$cipher->encryptInit($key, $iv);
	var_dump($cipher->encryptFinish());
	var_dump($cipher->getTag() === $tag);

	try_decrypt($algorithm, $key, $iv, 'aad', $tag);
	try_decrypt($algorithm, $key, $iv, 'bad', $tag);
	try_decrypt($algorithm, $key, $iv, 'aad', str_repeat('x', 16));
}

// no tag at all
try {
	$cipher = new Crypto\Cipher('aes-128-ccm');
	$cipher->decryptInit($key, str_repeat('i', 7));
	var_dump($cipher->decryptFinish());
} catch (Crypto\CipherException $e) {
	echo $e->getMessage(), "\n";
}
?>
--EXPECT--
aes-128-gcm
string(0) ""
bool(true)
string(0) ""
Tag verification failed
Tag verification failed
aes-128-ccm
string(0) ""
bool(true)
string(0) ""
Tag verification failed
Tag verification failed
Tag verification failed
