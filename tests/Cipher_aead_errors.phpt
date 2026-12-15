--TEST--
Crypto\Cipher ChaCha20-Poly1305 and AES-OCB errors.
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

$algorithms = array(
	'chacha20-poly1305' => str_repeat('k', 32),
	'aes-128-ocb' => str_repeat('k', 16),
);
$iv = str_repeat('i', 12);

foreach ($algorithms as $algorithm => $key) {
	echo $algorithm, "\n";
	$cipher = new Crypto\Cipher($algorithm);
	$cipher->setAAD('aad');
	$ct = $cipher->encrypt('data', $key, $iv);
	$tag = $cipher->getTag();

	check('valid', function () use ($algorithm, $key, $iv, $ct, $tag) {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setAAD('aad');
		$cipher->setTag($tag);
		return $cipher->decrypt($ct, $key, $iv);
	});
	check('invalid tag', function () use ($algorithm, $key, $iv, $ct, $tag) {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setAAD('aad');
		$cipher->setTag(strrev($tag));
		return $cipher->decrypt($ct, $key, $iv);
	});
	check('invalid data', function () use ($algorithm, $key, $iv, $ct, $tag) {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setAAD('aad');
		$cipher->setTag($tag);
		return $cipher->decrypt(strrev($ct), $key, $iv);
	});
	check('invalid AAD', function () use ($algorithm, $key, $iv, $ct, $tag) {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setTag($tag);
		return $cipher->decrypt($ct, $key, $iv);
	});
	// it must not be accepted even if OpenSSL does not check it
	check('no tag', function () use ($algorithm, $key, $iv, $ct) {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setAAD('aad');
		return $cipher->decrypt($ct, $key, $iv);
	});
	check('no tag with update', function () use ($algorithm, $key, $iv, $ct) {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->setAAD('aad');
		$cipher->decryptInit($key, $iv);
		$cipher->decryptUpdate($ct);
		return $cipher->decryptFinish();
	});
	check('no tag and no data', function () use ($algorithm, $key, $iv) {
		$cipher = new Crypto\Cipher($algorithm);
		$cipher->decryptInit($key, $iv);
		return $cipher->decryptFinish();
	});
	check('short IV', function () use ($algorithm, $key) {
		$cipher = new Crypto\Cipher($algorithm);
		return strlen($cipher->encrypt('data', $key, 'nonce123'));
	});
	check('long IV', function () use ($algorithm, $key) {
		$cipher = new Crypto\Cipher($algorithm);
		return $cipher->encrypt('data', $key, str_repeat('i', 16));
	});
	check('no IV', function () use ($algorithm, $key) {
		$cipher = new Crypto\Cipher($algorithm);
		return $cipher->encrypt('data', $key);
	});
	check('short key', function () use ($algorithm, $iv) {
		$cipher = new Crypto\Cipher($algorithm);
		return $cipher->encrypt('data', 'key', $iv);
	});
}
?>
--EXPECT--
chacha20-poly1305
valid: string(4) "data"
invalid tag: Tag verification failed
invalid data: Tag verification failed
invalid AAD: Tag verification failed
no tag: Tag verification failed
no tag with update: Tag verification failed
no tag and no data: Tag verification failed
short IV: Invalid length of initial vector for cipher 'CHACHA20-POLY1305' algorithm (required length: 12)
long IV: Invalid length of initial vector for cipher 'CHACHA20-POLY1305' algorithm (required length: 12)
no IV: Invalid length of initial vector for cipher 'CHACHA20-POLY1305' algorithm (required length: 12)
short key: Invalid length of key for cipher 'CHACHA20-POLY1305' algorithm (required length: 32)
aes-128-ocb
valid: string(4) "data"
invalid tag: Tag verification failed
invalid data: Tag verification failed
invalid AAD: Tag verification failed
no tag: Tag verification failed
no tag with update: Tag verification failed
no tag and no data: Tag verification failed
short IV: int(4)
long IV: Invalid length of initial vector for cipher 'AES-128-OCB' algorithm (required length: 12)
no IV: Invalid length of initial vector for cipher 'AES-128-OCB' algorithm (required length: 12)
short key: Invalid length of key for cipher 'AES-128-OCB' algorithm (required length: 16)
