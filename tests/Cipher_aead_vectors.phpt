--TEST--
Crypto\Cipher ChaCha20-Poly1305 and AES-OCB test vectors.
--FILE--
<?php
$text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip " .
	"for the future, sunscreen would be it.";
$vectors = array(
	// RFC 8439 2.8.2
	array(
		'chacha20-poly1305',
		'808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
		'070000004041424344454647',
		'50515253c0c1c2c3c4c5c6c7',
		bin2hex($text),
		'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' .
		'3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' .
		'92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' .
		'3ff4def08e4b7a9de576d26586cec64b6116',
		'1ae10b594f09e26a7e902ecbd0600691',
	),
	// RFC 7253 Appendix A
	array(
		'aes-128-ocb',
		'000102030405060708090a0b0c0d0e0f',
		'bbaa99887766554433221100',
		'',
		'',
		'',
		'785407bfffc8ad9edcc5520ac9111ee6',
	),
	array(
		'aes-128-ocb',
		'000102030405060708090a0b0c0d0e0f',
		'bbaa99887766554433221101',
		'0001020304050607',
		'0001020304050607',
		'6820b3657b6f615a',
		'5725bda0d3b4eb3a257c9af1f8f03009',
	),
	// 96 bits tag
	array(
		'aes-128-ocb',
		'0f0e0d0c0b0a09080706050403020100',
		'bbaa9988776655443322110d',
		'000102030405060708090a0b0c0d0e0f1011121314151617' .
		'18191a1b1c1d1e1f2021222324252627',
		'000102030405060708090a0b0c0d0e0f1011121314151617' .
		'18191a1b1c1d1e1f2021222324252627',
		'1792a4e31e0755fb03e31b22116e6c2ddf9efd6e33d536f1' .
		'a0124b0a55bae884ed93481529c76b6a',
		'd0c515f4d1cdd4fdac4f02aa',
	),
);

foreach ($vectors as $vector) {
	$algorithm = array_shift($vector);
	list($key, $iv, $aad, $pt, $ct, $tag) = array_map('hex2bin', $vector);
	echo $algorithm, "\n";

	// all at once
	$cipher = new Crypto\Cipher($algorithm);
	$cipher->setAAD($aad);
	$cipher->setTagLength(strlen($tag));
	var_dump($cipher->encrypt($pt, $key, $iv) === $ct, $cipher->getTag() === $tag);

	$cipher = new Crypto\Cipher($algorithm);
	$cipher->setAAD($aad);
	$cipher->setTag($tag);
	var_dump($cipher->decrypt($ct, $key, $iv) === $pt);

	// in parts with everything set after init
	$cipher = new Crypto\Cipher($algorithm);
	$cipher->encryptInit($key, $iv);
	$cipher->setAAD($aad);
	$cipher->setTagLength(strlen($tag));
	$result = '';
	foreach (str_split($pt, 7) as $part) {
		$result .= $cipher->encryptUpdate($part);
	}
	$result .= $cipher->encryptFinish();
	var_dump($result === $ct, $cipher->getTag() === $tag);

	$cipher = new Crypto\Cipher($algorithm);
	$cipher->decryptInit($key, $iv);
	$cipher->setAAD($aad);
	$cipher->setTag($tag);
	$result = '';
	foreach (str_split($ct, 7) as $part) {
		$result .= $cipher->decryptUpdate($part);
	}
	$result .= $cipher->decryptFinish();
	var_dump($result === $pt);
}
?>
--EXPECT--
chacha20-poly1305
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
aes-128-ocb
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
aes-128-ocb
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
aes-128-ocb
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
