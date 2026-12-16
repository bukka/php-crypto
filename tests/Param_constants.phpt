--TEST--
Crypto\Param constants
--FILE--
<?php
use Crypto\Param;

$kdf = new Crypto\KDF('PBKDF2', array(Param::DIGEST => 'sha1', Param::ITER => 2));
// test vector from RFC 6070
echo bin2hex($kdf->derive(20, array(Param::PASSWORD => 'password', Param::SALT => 'salt'))) . "\n";

$scrypt = new Crypto\KDF('SCRYPT', array(
	Param::SCRYPT_N => 16, Param::SCRYPT_R => 1, Param::SCRYPT_P => 1, Param::SCRYPT_MAXMEM => 1 << 20));
// test vector from RFC 7914
echo bin2hex($scrypt->derive(16, array(Param::PASSWORD => '', Param::SALT => ''))) . "\n";

$hkdf = new Crypto\KDF('HKDF', array(Param::DIGEST => 'sha256', Param::MODE => Param::MODE_EXPAND_ONLY));
echo strlen($hkdf->derive(16, array(Param::KEY => str_repeat('k', 32), Param::INFO => 'info'))) . "\n";

$mac = new Crypto\MAC('KMAC128', str_repeat('k', 16), array(
	Param::CUSTOM => 'custom', Param::SIZE => 20, Param::XOF => true));
echo strlen($mac->update('data')->digest()) . "\n";

$constants = (new ReflectionClass('Crypto\Param'))->getConstants();
foreach ($constants as $name => $value) {
	if (!is_string($value) || $value === '') {
		echo "$name is invalid\n";
	}
}

try {
	new Param();
} catch (Error $e) {
	echo get_class($e) . "\n";
}
?>
--EXPECT--
ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957
77d6576238657b203b19ca42c18a0497
16
20
Error
