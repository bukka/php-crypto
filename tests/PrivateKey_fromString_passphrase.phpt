--TEST--
Crypto\PrivateKey::fromString with passphrase
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PrivateKey;

$key = PrivateKey::fromString(PKEY_EC_PRIVATE);
$calls = 0;
$passphrases = array(
	'string' => 'secret',
	'callback' => function() use (&$calls) {
		$calls++;
		return 'secret';
	},
	'none' => null,
	'invalid' => 'nnn',
	'empty' => '',
	'function name' => 'phpversion',
	'invalid callback' => function() use (&$calls) {
		$calls++;
		return 'nnn';
	},
	'callback returning int' => function() {
		return 1;
	},
	'too long' => str_repeat('s', 2000),
	'int' => 1,
	'array' => array('nnn'),
);
$formats = array(
	'PEM' => PKEY_EC_ENCRYPTED,
	'DER' => base64_decode(preg_replace('/-----.*-----/', '', PKEY_EC_ENCRYPTED)),
	'PKCS#12' => base64_decode(PKEY_EC_PKCS12),
);
foreach ($formats as $format => $data) {
	echo "# $format\n";
	foreach ($passphrases as $name => $passphrase) {
		pkey_test($name, function() use ($key, $data, $passphrase) {
			return PrivateKey::fromString($data, $passphrase)->equals($key);
		});
	}
	// OpenSSL can ask for it more times
	echo "calls: $calls\n";
	$calls = 0;
	try {
		PrivateKey::fromString($data, function() {
			throw new LogicException('Exception from callback');
		});
	} catch (Exception $e) {
		echo get_class($e) . ': ' . $e->getMessage() . "\n";
	}
}

echo "# other\n";
pkey_test('passphrase is not necessary', function() {
	return PrivateKey::fromString(PKEY_EC_PRIVATE, function() {
		echo 'called ';
	});
});
pkey_test('null byte', function() use ($key) {
	return PrivateKey::fromString(PKEY_EC_ENCRYPTED_NULL_BYTE, "a\0b")->equals($key);
});
pkey_test('part before null byte', function() {
	return PrivateKey::fromString(PKEY_EC_ENCRYPTED_NULL_BYTE, 'a');
});
pkey_test('nested', function() use ($formats) {
	return PrivateKey::fromString($formats['PEM'], function() use ($formats) {
		PrivateKey::fromString($formats['DER'], 'secret');
		return 'secret';
	});
});
?>
--EXPECT--
# PEM
string: true
callback: true
none: PASSPHRASE_REQUIRED: The passphrase is required
invalid: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
empty: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
function name: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
invalid callback: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
callback returning int: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
too long: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
int: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
array: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
calls: 2
LogicException: Exception from callback
# DER
string: true
callback: true
none: PASSPHRASE_REQUIRED: The passphrase is required
invalid: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
empty: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
function name: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
invalid callback: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
callback returning int: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
too long: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
int: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
array: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
calls: 2
LogicException: Exception from callback
# PKCS#12
string: true
callback: true
none: PASSPHRASE_REQUIRED: The passphrase is required
invalid: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
empty: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
function name: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
invalid callback: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
callback returning int: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
too long: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
int: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
array: PASSPHRASE_INVALID: The passphrase has to be a string or a callback returning a string that is not longer than 1024
calls: 2
LogicException: Exception from callback
# other
passphrase is not necessary: PrivateKey EC
null byte: true
part before null byte: KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
nested: PrivateKey EC
