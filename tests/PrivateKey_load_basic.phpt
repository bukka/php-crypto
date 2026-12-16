--TEST--
Crypto\PrivateKey::load basic usage.
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

use Crypto\PrivateKey;

$path = __DIR__ . '/PrivateKey_load_basic.tmp';
file_put_contents($path, PKEY_EC_PRIVATE);
file_put_contents("$path.enc", PrivateKey::fromString(PKEY_EC_PRIVATE)->toPEM('secret'));
chdir(__DIR__);

$uris = array(
	'path' => $path,
	'relative path' => basename($path),
	'file scheme' => "file://$path",
	'file scheme with host' => "file://localhost$path",
	'file scheme without host' => "file:$path",
	'not existing' => "$path.nnn",
	'directory' => __DIR__,
	'empty' => '',
	'unknown scheme' => 'nnn:key',
	'http' => 'http://localhost/key.pem',
	'php wrapper' => "php://filter/resource=$path",
	'data wrapper' => 'data:text/plain,' . rawurlencode(PKEY_EC_PRIVATE),
);
foreach ($uris as $name => $uri) {
	if (DIRECTORY_SEPARATOR === '\\' && strpos($name, 'host')) {
		$uri = str_replace(__DIR__, '/' . __DIR__, $uri);
	}
	pkey_test($name, function() use ($uri) {
		return PrivateKey::load($uri);
	});
}

echo "# passphrase\n";
foreach (array('secret', 'nnn', null) as $passphrase) {
	pkey_test(var_export($passphrase, true), function() use ($path, $passphrase) {
		return PrivateKey::load("$path.enc", $passphrase);
	});
}
?>
--CLEAN--
<?php
@unlink(__DIR__ . '/PrivateKey_load_basic.tmp');
@unlink(__DIR__ . '/PrivateKey_load_basic.tmp.enc');
?>
--EXPECT--
path: PrivateKey EC
relative path: PrivateKey EC
file scheme: PrivateKey EC
file scheme with host: PrivateKey EC
file scheme without host: PrivateKey EC
not existing: LOAD_FAILED: The private key cannot be loaded
directory: LOAD_FAILED: The private key cannot be loaded
empty: LOAD_FAILED: The private key cannot be loaded
unknown scheme: LOAD_FAILED: The private key cannot be loaded
http: LOAD_FAILED: The private key cannot be loaded
php wrapper: LOAD_FAILED: The private key cannot be loaded
data wrapper: LOAD_FAILED: The private key cannot be loaded
# passphrase
'secret': PrivateKey EC
'nnn': KEY_DECRYPTION_FAILED: The key decryption failed (wrong passphrase or invalid data)
NULL: PASSPHRASE_REQUIRED: The passphrase is required
