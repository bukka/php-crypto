--TEST--
Loading of keys with open_basedir if a file is used by OpenSSL for URI with other scheme
--SKIPIF--
<?php
if (DIRECTORY_SEPARATOR === '\\') die('skip colon is not allowed in file names');
?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$dir = __DIR__ . '/PKey_load_open_basedir_uri';
mkdir("$dir/allowed", 0777, true);
file_put_contents("$dir/key.pem", PKEY_EC_PRIVATE);
@mkdir('PKey_load_uri:');
chdir("$dir/allowed");
ini_set('open_basedir', "$dir/allowed");

// "://" is not recognized by OpenSSL if the scheme is too long
foreach (array(3, 252, 253, 254) as $len) {
	$scheme = str_repeat('n', $len);
	mkdir("$scheme:");
	foreach (array(':/', '://', ':///') as $separator) {
		pkey_test("$len $separator", function() use ($scheme, $separator) {
			return Crypto\PrivateKey::load("$scheme$separator../../key.pem");
		});
	}
	rmdir("$scheme:");
}

// OpenSSL uses the current directory of the process which is not changed if PHP is thread safe
try {
	Crypto\PrivateKey::load('PKey_load_uri:/' . str_repeat('../', 100) . ltrim("$dir/key.pem", '/'));
	echo "loaded\n";
} catch (Crypto\PKeyException $e) {
	echo "not loaded\n";
}
?>
--CLEAN--
<?php
@rmdir('PKey_load_uri:');
$dir = __DIR__ . '/PKey_load_open_basedir_uri';
foreach (array(3, 252, 253, 254) as $len) {
	@rmdir("$dir/allowed/" . str_repeat('n', $len) . ':');
}
@unlink("$dir/key.pem");
@rmdir("$dir/allowed");
@rmdir($dir);
?>
--EXPECT--
3 :/: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
3 ://: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
3 :///: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
252 :/: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
252 ://: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
252 :///: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
253 :/: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
253 ://: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
253 :///: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
254 :/: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
254 ://: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
254 :///: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
not loaded
