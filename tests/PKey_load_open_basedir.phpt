--TEST--
Loading of keys with open_basedir
--SKIPIF--
<?php
if (DIRECTORY_SEPARATOR === '\\') die('skip colon is not allowed in file names');
?>
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$dir = __DIR__ . '/PKey_load_open_basedir';
mkdir("$dir/allowed/nnn:", 0777, true);
file_put_contents("$dir/allowed/key.pem", PKEY_EC_PRIVATE . PKEY_EC_PUBLIC . PKEY_EC_PARAMETERS);
copy("$dir/allowed/key.pem", "$dir/key.pem");
copy("$dir/allowed/key.pem", "$dir/allowed/nnn:key.pem");
chdir("$dir/allowed");
ini_set('open_basedir', "$dir/allowed");

foreach (array('PrivateKey', 'PublicKey', 'DomainParameters') as $class) {
	// OpenSSL uses an existing file even if the path looks like a URI with other scheme
	foreach (array('key.pem', 'nnn:key.pem', '../key.pem', "file://$dir/key.pem", 'nnn:/../../key.pem') as $uri) {
		pkey_test(str_replace($dir, '', $uri), function() use ($class, $uri) {
			return call_user_func("Crypto\\$class::load", $uri);
		});
	}
}
?>
--CLEAN--
<?php
$dir = __DIR__ . '/PKey_load_open_basedir';
@unlink("$dir/allowed/nnn:key.pem");
@unlink("$dir/allowed/key.pem");
@unlink("$dir/key.pem");
@rmdir("$dir/allowed/nnn:");
@rmdir("$dir/allowed");
@rmdir($dir);
?>
--EXPECT--
key.pem: PrivateKey EC
nnn:key.pem: PrivateKey EC
../key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
file:///key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
nnn:/../../key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
key.pem: PublicKey EC
nnn:key.pem: PublicKey EC
../key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
file:///key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
nnn:/../../key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
key.pem: DomainParameters EC
nnn:key.pem: DomainParameters EC
../key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
file:///key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
nnn:/../../key.pem: FILE_NOT_ALLOWED: The file is not within the paths allowed by open_basedir
