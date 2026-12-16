--TEST--
Crypto\Rand::loadFile and Crypto\Rand::writeFile with open_basedir
--FILE--
<?php
$dir = __DIR__ . '/Rand_file_open_basedir';
mkdir("$dir/allowed", 0777, true);
file_put_contents("$dir/data", str_repeat('a', 100));
file_put_contents("$dir/allowed/data", str_repeat('a', 100));
chdir("$dir/allowed");
ini_set('open_basedir', "$dir/allowed");

foreach (array('loadFile', 'writeFile') as $method) {
	foreach (array('data', "$dir/allowed/data", '../data', "$dir/data", "$dir/new") as $path) {
		try {
			var_dump(Crypto\Rand::$method($path));
		} catch (Crypto\RandException $e) {
			echo $e->getMessage(), "\n";
			var_dump($e->getCode() === Crypto\RandException::FILE_NOT_ALLOWED);
		}
	}
}
?>
--CLEAN--
<?php
$dir = __DIR__ . '/Rand_file_open_basedir';
@unlink("$dir/allowed/data");
@unlink("$dir/data");
@unlink("$dir/new");
@rmdir("$dir/allowed");
@rmdir($dir);
?>
--EXPECT--
int(100)
int(100)
The file is not within the paths allowed by open_basedir
bool(true)
The file is not within the paths allowed by open_basedir
bool(true)
The file is not within the paths allowed by open_basedir
bool(true)
int(1024)
int(1024)
The file is not within the paths allowed by open_basedir
bool(true)
The file is not within the paths allowed by open_basedir
bool(true)
The file is not within the paths allowed by open_basedir
bool(true)
