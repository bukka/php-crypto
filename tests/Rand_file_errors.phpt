--TEST--
Crypto\Rand::loadFile and Crypto\Rand::writeFile errors.
--FILE--
<?php
$filename = __DIR__ . '/nonexistent/rand_file';
foreach (array('loadFile' => $filename, 'writeFile' => $filename) as $method => $path) {
	try {
		Crypto\Rand::$method($path);
		echo "NO EXCEPTION\n";
	}
	catch (Crypto\RandException $e) {
		echo "$method: {$e->getMessage()}\n";
		var_dump($e->getCode() === ($method === 'loadFile' ?
			Crypto\RandException::FILE_LOAD_FAILED : Crypto\RandException::FILE_WRITE_FAILED));
		$errors = $e->getOpenSSLErrors();
		$error = end($errors);
		var_dump($error->data === "Filename=$filename");
	}
}
// not a regular file
try {
	Crypto\Rand::writeFile(__DIR__);
	echo "NO EXCEPTION\n";
}
catch (Crypto\RandException $e) {
	var_dump($e->getCode() === Crypto\RandException::FILE_WRITE_FAILED);
}
?>
--EXPECT--
loadFile: Loading of the random data from the file failed
bool(true)
bool(true)
writeFile: Writing of the random data to the file failed
bool(true)
bool(true)
bool(true)
