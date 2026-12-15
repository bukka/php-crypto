--TEST--
Crypto\OpenSSLError properties are readonly
--SKIPIF--
<?php if (PHP_VERSION_ID < 80100) die('Skip: readonly properties are supported since PHP 8.1'); ?>
--FILE--
<?php
try {
	new Crypto\MAC('HMAC', 'key', array('digest' => 'nnn'));
}
catch (Crypto\MACException $e) {
	$error = $e->getOpenSSLErrors()[0];
	foreach ((new ReflectionClass($error))->getProperties() as $property) {
		echo "{$property->getType()} \${$property->getName()}\n";
		try {
			$error->{$property->getName()} = $error->{$property->getName()};
		}
		catch (Error $e) {
			echo "  {$e->getMessage()}\n";
		}
	}
}
?>
--EXPECT--
int $code
  Cannot modify readonly property Crypto\OpenSSLError::$code
string $message
  Cannot modify readonly property Crypto\OpenSSLError::$message
string $library
  Cannot modify readonly property Crypto\OpenSSLError::$library
string $reason
  Cannot modify readonly property Crypto\OpenSSLError::$reason
string $data
  Cannot modify readonly property Crypto\OpenSSLError::$data
string $function
  Cannot modify readonly property Crypto\OpenSSLError::$function
string $file
  Cannot modify readonly property Crypto\OpenSSLError::$file
int $line
  Cannot modify readonly property Crypto\OpenSSLError::$line
