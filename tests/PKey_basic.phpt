--TEST--
Crypto\PKey basic methods
--FILE--
<?php
require __DIR__ . '/pkey_data.inc';

$private = Crypto\PrivateKey::fromString(PKEY_EC_PRIVATE);
$public = Crypto\PublicKey::fromString(PKEY_EC_PUBLIC);
$other = Crypto\PrivateKey::generate('EC', array('group' => 'P-256'));
$x25519 = Crypto\PrivateKey::generate('X25519');

foreach (array($private, $public, $x25519) as $key) {
	var_dump($key instanceof Crypto\PKey);
	echo $key->getAlgorithmName() . ' ' . $key->getProviderName() . ' ' . $key->getBits() . ' '
			. $key->getSecurityBits() . "\n";
	var_dump($key->check());
}

echo "# equals\n";
var_dump($private->equals($public), $public->equals($private), $private->equals($private));
var_dump($private->equals($other), $private->equals($x25519));

echo "# operator\n";
var_dump($private == $private, $private == $other, $private == $public);

echo "# clone\n";
$clone = clone $private;
unset($private);
var_dump($clone->equals($public), $clone->check());

echo "# constructor\n";
foreach (array('PrivateKey', 'PublicKey', 'DomainParameters', 'PKey') as $class) {
	$class = "Crypto\\$class";
	try {
		new $class();
		echo "$class created\n";
	} catch (Error $e) {
		echo get_class($e) . "\n";
	}
}

echo "# user class\n";
class UserKey extends Crypto\PKey {}
$user = (new ReflectionClass('UserKey'))->newInstanceWithoutConstructor();
$callbacks = array(
	function() use ($user) { $user->getBits(); },
	function() use ($user, $public) { $public->equals($user); },
	function() use ($user) { $clone = clone $user; $clone->getParams(); },
);
foreach ($callbacks as $callback) {
	try {
		$callback();
	} catch (Error $e) {
		echo $e->getMessage() . "\n";
	}
}
?>
--EXPECT--
bool(true)
EC default 256 128
bool(true)
bool(true)
EC default 256 128
bool(true)
bool(true)
X25519 default 253 128
bool(true)
# equals
bool(true)
bool(true)
bool(true)
bool(false)
bool(false)
# operator
bool(true)
bool(false)
bool(false)
# clone
bool(true)
bool(true)
# constructor
Error
Error
Error
Error
# user class
The key object is not initialized
The key object is not initialized
The key object is not initialized
