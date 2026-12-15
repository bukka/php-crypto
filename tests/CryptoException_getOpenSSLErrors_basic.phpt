--TEST--
Crypto\CryptoException::getOpenSSLErrors basic usage.
--FILE--
<?php
function test($callback) {
	try {
		$callback();
		echo "NO EXCEPTION\n";
	}
	catch (Crypto\CryptoException $e) {
		echo get_class($e) . ': ' . $e->getMessage() . "\n";
		return $e;
	}
}
$bad_digest = function() {
	new Crypto\MAC('HMAC', 'key', array('digest' => 'nnn'));
};

// the oldest error is the first
$e = test($bad_digest);
$errors = $e->getOpenSSLErrors();
var_dump(count($errors) > 0);
$error = $errors[0];
var_dump(get_class($error));
var_dump($error->code > 0);
var_dump($error->message);
var_dump($error->library);
var_dump($error->reason);
var_dump($error->data);
var_dump(is_string($error->function), strlen($error->file) > 0, $error->line > 0);

// it is empty if OpenSSL is not the source of the error and nothing is left from the previous one
$e2 = test(function() {
	new Crypto\MAC('HMAC', 'key', array('unknown' => 1));
});
var_dump($e2->getOpenSSLErrors());

// errors are not accumulated
var_dump(count(test($bad_digest)->getOpenSSLErrors()) === count($errors));

// the error without exception is not added to the next exception
@fopen('crypto.file:///nonexistent/file', 'r');
$e3 = test(function() {
	(new Crypto\Cipher('aes-128-cbc'))->encryptUpdate('data');
});
var_dump($e3->getOpenSSLErrors());

// exceptions can be serialized
try {
	new Crypto\MAC('HMAC', 'key', array('digest' => 'nnn'));
}
catch (Crypto\MACException $e) {
	$copy = unserialize(serialize($e));
	var_dump(count($copy->getOpenSSLErrors()) > 0);
	var_dump($copy->getOpenSSLErrors() == $e->getOpenSSLErrors());
}

// userland exception
$e4 = new Crypto\CryptoException('user');
var_dump($e4->getOpenSSLErrors());
?>
--EXPECTF--
Crypto\MACException: Initialization of MAC algorithm 'HMAC' failed (invalid key or parameters)
bool(true)
string(19) "Crypto\OpenSSLError"
bool(true)
string(%d) "error:0308010C:digital envelope routines::unsupported"
string(25) "digital envelope routines"
string(11) "unsupported"
string(%d) "%SAlgorithm (nnn : 0)%S"
bool(true)
bool(true)
bool(true)
Crypto\MACException: MAC parameter 'unknown' is not supported by the algorithm
array(0) {
}
Crypto\MACException: Initialization of MAC algorithm 'HMAC' failed (invalid key or parameters)
bool(true)
Crypto\CipherException: Cipher object is not initialized for encryption
array(0) {
}
bool(true)
bool(true)
array(0) {
}
