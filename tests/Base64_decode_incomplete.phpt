--TEST--
Crypto\Base64 decoding of incomplete and invalid data.
--FILE--
<?php
function test($callback) {
	try {
		var_dump($callback());
	}
	catch (Crypto\Base64Exception $e) {
		var_dump($e->getCode() === Crypto\Base64Exception::DECODE_FINISH_FAILED);
		echo $e->getMessage() . "\n";
	}
}
foreach (array('', 'YWJj', 'YWI=', 'YWI', 'YWJjZ', 'YW*j') as $data) {
	echo "'$data'\n";
	test(function() use ($data) {
		return Crypto\Base64::decode($data);
	});
	test(function() use ($data) {
		$b64 = new Crypto\Base64;
		return $b64->decodeUpdate($data) . $b64->decodeFinish();
	});
}
?>
--EXPECT--
''
string(0) ""
string(0) ""
'YWJj'
string(3) "abc"
string(3) "abc"
'YWI='
string(2) "ab"
string(2) "ab"
'YWI'
bool(true)
Base64 decoded string is not complete
bool(true)
Base64 decoded string is not complete
'YWJjZ'
bool(true)
Base64 decoded string is not complete
bool(true)
Base64 decoded string is not complete
'YW*j'
bool(false)
Base64 decoded string does not contain valid characters
bool(false)
Base64 decoded string does not contain valid characters
