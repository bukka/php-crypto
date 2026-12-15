--TEST--
Stream crypto.file errors in PHP stream errors API
--SKIPIF--
<?php if (PHP_VERSION_ID < 80600) die('Skip: stream errors API is supported since PHP 8.6'); ?>
--FILE--
<?php
$filename = __DIR__ . "/stream_errors_api.tmp";
file_put_contents($filename, 'data');
$context = stream_context_create(array(
	'crypto' => array(
		'filters' => array(
			array(
				'type' => 'cipher',
				'action' => 'decrypt',
				'algorithm' => 'aes-256-cbc',
				'key' => str_repeat('x', 32),
				'iv'  => str_repeat('i', 16),
			)
		)
	),
	'stream' => array('error_mode' => StreamErrorMode::Exception),
));
function test($callback) {
	try {
		$callback();
		echo "NO EXCEPTION\n";
	}
	catch (StreamException $e) {
		foreach ($e->getErrors() as $error) {
			echo "{$error->code->name}: {$error->message}\n";
		}
	}
}
test(function() use ($context) {
	fopen("crypto.file:///nonexistent/file", "r", false, $context);
});
$stream = fopen("crypto.file://" . $filename, "r", false, $context);
test(function() use ($stream) {
	fread($stream, 10);
});
?>
--CLEAN--
<?php
@unlink(__DIR__ . "/stream_errors_api.tmp");
?>
--EXPECTF--
OpenFailed: %SNo such file or directory
ReadFailed: Reading from the crypto stream failed (wrong final block length)
