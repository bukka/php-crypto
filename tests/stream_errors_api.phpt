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
test(function() use ($stream) {
	fseek($stream, PHP_INT_MAX);
});

// failed authentication
$filter = array(
	'type' => 'cipher',
	'action' => 'decrypt',
	'algorithm' => 'aes-256-gcm',
	'key' => str_repeat('x', 32),
	'iv'  => str_repeat('i', 12),
	'tag' => str_repeat('t', 16),
);
stream_context_set_option($context, 'crypto', 'filters', array($filter));
test(function() use ($filename, $context) {
	var_dump(file_get_contents("crypto.file://" . $filename, false, $context));
});
$stream = fopen("crypto.file://" . $filename, "w", false, $context);
fwrite($stream, 'data');
test(function() use ($stream) {
	fflush($stream);
});

// invalid options
unset($filter['tag']);
stream_context_set_option($context, 'crypto', 'filters', array($filter));
test(function() use ($filename, $context) {
	fopen("crypto.file://" . $filename, "r", false, $context);
});
stream_context_set_option($context, 'crypto', 'filters', array('cipher'));
test(function() use ($filename, $context) {
	fopen("crypto.file://" . $filename, "r", false, $context);
});
?>
--CLEAN--
<?php
@unlink(__DIR__ . "/stream_errors_api.tmp");
?>
--EXPECTF--
OpenFailed: %S%r(No such file or directory|The system cannot find the path specified)%r
ReadFailed: Reading from the crypto stream failed (wrong final block length)
SeekFailed: The offset greater than 2147483647 is not allowed
ReadFailed: Reading from the crypto stream failed (authentication failed)
FlushFailed: Flushing of the crypto stream failed (authentication failed)
FilterFailed: The cipher context parameter 'tag' is required for decryption in authenticated mode
OpenFailed: Failed to open stream: operation failed
FilterFailed: The filters item context field has to be an array
OpenFailed: Failed to open stream: operation failed
