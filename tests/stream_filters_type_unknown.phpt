--TEST--
Stream crypto.file with unknown filter type
--FILE--
<?php
$context = stream_context_create(array(
	'crypto' => array('filters' => array(array('type' => 'unknown')))
));
var_dump(fopen('crypto.file://' . __FILE__, 'r', false, $context));
?>
--EXPECTF--
Warning: fopen(): The filters type 'unknown' is not known in %s on line %d

Warning: fopen(%S): %cailed to open stream: operation failed in %s on line %d
bool(false)
