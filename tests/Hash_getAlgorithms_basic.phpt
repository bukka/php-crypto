--TEST--
Crypto\Hash::getAlgorithms basic usage.
--FILE--
<?php
$algorithms_all = Crypto\Hash::getAlgorithms();
if (is_array($algorithms_all) && !empty($algorithms_all))
	echo "ALL\n";
$algorithms_aliases = Crypto\Hash::getAlgorithms(true);
if (is_array($algorithms_aliases) && !empty($algorithms_aliases))
	echo "ALIASES\n";
$algorithms_sha = array_map('strtolower', Crypto\Hash::getAlgorithms(false, 'SHA'));
// the list has SHA-256 and nothing that does not start with the prefix
var_dump(in_array('sha256', $algorithms_sha, true));
var_dump(count(preg_grep('/^sha/', $algorithms_sha, PREG_GREP_INVERT)));
?>
--EXPECT--
ALL
ALIASES
bool(true)
int(0)
