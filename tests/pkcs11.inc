<?php
// Helper for the tests of the keys that are stored on a PKCS#11 token. The token is created by SoftHSM
// and the PKCS#11 provider (https://github.com/latchset/pkcs11-provider) has to be installed for the
// OpenSSL that is used by the extension. The providers are loaded from the configuration file
// when OpenSSL is initialized so the test is executed in a new process that has it in the environment.
//
// The environment variables that can be used if the files are not found:
//   PHP_CRYPTO_TEST_SOFTHSM2_UTIL - path of softhsm2-util
//   PHP_CRYPTO_TEST_SOFTHSM2_MODULE - path of libsofthsm2.so
//   PHP_CRYPTO_TEST_PKCS11_PROVIDER - path of the provider module (pkcs11.so) if it is not in
//                                     the directory of the OpenSSL modules
//   PHP_CRYPTO_TEST_PKCS11_REQUIRED - the tests fail instead of being skipped if it is not empty
require_once __DIR__ . '/pkey_data.inc';

const PKCS11_PIN = '1234';
const PKCS11_TOKEN = 'php-crypto';

function pkcs11_find_util() {
	$path = getenv('PHP_CRYPTO_TEST_SOFTHSM2_UTIL');
	if ($path) {
		return $path;
	}
	foreach (explode(PATH_SEPARATOR, (string) getenv('PATH')) as $dir) {
		if ($dir !== '' && is_executable("$dir/softhsm2-util")) {
			return "$dir/softhsm2-util";
		}
	}
	return null;
}

function pkcs11_find_module() {
	$path = getenv('PHP_CRYPTO_TEST_SOFTHSM2_MODULE');
	if ($path) {
		return $path;
	}
	$dirs = array_merge(glob('/usr/lib/*/softhsm') ?: array(), array(
		'/usr/lib/softhsm',
		'/usr/lib64/softhsm',
		'/usr/lib64/pkcs11',
		'/usr/lib/pkcs11',
		'/usr/local/lib/softhsm',
		'/opt/homebrew/lib/softhsm',
	));
	foreach ($dirs as $dir) {
		if (is_file("$dir/libsofthsm2.so")) {
			return "$dir/libsofthsm2.so";
		}
	}
	return null;
}

function pkcs11_remove($dir) {
	if (!is_dir($dir)) {
		return;
	}
	foreach (scandir($dir) as $name) {
		if ($name === '.' || $name === '..') {
			continue;
		}
		if (is_dir("$dir/$name") && !is_link("$dir/$name")) {
			pkcs11_remove("$dir/$name");
		} else {
			@unlink("$dir/$name");
		}
	}
	@rmdir($dir);
}

// Executes the command with the environment for the token and returns its exit code.
function pkcs11_exec($dir, $command, &$output) {
	$env = getenv();
	$env['OPENSSL_CONF'] = "$dir/openssl.cnf";
	$env['SOFTHSM2_CONF'] = "$dir/softhsm2.conf";
	$env['PHP_CRYPTO_TEST_PKCS11_DIR'] = $dir;
	$descriptors = array(array('file', '/dev/null', 'r'), array('pipe', 'w'));
	$process = proc_open("$command 2>&1", $descriptors, $pipes, null, $env);
	if (!is_resource($process)) {
		$output = 'the process cannot be started';
		return -1;
	}
	$output = stream_get_contents($pipes[1]);
	fclose($pipes[1]);

	return proc_close($process);
}

// Returns the command that executes the script.
function pkcs11_php_command($script) {
	$php = getenv('TEST_PHP_EXECUTABLE') ?: PHP_BINARY;
	// the arguments contain the settings that load the extension
	return escapeshellarg($php) . ' ' . getenv('TEST_PHP_EXTRA_ARGS') . ' ' . escapeshellarg($script);
}

// Creates the token with the keys (label => PEM) and the configuration files in the directory.
// The reason is returned if it is not possible.
function pkcs11_setup($dir, $keys) {
	if (DIRECTORY_SEPARATOR === '\\') {
		return 'not for Windows';
	}
	$util = pkcs11_find_util();
	if (!$util) {
		return 'softhsm2-util not found';
	}
	$module = pkcs11_find_module();
	if (!$module) {
		return 'libsofthsm2.so not found';
	}

	pkcs11_remove($dir);
	if (!@mkdir("$dir/tokens", 0700, true)) {
		return 'the directory for the token cannot be created';
	}
	file_put_contents("$dir/softhsm2.conf",
		"directories.tokendir = $dir/tokens\nobjectstore.backend = file\nlog.level = ERROR\n");
	$provider = getenv('PHP_CRYPTO_TEST_PKCS11_PROVIDER');
	file_put_contents("$dir/openssl.cnf", "openssl_conf = openssl_init\n\n"
		. "[openssl_init]\nproviders = provider_sect\n\n"
		. "[provider_sect]\ndefault = default_sect\npkcs11 = pkcs11_sect\n\n"
		. "[default_sect]\nactivate = 1\n\n"
		. "[pkcs11_sect]\n" . ($provider ? "module = $provider\n" : '')
		. "pkcs11-module-path = $module\nactivate = 1\n");

	$util = escapeshellarg($util);
	$commands = array("$util --init-token --free --label " . PKCS11_TOKEN . ' --pin ' . PKCS11_PIN . ' --so-pin 12345678');
	$id = 0;
	foreach ($keys as $label => $pem) {
		file_put_contents("$dir/$label.pem", $pem);
		$commands[] = "$util --import " . escapeshellarg("$dir/$label.pem") . ' --token ' . PKCS11_TOKEN
			. " --label $label --id " . sprintf('%02x', ++$id) . ' --pin ' . PKCS11_PIN;
	}
	foreach ($commands as $command) {
		if (pkcs11_exec($dir, $command, $output) !== 0) {
			return 'softhsm2-util failed';
		}
	}

	return null;
}

// It is called in SKIPIF and it tries to load a key from the token or to execute the supplied code.
// The tests are not skipped if PHP_CRYPTO_TEST_PKCS11_REQUIRED is set.
function pkcs11_skipif($check = null, $check_reason = null) {
	if (getenv('PHP_CRYPTO_TEST_PKCS11_REQUIRED')) {
		return;
	}
	$dir = $_SERVER['SCRIPT_FILENAME'] . '.pkcs11';
	$reason = pkcs11_setup($dir, array('ec' => PKEY_EC_PRIVATE));
	if ($reason === null) {
		$checks = array('PKCS#11 provider is not available' => 'Crypto\PublicKey::load("pkcs11:object=ec;type=public");');
		if ($check !== null) {
			$checks[$check_reason] = $check;
		}
		foreach ($checks as $check_reason => $check) {
			file_put_contents("$dir/check.php", '<?php require ' . var_export(__FILE__, true) . ";\n$check\necho 'passed';");
			pkcs11_exec($dir, pkcs11_php_command("$dir/check.php"), $output);
			if ($output !== 'passed') {
				$reason = $check_reason;
				break;
			}
		}
	}
	pkcs11_remove($dir);
	if ($reason !== null) {
		die("skip $reason");
	}
}

// It creates the token and executes the script again with the configuration for it. The function
// returns in the new process. The keys on the token are RSA (label rsa) and EC (label ec).
function pkcs11_start() {
	if (getenv('PHP_CRYPTO_TEST_PKCS11_DIR') !== false) {
		return;
	}

	$script = $_SERVER['SCRIPT_FILENAME'];
	$dir = "$script.pkcs11";
	$reason = pkcs11_setup($dir, array(
		'rsa' => Crypto\PrivateKey::generate('RSA', array('bits' => 2048))->toPEM(),
		'ec' => PKEY_EC_PRIVATE,
	));
	if ($reason !== null) {
		echo "The token cannot be created: $reason\n";
	} else {
		pkcs11_exec($dir, pkcs11_php_command($script), $output);
		echo $output;
	}
	pkcs11_remove($dir);
	exit;
}

// Returns the key that was imported to the token.
function pkcs11_key($label) {
	return Crypto\PrivateKey::load(getenv('PHP_CRYPTO_TEST_PKCS11_DIR') . "/$label.pem");
}

function pkcs11_private($label) {
	return Crypto\PrivateKey::load("pkcs11:token=" . PKCS11_TOKEN . ";object=$label;type=private", PKCS11_PIN);
}

function pkcs11_public($label) {
	return Crypto\PublicKey::load("pkcs11:token=" . PKCS11_TOKEN . ";object=$label;type=public");
}
