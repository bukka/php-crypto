<?php

class Apidoc {

	private $indent = 0;
	private $indent_str = "    ";
	private $description_width = 80;
	
	private $conf = array(
		'classes' => array(
			array(
				'name' => 'Crypto\CryptoException',
				'parent' => 'Exception',
				'description' => 'Base exception class',
			),
			array(
				'name' => 'Crypto\OpenSSLError',
				'prefix' => 'final',
				'description' => 'Class for errors emitted by OpenSSL',
				'vars' => array(
					array( 'prefix' => 'public', 'name' => '$code', 'type' => 'int', 'description' => 'Error code that contains library and reason codes' ),
					array( 'prefix' => 'public', 'name' => '$message', 'type' => 'string', 'description' => 'Error formatted by OpenSSL' ),
					array( 'prefix' => 'public', 'name' => '$library', 'type' => 'string', 'description' => 'Name of the OpenSSL library' ),
					array( 'prefix' => 'public', 'name' => '$reason', 'type' => 'string', 'description' => 'Reason of the error' ),
					array( 'prefix' => 'public', 'name' => '$data', 'type' => 'string', 'description' => 'Additional data' ),
					array( 'prefix' => 'public', 'name' => '$function', 'type' => 'string', 'description' => 'Name of the OpenSSL function' ),
					array( 'prefix' => 'public', 'name' => '$file', 'type' => 'string', 'description' => 'OpenSSL source file' ),
					array( 'prefix' => 'public', 'name' => '$line', 'type' => 'int', 'description' => 'Line in the OpenSSL source file' ),
				),
			),
			array(
				'name' => 'Crypto\Cipher',
				'prefix' => 'final',
				'description' => 'Class providing cipher algorithms',
				'constants' => array(
					array( 'name' => 'MODE_ECB', 'value' => 0x1 ),
					array( 'name' => 'MODE_CBC', 'value' => 0x2 ),
					array( 'name' => 'MODE_CFB', 'value' => 0x3 ),
					array( 'name' => 'MODE_OFB', 'value' => 0x4 ),
					array( 'name' => 'MODE_CTR', 'value' => 0x5 ),
					array( 'name' => 'MODE_GCM', 'value' => 0x6 ),
					array( 'name' => 'MODE_CCM', 'value' => 0x7 ),
					array( 'name' => 'MODE_OCB', 'value' => 0x10003 ),
					array( 'name' => 'MODE_GCM_SIV', 'value' => 0x10005 ),
					array( 'name' => 'MODE_XTS', 'value' => 0x10001 ),
				),
			),
			array(
				'name' => 'Crypto\CipherException',
				'parent' => 'Crypto\CryptoException',
				'description' => 'Exception class for cipher errors',
			),
			array(
				'name' => 'Crypto\Hash',
				'prefix' => 'final',
				'description' => 'Class providing hash algorithms',
			),
			array(
				'name' => 'Crypto\HashException',
				'parent' => 'Crypto\CryptoException',
				'description' => 'Exception class for hash errors',
			),
			array(
				'name' => 'Crypto\MAC',
				'prefix' => 'final',
				'description' => 'Class providing MAC algorithms',
			),
			array(
				'name' => 'Crypto\MACException',
				'parent' => 'Crypto\CryptoException',
				'description' => 'Exception class for MAC errors',
			),
			array(
				'name' => 'Crypto\KDF',
				'prefix' => 'final',
				'description' => 'Class providing key derivation functions',
			),
			array(
				'name' => 'Crypto\KDFException',
				'parent' => 'Crypto\CryptoException',
				'description' => 'Exception class for KDF errors',
			),
			array(
				'name' => 'Crypto\Param',
				'prefix' => 'final',
				'description' => 'Class containing names of the common parameters',
				'constants' => array(
					array( 'name' => 'DIGEST', 'value' => "'digest'" ),
					array( 'name' => 'CIPHER', 'value' => "'cipher'" ),
					array( 'name' => 'PROPERTIES', 'value' => "'properties'" ),
					array( 'name' => 'SIZE', 'value' => "'size'" ),
					array( 'name' => 'SEED', 'value' => "'seed'" ),
					array( 'name' => 'KEY', 'value' => "'key'" ),
					array( 'name' => 'PASSWORD', 'value' => "'pass'" ),
					array( 'name' => 'SALT', 'value' => "'salt'" ),
					array( 'name' => 'INFO', 'value' => "'info'" ),
					array( 'name' => 'ITER', 'value' => "'iter'" ),
					array( 'name' => 'SECRET', 'value' => "'secret'" ),
					array( 'name' => 'UKM', 'value' => "'ukm'" ),
					array( 'name' => 'MODE', 'value' => "'mode'" ),
					array( 'name' => 'MODE_EXTRACT_AND_EXPAND', 'value' => "'EXTRACT_AND_EXPAND'" ),
					array( 'name' => 'MODE_EXTRACT_ONLY', 'value' => "'EXTRACT_ONLY'" ),
					array( 'name' => 'MODE_EXPAND_ONLY', 'value' => "'EXPAND_ONLY'" ),
					array( 'name' => 'SCRYPT_N', 'value' => "'n'" ),
					array( 'name' => 'SCRYPT_R', 'value' => "'r'" ),
					array( 'name' => 'SCRYPT_P', 'value' => "'p'" ),
					array( 'name' => 'SCRYPT_MAXMEM', 'value' => "'maxmem_bytes'" ),
					array( 'name' => 'ARGON2_AD', 'value' => "'ad'" ),
					array( 'name' => 'ARGON2_LANES', 'value' => "'lanes'" ),
					array( 'name' => 'ARGON2_MEMCOST', 'value' => "'memcost'" ),
					array( 'name' => 'THREADS', 'value' => "'threads'" ),
					array( 'name' => 'IV', 'value' => "'iv'" ),
					array( 'name' => 'CUSTOM', 'value' => "'custom'" ),
					array( 'name' => 'XOF', 'value' => "'xof'" ),
					array( 'name' => 'PUB', 'value' => "'pub'" ),
					array( 'name' => 'PRIV', 'value' => "'priv'" ),
					array( 'name' => 'ENCODED_PUB_KEY', 'value' => "'encoded-pub-key'" ),
					array( 'name' => 'BITS', 'value' => "'bits'" ),
					array( 'name' => 'GROUP', 'value' => "'group'" ),
					array( 'name' => 'DHKEM_IKM', 'value' => "'dhkem-ikm'" ),
					array( 'name' => 'RSA_N', 'value' => "'n'" ),
					array( 'name' => 'RSA_E', 'value' => "'e'" ),
					array( 'name' => 'RSA_D', 'value' => "'d'" ),
					array( 'name' => 'RSA_FACTOR1', 'value' => "'rsa-factor1'" ),
					array( 'name' => 'RSA_FACTOR2', 'value' => "'rsa-factor2'" ),
					array( 'name' => 'RSA_EXPONENT1', 'value' => "'rsa-exponent1'" ),
					array( 'name' => 'RSA_EXPONENT2', 'value' => "'rsa-exponent2'" ),
					array( 'name' => 'RSA_COEFFICIENT1', 'value' => "'rsa-coefficient1'" ),
					array( 'name' => 'RSA_PRIMES', 'value' => "'primes'" ),
					array( 'name' => 'MGF1_DIGEST', 'value' => "'mgf1-digest'" ),
					array( 'name' => 'SALTLEN', 'value' => "'saltlen'" ),
					array( 'name' => 'EC_PUB_X', 'value' => "'qx'" ),
					array( 'name' => 'EC_PUB_Y', 'value' => "'qy'" ),
					array( 'name' => 'EC_ENCODING', 'value' => "'encoding'" ),
					array( 'name' => 'EC_POINT_FORMAT', 'value' => "'point-format'" ),
					array( 'name' => 'FFC_P', 'value' => "'p'" ),
					array( 'name' => 'FFC_Q', 'value' => "'q'" ),
					array( 'name' => 'FFC_G', 'value' => "'g'" ),
					array( 'name' => 'FFC_PBITS', 'value' => "'pbits'" ),
					array( 'name' => 'FFC_QBITS', 'value' => "'qbits'" ),
					array( 'name' => 'FFC_TYPE', 'value' => "'type'" ),
					array( 'name' => 'DH_GENERATOR', 'value' => "'safeprime-generator'" ),
					array( 'name' => 'DH_PRIV_LEN', 'value' => "'priv_len'" ),
					array( 'name' => 'DH_PAD', 'value' => "'pad'" ),
					array( 'name' => 'ECDH_COFACTOR_MODE', 'value' => "'ecdh-cofactor-mode'" ),
					array( 'name' => 'KDF_TYPE', 'value' => "'kdf-type'" ),
					array( 'name' => 'KDF_TYPE_X963', 'value' => "'X963KDF'" ),
					array( 'name' => 'KDF_TYPE_X942', 'value' => "'X942KDF-ASN1'" ),
					array( 'name' => 'KDF_DIGEST', 'value' => "'kdf-digest'" ),
					array( 'name' => 'KDF_DIGEST_PROPS', 'value' => "'kdf-digest-props'" ),
					array( 'name' => 'KDF_OUTLEN', 'value' => "'kdf-outlen'" ),
					array( 'name' => 'KDF_UKM', 'value' => "'kdf-ukm'" ),
					array( 'name' => 'KDF_CEK_ALG', 'value' => "'cekalg'" ),
					array( 'name' => 'KEM_OPERATION', 'value' => "'operation'" ),
					array( 'name' => 'KEM_OPERATION_RSASVE', 'value' => "'RSASVE'" ),
					array( 'name' => 'KEM_OPERATION_DHKEM', 'value' => "'DHKEM'" ),
					array( 'name' => 'KEM_IKME', 'value' => "'ikme'" ),
					array( 'name' => 'PAD_MODE', 'value' => "'pad-mode'" ),
					array( 'name' => 'PAD_MODE_PKCS1', 'value' => "'pkcs1'" ),
					array( 'name' => 'PAD_MODE_PSS', 'value' => "'pss'" ),
					array( 'name' => 'SALTLEN_DIGEST', 'value' => "'digest'" ),
					array( 'name' => 'SALTLEN_MAX', 'value' => "'max'" ),
					array( 'name' => 'SALTLEN_AUTO', 'value' => "'auto'" ),
					array( 'name' => 'SALTLEN_AUTO_DIGEST_MAX', 'value' => "'auto-digestmax'" ),
					array( 'name' => 'MGF1_PROPERTIES', 'value' => "'mgf1-properties'" ),
					array( 'name' => 'NONCE_TYPE', 'value' => "'nonce-type'" ),
					array( 'name' => 'SM2_DIST_ID', 'value' => "'distid'" ),
					array( 'name' => 'EDDSA_INSTANCE', 'value' => "'instance'" ),
					array( 'name' => 'EDDSA_INSTANCE_ED25519CTX', 'value' => "'Ed25519ctx'" ),
					array( 'name' => 'EDDSA_INSTANCE_ED25519PH', 'value' => "'Ed25519ph'" ),
					array( 'name' => 'EDDSA_INSTANCE_ED448PH', 'value' => "'Ed448ph'" ),
					array( 'name' => 'CONTEXT_STRING', 'value' => "'context-string'" ),
					array( 'name' => 'DETERMINISTIC', 'value' => "'deterministic'" ),
					array( 'name' => 'MESSAGE_ENCODING', 'value' => "'message-encoding'" ),
					array( 'name' => 'MU', 'value' => "'mu'" ),
					array( 'name' => 'TEST_ENTROPY', 'value' => "'test-entropy'" ),
					array( 'name' => 'PAD_MODE_OAEP', 'value' => "'oaep'" ),
					array( 'name' => 'PAD_MODE_NONE', 'value' => "'none'" ),
					array( 'name' => 'OAEP_LABEL', 'value' => "'oaep-label'" ),
					array( 'name' => 'OAEP_DIGEST_PROPS', 'value' => "'digest-props'" ),
					array( 'name' => 'IMPLICIT_REJECTION', 'value' => "'implicit-rejection'" ),
				),
			),
			array(
				'name' => 'Crypto\PKey',
				'prefix' => 'abstract',
				'description' => 'Base class for keys',
			),
			array(
				'name' => 'Crypto\PrivateKey',
				'prefix' => 'final',
				'parent' => 'Crypto\PKey',
				'description' => 'Class for private keys',
			),
			array(
				'name' => 'Crypto\PublicKey',
				'prefix' => 'final',
				'parent' => 'Crypto\PKey',
				'description' => 'Class for public keys',
			),
			array(
				'name' => 'Crypto\Encapsulation',
				'prefix' => 'final',
				'description' => 'Class for result of the shared secret encapsulation',
				'vars' => array(
					array( 'prefix' => 'public', 'name' => '$ciphertext', 'type' => 'string', 'description' => 'Encapsulated secret for the owner of the private key' ),
					array( 'prefix' => 'public', 'name' => '$sharedSecret', 'type' => 'string', 'description' => 'Shared secret' ),
				),
			),
			array(
				'name' => 'Crypto\DomainParameters',
				'prefix' => 'final',
				'description' => 'Class for domain parameters of the keys',
			),
			array(
				'name' => 'Crypto\PKeyException',
				'parent' => 'Crypto\CryptoException',
				'description' => 'Exception class for key errors',
			),
			array(
				'name' => 'Crypto\Base64',
				'prefix' => 'final',
				'description' => 'Class for base64 encoding and docoding',
			),
			array(
				'name' => 'Crypto\Base64Exception',
				'parent' => 'Crypto\CryptoException',
				'description' => 'Exception class for base64 errors',
			),
			array(
				'name' => 'Crypto\Rand',
				'prefix' => 'final',
				'description' => 'Class for generating random numbers',
			),
			array(
				'name' => 'Crypto\RandException',
				'parent' => 'Crypto\CryptoException',
				'description' => 'Exception class for rand errors',
			),
		),
		'methods' => array(
			'files' => array(
				'/crypto.c',
				'/crypto_cipher.c',
				'/crypto_hash.c',
				'/crypto_mac.c',
				'/crypto_kdf.c',
				'/crypto_params.c',
				'/crypto_pkey.c',
				'/crypto_base64.c',
				'/crypto_rand.c'
			),
			'macro' => 'PHP_CRYPTO_METHOD',
		),
		'constants' => array(
			'exceptions' => array(
				'Crypto\CipherException' => array(
					'name' => 'Cipher',
					'file' => '/crypto_cipher.c',
				),
				'Crypto\HashException' => array(
					'name' => 'Hash',
					'file' => '/crypto_hash.c',
				),
				'Crypto\MACException' => array(
					'name' => 'MAC',
					'file' => '/crypto_mac.c',
				),
				'Crypto\KDFException' => array(
					'name' => 'KDF',
					'file' => '/crypto_kdf.c',
				),
				'Crypto\PKeyException' => array(
					'name' => 'PKey',
					'file' => '/crypto_pkey.c',
				),
				'Crypto\Base64Exception' => array(
					'name' => 'Base64',
					'file' => '/crypto_base64.c',
				),
				'Crypto\RandException' => array(
					'name' => 'Rand',
					'file' => '/crypto_rand.c',
				),

			),
			'macros' => array(
				'begin' => 'PHP_CRYPTO_ERROR_INFO_BEGIN',
				'end'   => 'PHP_CRYPTO_ERROR_INFO_END',
				'entry' => 'PHP_CRYPTO_ERROR_INFO_ENTRY',
			),
		)
	);

	private $s = array();

	private function getFile($name) {
		$path = dirname(__DIR__) . $name;
		return new SplFileObject($path);
	}
	
	private function makeClasses() {
		foreach ($this->conf['classes'] as $c) {
			$this->s[$c['name']] = $c;
		}
	}

	private function makeConstants() {
		$macros = $this->conf['constants']['macros'];
		foreach ($this->conf['constants']['exceptions'] as $cname => $conf) {
			$file = $this->getFile($conf['file']);
			$begin = sprintf("%s(%s)", $macros['begin'], $conf['name']);
			$value = 1;
			$state = -1;
			$c = array();
			foreach ($file as $line) {
				switch ($state) {
				case -1:
					if ((strpos($line, $begin) !== false)) {
						$state = 0;
					}
					break;
				case 0:
					if ((strpos($line, $macros['entry']) !== false)) {
						$state = 1;
					} elseif ((strpos($line, $macros['end']) !== false)) {
						// ignore the rest of the file
						$state = 100;
					}
					break;
				case 1:
					$name = rtrim(trim($line), ",");
					$desc = "";
					$state = 2;
					break;
				case 2:
					$tline = trim($line);
					if ($tline === ")") {
						$c[] = array(
							'name'        => $name,
							'value'       => $value++,
							'description' => $desc,
						);
						$state = 0;
					} else {
						$desc .= trim($tline, '"');
					}
					break;
				}
			}
			$this->s[$cname]['constants'] = $c;
		}
	}

	private function makeMethods() {
		$protoPattern = "/proto\s+(static\s+)?(\w+\s+)?([^:]+)::(\w+)\((.*)\)/";
		foreach ($this->conf['methods']['files'] as $fname) {
			$file = $this->getFile($fname);
			$nextComment = false;
			$nextProto = false;
			$proto = '';
			foreach ($file as $line) {
				$tline = trim($line);
				if ($nextComment) {
					$comment = $tline;
					if (strlen($comment) >= 2 && substr($comment, -2) == '*/') {
						$comment = substr($comment, 0, -2);
						$m['description'] = trim($m['description'] . ' ' . $comment);
						$this->s[$cname]['methods'][] = $m;
						$nextComment = false;
					} else {
						$m['description'] .= ' ' . $comment;
					}
				}
				elseif ($nextProto || strpos($tline, '{{{ proto') !== false) {
					$nextProto = ($tline[strlen($tline) - 1] !== ')');
					$proto .= ' ' . $tline;
				}

				if (!$nextProto && $proto) {
					// private constructors are not part of the API
					if (strpos($proto, 'proto private') === false
							&& preg_match($protoPattern, $proto, $matches)) {
						$params = array();
						if (strlen($matches[5])) {
							$pss = explode(',', $matches[5]);
							foreach ($pss as $ps) {
								list($ptn, $pdefault) = strpos($ps, '=') ? explode('=', $ps) : array($ps, null);
								if (!is_null($pdefault))
									$pdefault = trim($pdefault);
								list ($ptype, $pname) = explode(' ', trim($ptn));
								if ($ptype[0] == '&') {
									$isref = true;
									$ptype = substr($ptype, 1);
								} else {
									$isref = false;
								}
							
								$params[] = array(
									'name' => $pname,
									'type' => $ptype,
									'default' => $pdefault,
									'isref' => $isref,
								);
							}
						}
						$cname = $matches[3];
						$m = array(
							'prefix' => empty($matches[1]) ? 'public' : 'public static',
							'name' => $matches[4],
							'params' => $params,
							'return' => empty($matches[2]) ? null : rtrim($matches[2]),
							'description' => '',
						);
						if (!strpos($line, '*/'))
							$nextComment = true;
						else
							$this->s[$cname]['methods'][] = $m;
					}
					$proto = '';
				}
			}
		}
	}

	public function make() {
		$this->makeClasses();
		$this->makeConstants();
		$this->makeMethods();
	}

	private function out() {
		$args = func_get_args();
		if (empty($args))
			$args = array('');
		$indent = str_repeat($this->indent_str, $this->indent);
		$pattern = $indent . $args[0] . PHP_EOL;
		if (count($args) > 1)
			vprintf($pattern, array_splice($args, 1));
		else
			echo $pattern;
	}

	private function ckey_exists($key, $c) {
		return isset($c[$key]) && is_array($c[$key]) && count($c[$key]) > 0;
	}

	private function splitDescription($desc) {
	    return explode("\n", wordwrap($desc, $this->description_width));
	}

	private function outDescriptionPHP($description) {
		$descs = $this->splitDescription($description);
		foreach ($descs as $desc) {
			$this->out(' * %s', $desc);
		}
	}
	
	public function generatePHP() {
		$this->indent = 0;
		$this->out("<?php");
		foreach ($this->s as $c) {
			$cprefix = isset($c['prefix']) && strlen($c['prefix']) ? $c['prefix'] . ' ' : '';
			if (isset($c['abstract']) && $c['abstract']) {
				$cprefix = 'abstract ' . $cprefix;
			}
			$this->out('/**');
			$this->out(' * %s', $c['description']);
			$this->out(' */');
			$extends = isset($c['parent']) ? ' extends ' . $c['parent'] : '';
			$this->out('%sclass %s%s {', $cprefix, $c['name'], $extends);
			$this->indent++;
			// constants
			if ($this->ckey_exists('constants', $c)) {
				foreach ($c['constants'] as $const) {
					if (isset($const['description'])) {
						$this->out();
						$this->out('/**');
						$this->outDescriptionPHP($const['description']);
						$this->out(' */');
					}
					$this->out('const %s = %s;', $const['name'], $const['value']);
				}
				$this->out();
			}
			// vars
			if ($this->ckey_exists('vars', $c)) {
				foreach ($c['vars'] as $v) {
					$this->out('/**');
					$this->outDescriptionPHP($v['description']);
					$this->out(' * @var %s', $v['type']);
					$this->out(' */');
					$this->out('%s %s;', $v['prefix'], $v['name']);
					$this->out();
				}
			}
			// methods
			if ($this->ckey_exists('methods', $c)) {
				foreach ($c['methods'] as $m) {
					$this->out('/**');
					$this->outDescriptionPHP($m['description']);
					$params = array();
					if ($this->ckey_exists('params', $m)) {
						foreach ($m['params'] as $p) {
							$this->out(' * @param %s %s', $p['type'], $p['name']);
							$params[] = ($p['isref'] ? '&' : '') . $p['name']
								. (isset($p['default']) && strlen($p['default']) ? ' = ' . $p['default'] : '');
						}
					}
					if (isset($m['return']) && !is_null($m['return'])) {
						$this->out(' * @return %s', ($m['return'] == 'void' ? 'null' : $m['return']));
					}
					$this->out(' */');
					$mdef = strpos($m['prefix'], 'abstract') === false ? ' {}' : ';';
					$this->out('%s function %s(%s)%s', $m['prefix'], $m['name'], implode(', ', $params), $mdef);
					$this->out();
				}
			}
			$this->indent--;
			$this->out('}');
			$this->out();
		}
	}

}

$apidoc = new Apidoc;
$apidoc->make();
$apidoc->generatePHP();
