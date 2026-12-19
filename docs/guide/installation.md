# Installation

## Linux

Before starting with installation of this extension, the `OpenSSL` library
has to be installed. It is installed by default on the most Linux distributions.
The minimal version of OpenSSL that is supported is 3.0.

Of course PHP has to be installed too. The minimal version that is supported is
7.4.

### Fedora

The RPM package for PHP Crypto is available in Remi's repository:
http://rpms.famillecollet.com/

It is available for Fedora, RHEL and clones (CentOS, SC and others).

After downloading remi-release RPM, the package can be installed
by executing following command:
```
$ sudo yum --enablerepo=remi install php-pecl-crypto
```

### PIE

The extension can be installed using [PIE](https://github.com/php/pie) which downloads the source
code and compiles it.

```
$ pie install pecl/crypto
```

The development package of OpenSSL and the tools for compiling of PHP extensions have to be
installed.

### PECL

This extension is available on PECL. The package is not currently stable.
If the config `preferred_state` is stable, then the version needs to be specified.

```
$ sudo pecl install crypto-0.x.y
```

where `x` is an installed minor version number and `y` bug fixing version number.

### Manual Installation

First clone the repository
```
git clone https://github.com/bukka/php-crypto.git
```

Then go to the created directory and compile the extension. The PHP development
package has to be installed (command `phpize` must be available).
```
cd php-crypto
phpize
./configure
make
sudo make install
```

Finally the following line needs to be added to `php.ini`
```
extension=crypto.so
```

Be aware that master branch contains a slightly different error handling.
You can see examples for more details.

## Windows

Precompiled binary `dll` libraries for PHP 8.2 and higher are attached to
[the releases on GitHub](https://github.com/bukka/php-crypto/releases) since version 0.4.0. They
use the OpenSSL library that is part of PHP. The right one is downloaded and installed by
[PIE](https://github.com/php/pie).

```
pie install pecl/crypto
```

The libraries for older versions are available
on [the PECL crypto page](http://pecl.php.net/package/crypto).
