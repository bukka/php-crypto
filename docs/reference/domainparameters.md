# DomainParameters

The `DomainParameters` class contains the parameters that can be shared by more keys. They are
supported by the `DH`, `DHX` (X9.42 DH), `DSA` and `EC` algorithms. They are usually stored in their
own PEM file (e.g. `DH PARAMETERS`).

It is easier to use `group` for `DH`, `DHX` and `EC`. The `DomainParameters` class is needed for
`DSA` and for parameters received from someone else.

The class is final and it is not a key so it does not extend [`PKey`](pkey.md). The objects are
created by static methods. They never change and they can be cloned but not serialized. The methods
work in the same way as the key methods with the same name. See [Keys](../guide/keys.md) for
the description of parameters and loading. All errors are reported using `PKeyException`.

| Method | Description |
|---|---|
| [`DomainParameters::load`](#domainparametersload) | Loads domain parameters. |
| [`DomainParameters::fromString`](#domainparametersfromstring) | Creates domain parameters from the string. |
| [`DomainParameters::fromParams`](#domainparametersfromparams) | Creates domain parameters from the parameters. |
| [`DomainParameters::generate`](#domainparametersgenerate) | Generates new domain parameters. |
| [`DomainParameters::getAlgorithmName`](#domainparametersgetalgorithmname) | Returns a key algorithm name. |
| [`DomainParameters::getParam`](#domainparametersgetparam) | Returns a single parameter. |
| [`DomainParameters::getParams`](#domainparametersgetparams) | Returns all parameters. |
| [`DomainParameters::check`](#domainparameterscheck) | Checks the domain parameters. |
| [`DomainParameters::equals`](#domainparametersequals) | Compares the domain parameters. |
| [`DomainParameters::generateKey`](#domainparametersgeneratekey) | Generates a new private key. |
| [`DomainParameters::toPEM`](#domainparameterstopem) | Exports the domain parameters to PEM. |
| [`DomainParameters::toDER`](#domainparameterstoder) | Exports the domain parameters to DER. |

## DHX and DSA parameters

The PEM should be used for storing of the DHX and DSA parameters. Their DER has no information about
the type and it is the same structure of three integers in different order (`p`, `g`, `q` for DHX
and `p`, `q`, `g` for DSA). OpenSSL can only guess so the DSA parameters are loaded as DHX by
OpenSSL 3 and the DHX parameters without `seed` as DSA by OpenSSL 4. The `check` method returns
`false` for such parameters.

OpenSSL generates the DSA parameters that have `pbits` lower than 2048 according to FIPS 186-2. If
they are copied using `getParams` and `fromParams`, then `check` returns `false` because that
information is lost. It does not happen if `type` is set to `fips186_4` or if the PEM is used.

## DomainParameters::load

Loads domain parameters.

```php
public static DomainParameters::load(string $uri, ?string $properties = null): DomainParameters
```

The method [loads](../guide/keys.md#loading) the domain parameters from the file or from other
location supported by OpenSSL.

### Parameters

- `$uri` - path or URI of the [location](../guide/keys.md#loading)
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The loaded domain parameters.

### Errors

It can throw `PKeyException` with code

- `PKeyException::FILE_NOT_ALLOWED` - the file is not allowed by `open_basedir`
- `PKeyException::LOAD_FAILED` - the location cannot be opened or read
- `PKeyException::KEY_NOT_FOUND` - there are no domain parameters

### Examples

```php
$params = \Crypto\DomainParameters::load('/path/to/dhparam.pem');
if (!$params->check()) {
    die('Invalid parameters');
}
$key = $params->generateKey();
```

## DomainParameters::fromString

Creates domain parameters from the string.

```php
public static DomainParameters::fromString(
    string $data,
    ?string $properties = null
): DomainParameters
```

The method [loads](../guide/keys.md#loading) the domain parameters from the string in the PEM or
DER format.

### Parameters

- `$data` - the data with the domain parameters
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The loaded domain parameters.

### Errors

It can throw `PKeyException` with code

- `PKeyException::DATA_LENGTH_HIGH` - the data length exceeds C INT_MAX
- `PKeyException::LOAD_FAILED` - the data cannot be processed (e.g. no provider matches the
  properties)
- `PKeyException::KEY_NOT_FOUND` - there are no domain parameters in the data

### Examples

```php
$params = \Crypto\DomainParameters::fromString($pem);
```

## DomainParameters::fromParams

Creates domain parameters from the parameters.

```php
public static DomainParameters::fromParams(
    string $algorithm,
    array $params,
    ?string $properties = null
): DomainParameters
```

The method creates the domain parameters from the [parameters](../guide/keys.md#parameters) that
are the same as the ones returned by [`DomainParameters::getParams`](#domainparametersgetparams).

### Parameters

- `$algorithm` - the key algorithm name
- `$params` - the domain parameters
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The created domain parameters.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PKEY_ALGORITHM_NOT_FOUND` - the key algorithm is not found
- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm has no domain parameters
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null
  byte
- `PKeyException::IMPORT_FAILED` - some required parameter is missing or its value is invalid

### Examples

```php
$params = \Crypto\DomainParameters::fromParams('EC', ['group' => 'P-256']);
```

## DomainParameters::generate

Generates new domain parameters.

```php
public static DomainParameters::generate(
    string $algorithm,
    array $params = [],
    ?string $properties = null
): DomainParameters
```

The method generates the domain parameters using the supplied
[parameters](../guide/keys.md#parameters).

### Parameters

- `$algorithm` - the key algorithm name (e.g. `DSA`)
- `$params` - the [parameters](../guide/keys.md#parameters) for generating
- `$properties` - property query for selecting of the OpenSSL provider (e.g. `provider=default`)

### Return value

The generated domain parameters.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PKEY_ALGORITHM_NOT_FOUND` - the key algorithm is not found
- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm has no domain parameters
- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_TYPE_INVALID` - the type of the parameter value is invalid
- `PKeyException::PARAM_VALUE_INVALID` - the text value (e.g. name of the group) contains a null
  byte
- `PKeyException::GENERATE_FAILED` - the generating failed which usually means that some required
  parameter is missing or that its value is invalid

### Examples

```php
$params = \Crypto\DomainParameters::generate('DSA', ['pbits' => 2048, 'qbits' => 256]);
$key = $params->generateKey();
```

## DomainParameters::getAlgorithmName

Returns a key algorithm name.

```php
public DomainParameters::getAlgorithmName(): string
```

It returns the name that is used by OpenSSL.

### Parameters

This method has no parameters.

### Return value

The name of the key algorithm.

### Errors

This method does not throw any exception.

### Examples

```php
$params = \Crypto\DomainParameters::generate('EC', ['group' => 'P-256']);
// this will output EC
echo $params->getAlgorithmName();
```

## DomainParameters::getParam

Returns a single parameter.

```php
public DomainParameters::getParam(string $name): int|string|null
```

The method returns the same value as [`DomainParameters::getParams`](#domainparametersgetparams).
In addition it can return the parameters that are only informative.

### Parameters

- `$name` - name of the parameter

### Return value

The value or `null` if the domain parameters do not contain it.

### Errors

It can throw `PKeyException` with code

- `PKeyException::PARAM_NOT_SUPPORTED` - the algorithm does not support the parameter
- `PKeyException::PARAM_GET_FAILED` - the value cannot be obtained

### Examples

```php
$params = \Crypto\DomainParameters::generate('EC', ['group' => 'P-256']);
// this will output prime256v1
echo $params->getParam('group');
```

## DomainParameters::getParams

Returns all parameters.

```php
public DomainParameters::getParams(): array
```

The method returns all [parameters](../guide/keys.md#parameters) that are necessary for creating
of the domain parameters using [`DomainParameters::fromParams`](#domainparametersfromparams).

### Parameters

This method has no parameters.

### Return value

The domain parameters.

### Errors

It can throw `PKeyException` with code

- `PKeyException::EXPORT_FAILED` - the domain parameters cannot be exported

### Examples

```php
$params = \Crypto\DomainParameters::load('/path/to/dhparam.pem');
$copy = \Crypto\DomainParameters::fromParams($params->getAlgorithmName(), $params->getParams());
```

## DomainParameters::check

Checks the domain parameters.

```php
public DomainParameters::check(): bool
```

The method checks whether the domain parameters are valid. The checks depend on the algorithm and
they can be slow. The domain parameters are not checked when they are created so it should be used
for the ones from an untrusted source.

### Parameters

This method has no parameters.

### Return value

If the domain parameters are valid, returns `true`, otherwise `false`.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation

### Examples

```php
$params = \Crypto\DomainParameters::load('/path/to/dhparam.pem');
if (!$params->check()) {
    die('Invalid parameters');
}
```

## DomainParameters::equals

Compares the domain parameters.

```php
public DomainParameters::equals(DomainParameters $parameters): bool
```

If the domain parameters have a different algorithm, then they are not equal.

### Parameters

- `$parameters` - the other domain parameters

### Return value

If the domain parameters are equal, returns `true`, otherwise `false`.

### Errors

This method does not throw any exception.

### Examples

```php
$params = \Crypto\DomainParameters::generate('EC', ['group' => 'P-256']);
$key = $params->generateKey();
// this will output bool(true)
var_dump($key->getDomainParameters()->equals($params));
```

## DomainParameters::generateKey

Generates a new private key.

```php
public DomainParameters::generateKey(): PrivateKey
```

The method generates a private key that uses the domain parameters.

### Parameters

This method has no parameters.

### Return value

The generated key.

### Errors

It can throw `PKeyException` with code

- `PKeyException::OPERATION_NOT_SUPPORTED` - the key algorithm does not support the operation
- `PKeyException::GENERATE_FAILED` - the generating failed

### Examples

```php
$params = \Crypto\DomainParameters::generate('DSA', ['pbits' => 2048, 'qbits' => 256]);
$key = $params->generateKey();
$other_key = $params->generateKey();
```

## DomainParameters::toPEM

Exports the domain parameters to PEM.

```php
public DomainParameters::toPEM(): string
```

The method returns the domain parameters in the PEM format.

### Parameters

This method has no parameters.

### Return value

The domain parameters in the PEM format.

### Errors

It can throw `PKeyException` with code

- `PKeyException::EXPORT_FAILED` - the domain parameters cannot be exported

### Examples

```php
$params = \Crypto\DomainParameters::generate('DSA', ['pbits' => 2048, 'qbits' => 256]);
file_put_contents('/path/to/dsaparam.pem', $params->toPEM());
```

## DomainParameters::toDER

Exports the domain parameters to DER.

```php
public DomainParameters::toDER(): string
```

The method returns the domain parameters in the DER format. The PEM should be used for
[the DHX and DSA parameters](#dhx-and-dsa-parameters).

### Parameters

This method has no parameters.

### Return value

The domain parameters in the DER format.

### Errors

It can throw `PKeyException` with code

- `PKeyException::EXPORT_FAILED` - the domain parameters cannot be exported

### Examples

```php
$params = \Crypto\DomainParameters::generate('EC', ['group' => 'P-256']);
$der = $params->toDER();
```
