## Streams

Crypto registers a stream called `crypto.file://`. As the name
suggests, it has to be used with files only. The prefix is
followed by the file path. All options has to be passed
using stream context.

### Options

Cipher context is created using `stream_context_create` function
which accepts an array of parameters. Options for crypto are under
an array with key `crypto`. That has to contain an array
of filters that are applied to the stream when reading or
writing. It's done in the same order as the array indexes
(first item in the array is applied first, second item is applied
after that and so on).

For example a context definition for stream with one cipher filter
could look like:

```php
$context_write = stream_context_create(array(
    'crypto' => array(
        'filters' => array(
            array(
                'type' => 'cipher',
                'action' => 'encrypt',
                'algorithm' => 'AES-128-CBC',
                'key' => $key,
                'iv'  => $iv,
            )
        )
    ),
));
```

The `type` item in the filter identifies a type. Currently only
`cipher` is allowed but more filter types may be added in
the future.

#### Filter: cipher

The `cipher` filter can have following options for the filter
(all fields that are not optional are required):

- `action` => *string* (`encrypt`|`decrypt`) - whether to encrypt
or decrypt data
- `algorithm` => *string* - algorithm name
- `mode` => *string*|*int* - cipher mode (optional - if not set,
then it must be part of algorithm name)
- `key_size` =>  *string*|*int* - key size for the algorithm
(optional - if not set, then it must be part of algorithm name)
- `key` => *string* - key string
- `iv` => *string* - initial vector string (optional for ECB
mode and ciphers that does not require IV)
- `tag` => *string* - authentication tag (optional and only
for auth modes and action `decrypt`)
- `aad` => *string* - additional application data (optional only
for auth modes)

If a `mode` is `GCM` and an action is `encrypt`, then the resulted
tag can be found in stream meta as
```
X-PHP-Crypto-Auth-Tag: <tag>
```

If the action for GCM mode is `descrypt`, then the result can be
found as
```
X-PHP-Crypto-Auth-Result: <result>
```
where `<result>` can be either `success` or `failure`. The failed
authentication is not reported in any other way so the result always
has to be checked before the decrypted data are used. If the stream is
used for writing, then `fflush` has to be called before getting
the result.

A CCM mode is not supported for stream because data can be updated
just once which doesn't make sense for stream operations.

### Errors

The stream does not throw exceptions. Its errors are emitted as PHP
warnings. If the error is caused by OpenSSL, then the reason is added to
the message:

```
Warning: fopen(crypto.file:///none): Failed to open stream: No such file or directory
Warning: fread(): Reading from the crypto stream failed (bad decrypt)
```

A wrong key or corrupted data can be detected only when the last block is
decrypted. It means that the previous data have been already returned
when the failure is reported. If the stream is used for writing,
then it is reported when the stream is flushed or closed. It is not possible
to detect it for modes without padding (e.g. `CTR`).

Since PHP 8.6 the open, read, write and flush errors are passed to the PHP
stream errors API so they can be also processed as configured in the `stream`
context options (e.g. thrown as `StreamException` if the `error_mode` is
`StreamErrorMode::Exception`).

### Example

Code examples can be found in
[stream_cipher_gcm.php](../examples/stream_cipher_gcm.php) for GCM
mode and [stream_cipher_cbc.php](../examples/stream_cipher_cbc.php)
for simple CBC mode.

