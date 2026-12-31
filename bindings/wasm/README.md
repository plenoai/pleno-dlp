# pleno-dlp-wasm

Redact secrets and personal data offline with Pleno DLP, without a native
library. The package runs in Node.js, browsers, and edge runtimes that accept
a precompiled WebAssembly module. It never contacts a provider.

Install the tarball attached to a [release](https://github.com/plenoai/pleno-dlp/releases);
the package is not on the npm registry. Your lockfile records its digest.

```sh
npm install https://github.com/plenoai/pleno-dlp/releases/download/vX.Y.Z/pleno-dlp-wasm-X.Y.Z.tgz
```

```js
// Node.js
import { readFile } from 'node:fs/promises';
import { load } from 'pleno-dlp-wasm';

const dlp = await load( await readFile( new URL( import.meta.resolve( 'pleno-dlp-wasm/pleno-dlp.wasm' ) ) ) );
dlp.redact( 'login by taro@example.com', { pii_types: [ '*' ] } ).text;
// 'login by [REDACTED:EMAIL_ADDRESS]'
```

Edge runtimes forbid compiling WebAssembly at run time and restrict work
outside a request. Import the module and load it on first use:

```js
import { load } from 'pleno-dlp-wasm';
import wasm from 'pleno-dlp-wasm/pleno-dlp.wasm';

let scanner;
const redact = async ( value ) => {

	scanner ??= load( wasm );
	try {

		return ( await scanner ).redactJSON( value ).value;

	} catch ( error ) {

		scanner = undefined; // the instance may have stopped; start a new one next time
		throw error;

	}

};
```

Calls are synchronous. They throw when a scan cannot complete, so never fall
back to the original value. The module is about 32 MB (6.5 MB compressed) and
one instance takes about 40 MB of memory plus a multiple of the input.
[Library documentation](https://github.com/plenoai/pleno-dlp/blob/main/docs/library.md)
describes what is redacted.
