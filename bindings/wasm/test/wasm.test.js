// Runs against the installed package: scripts/bindings.sh wasm-smoke.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { load } from 'pleno-dlp-wasm';

const bytes = await readFile( new URL( import.meta.resolve( 'pleno-dlp-wasm/pleno-dlp.wasm' ) ) );
const dlp = await load( bytes );
// Assembled at run time so the source holds no contiguous token.
const token = 'xoxb-' + '2847561093847-4958271630495-' + 'kT9vQ2mXw7LpZr4NsB8dHc3F';

test( 'redact replaces secrets, and personal data on request', () => {

	const text = `t=${ token } 😀 taro@example.com`;
	assert.equal( dlp.redact( text ).text, 't=[REDACTED:SlackBotToken] 😀 taro@example.com' );
	assert.deepEqual( dlp.redact( text, { pii_types: [ '*' ] } ), {
		text: 't=[REDACTED:SlackBotToken] 😀 [REDACTED:EMAIL_ADDRESS]',
		redactions: [ { kind: 'secret', label: 'SlackBotToken', count: 1 }, { kind: 'pii', label: 'EMAIL_ADDRESS', count: 1 } ],
	} );

} );

test( 'redactJSON keeps the shape', () => {

	const value = { a: [ 1, null, { b: `x ${ token }` } ], c: 'plain', d: 1.5 };
	assert.deepEqual( dlp.redactJSON( value ).value, { a: [ 1, null, { b: 'x [REDACTED:SlackBotToken]' } ], c: 'plain', d: 1.5 } );

} );

test( 'errors throw and carry no input', () => {

	for ( const run of [ () => dlp.redact( token, { detectors: [ 'Nope' ] } ), () => dlp.redact( token, { nope: 1 } ), () => dlp.redact( undefined ), () => dlp.redactJSON( undefined ) ] )
		assert.throws( run, ( error ) => ! error.message.includes( 'xoxb' ) );
	assert.equal( dlp.redact( 'still running' ).text, 'still running' );

} );

test( 'instances are independent', async () => {

	const other = await load( await WebAssembly.compile( bytes ) );
	assert.equal( other.redact( token ).text, dlp.redact( token ).text );
	assert.equal( globalThis.plenoDLP, undefined );

} );
