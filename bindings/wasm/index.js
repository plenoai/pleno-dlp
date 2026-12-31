// wasm_exec.js comes from the Go toolchain that built pleno-dlp.wasm
// (scripts/bindings.sh wasm). It defines globalThis.Go.
import './wasm_exec.js';

const call = ( run, input, options ) => {

	// A crashed instance throws or answers undefined. Neither may pass as success.
	const reply = run( input, JSON.stringify( options ?? {} ) );
	if ( typeof reply !== 'string' ) throw new Error( 'pleno-dlp: the scanner stopped; load it again' );
	const { ok, error } = JSON.parse( reply );
	if ( ! ok || typeof ok.text !== 'string' ) throw new Error( error ?? 'pleno-dlp: no result' );
	return ok;

};

export async function load( source ) {

	const module = source instanceof WebAssembly.Module ? source : await WebAssembly.compile( source );
	const go = new globalThis.Go();
	const instance = await WebAssembly.instantiate( module, go.importObject );
	go.run( instance ); // settles only if the scanner exits
	const api = globalThis.plenoDLP;
	delete globalThis.plenoDLP;
	return {
		redact: ( text, options ) => call( api.redact, text, options ),
		redactJSON: ( value, options ) => {

			const { text, redactions } = call( api.redactJSON, JSON.stringify( value ), options );
			return { value: JSON.parse( text ), redactions };

		},
	};

}
