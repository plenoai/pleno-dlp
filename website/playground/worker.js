// Runs the WebAssembly scanner off the main thread. wasm_exec.js and
// pleno-dlp.wasm are produced by the site build from the Go toolchain and
// cmd/pleno-dlp-wasm; they are not committed.
importScripts( 'wasm_exec.js' );

const go = new Go();
const source = 'pleno-dlp.wasm';
const ready = WebAssembly.instantiateStreaming( fetch( source ), go.importObject )
	// Hosts that mislabel .wasm reject streaming compilation.
	.catch( () => fetch( source )
		.then( ( response ) => response.arrayBuffer() )
		.then( ( bytes ) => WebAssembly.instantiate( bytes, go.importObject ) ) )
	.then( ( { instance } ) => {

		go.run( instance );
		return self.plenoDLP;

	} );

ready.then(
	( api ) => postMessage( { type: 'ready', info: JSON.parse( api.info() ) } ),
	( error ) => postMessage( { type: 'failed', message: String( error && error.message || error ) } ),
);

onmessage = async ( event ) => {

	const { id, text } = event.data;
	try {

		const api = await ready;
		const started = performance.now();
		const result = JSON.parse( await api.scan( text ) );
		postMessage( { type: 'result', id, result, ms: performance.now() - started } );

	} catch ( error ) {

		postMessage( { type: 'error', id, message: String( error && error.message || error ) } );

	}

};
