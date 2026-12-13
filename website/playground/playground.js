// Playground UI. Text is scanned by the WebAssembly build of Pleno DLP in a
// worker of this page; nothing is uploaded. Every string shown to the visitor
// comes from data-* attributes so both locales share this file.
const root = document.querySelector( '.playground' );
const input = document.getElementById( 'input' );
const status = document.getElementById( 'status' );
const view = document.getElementById( 'view' );
const rows = document.getElementById( 'rows' );
const table = document.getElementById( 'findings' );
const text = root.dataset;

// Assembled from parts so this file holds no contiguous credential-shaped
// string. The AWS pair is the documented example key.
const SAMPLE = [
	'# deploy notes',
	'aws_access_key_id = AKIA' + 'IOSFODNN7EXAMPLE',
	'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY',
	'SLACK_BOT_TOKEN=xoxb-' + '2847561093847-4958271630495-' + 'kT9vQ2mXw7LpZr4NsB8dHc3F',
	'STRIPE_KEY=sk_live_' + '4eC39HqLyjWDarjtT1zdp7dcQ9xLm2Vb',
	'',
	'Contact: Taro Yamada <taro.yamada@example.co.jp>, tel 090-1234-5678',
	'担当者は山田太郎です。電話番号は 03-1234-5678、マイナンバーは 123456789018 です。',
	'card 4242 4242 4242 4242',
	'',
].join( '\n' );

const fill = ( template, values ) => template.replace( /\{(\w+)\}/g, ( _, key ) => values[ key ] );
const say = ( message, state ) => {

	status.textContent = message;
	status.dataset.state = state;

};

const cell = ( row, value, className ) => {

	const td = document.createElement( 'td' );
	td.textContent = value;
	if ( className ) td.className = className;
	row.append( td );

};

function render( source, result ) {

	// Highlighted copy of the input. Spans arrive sorted and non-overlapping.
	view.replaceChildren();
	let cursor = 0;
	for ( const span of result.spans ) {

		view.append( source.slice( cursor, span.start ) );
		const mark = document.createElement( 'mark' );
		mark.className = span.kind;
		mark.title = span.label;
		mark.textContent = source.slice( span.start, span.end );
		view.append( mark );
		cursor = span.end;

	}

	view.append( source.slice( cursor ) );

	rows.replaceChildren();
	for ( const finding of result.secrets ) {

		const row = rows.insertRow();
		cell( row, text.secret, 'kind secret' );
		cell( row, finding.detector );
		cell( row, finding.severity, 'severity ' + finding.severity );
		cell( row, finding.line || '—' );
		cell( row, finding.redacted, 'evidence' );

	}

	for ( const finding of result.pii ) {

		const row = rows.insertRow();
		cell( row, text.pii, 'kind pii' );
		cell( row, finding.entity_type );
		cell( row, '—' );
		cell( row, finding.line );
		cell( row, fill( text.score, { score: Math.round( finding.score * 100 ) } ), 'evidence' );

	}

	table.hidden = rows.rows.length === 0;

}

const worker = new Worker( root.dataset.worker );
let ready = false;
let latest = 0;
let timer = 0;

function scan() {

	if ( ! ready ) return;
	latest ++;
	if ( input.value === '' ) {

		render( '', { spans: [], secrets: [], pii: [] } );
		say( text.empty, 'idle' );
		return;

	}

	say( text.scanning, 'busy' );
	worker.postMessage( { id: latest, text: input.value } );

}

worker.onmessage = ( { data } ) => {

	if ( data.type === 'ready' ) {

		ready = true;
		say( fill( text.ready, { detectors: data.info.detectors } ), 'idle' );
		scan();

	} else if ( data.type === 'failed' ) {

		say( fill( text.failed, { message: data.message } ), 'error' );

	} else if ( data.id === latest ) {

		// A reply for an older request is stale; the input has changed since.
		if ( data.type === 'error' ) {

			say( fill( text.error, { message: data.message } ), 'error' );
			return;

		}

		render( input.value, data.result );
		say( fill( text.done, {
			secrets: data.result.secrets.length,
			pii: data.result.pii.length,
			ms: data.ms < 10 ? data.ms.toFixed( 1 ) : Math.round( data.ms ),
		} ), 'idle' );

	}

};

worker.onerror = () => say( fill( text.failed, { message: 'worker' } ), 'error' );

input.addEventListener( 'input', () => {

	clearTimeout( timer );
	timer = setTimeout( scan, 250 );

} );
document.getElementById( 'sample' ).addEventListener( 'click', () => {

	input.value = SAMPLE;
	scan();

} );
document.getElementById( 'clear' ).addEventListener( 'click', () => {

	input.value = '';
	scan();
	input.focus();

} );
