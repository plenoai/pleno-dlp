// Bundles hero.js with three and three-mesh-bvh into website/hero.js:
//
//	bun install --frozen-lockfile --ignore-scripts && bun run build
//
// The banner records a digest of the build inputs; tests/ci/website_hero_test.go
// recomputes it so an edited source cannot ship with a stale bundle.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = ( name ) => fileURLToPath( new URL( name, import.meta.url ) );
const digest = createHash( 'sha256' );
for ( const name of [ 'hero.js', 'bun.lock' ] ) {

	digest.update( readFileSync( here( name ) ) );

}

const result = await Bun.build( {
	entrypoints: [ here( 'hero.js' ) ],
	outdir: here( '../website' ),
	naming: 'hero.js',
	format: 'esm',
	target: 'browser',
	minify: true,
	banner: [
		'/*! Pleno DLP hero scene. Source: website-src/hero.js',
		' * Bundles three (MIT, Copyright 2010-2026 three.js authors) and',
		' * three-mesh-bvh (MIT, Copyright 2019 Garrett Johnson).',
		` * inputs-sha256: ${ digest.digest( 'hex' ) } */`,
	].join( '\n' ),
} );
if ( ! result.success ) {

	console.error( result.logs );
	process.exit( 1 );

}
