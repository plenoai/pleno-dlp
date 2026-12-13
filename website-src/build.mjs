// Bundles hero.js with three and three-mesh-bvh into website/hero.js.
// The banner records a digest of the build inputs; tests/ci/website_hero_test.go
// recomputes it so an edited source cannot ship with a stale bundle.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const here = ( name ) => fileURLToPath( new URL( name, import.meta.url ) );
const digest = createHash( 'sha256' );
for ( const name of [ 'hero.js', 'package-lock.json' ] ) {

	digest.update( readFileSync( here( name ) ) );

}

await build( {
	entryPoints: [ here( 'hero.js' ) ],
	outfile: here( '../website/hero.js' ),
	bundle: true,
	format: 'esm',
	target: 'es2020',
	minify: true,
	legalComments: 'none',
	banner: {
		js: [
			'/*! Pleno DLP hero scene. Source: website-src/hero.js',
			' * Bundles three (MIT, Copyright 2010-2026 three.js authors) and',
			' * three-mesh-bvh (MIT, Copyright 2019 Garrett Johnson).',
			` * inputs-sha256: ${ digest.digest( 'hex' ) } */`,
		].join( '\n' ),
	},
} );
