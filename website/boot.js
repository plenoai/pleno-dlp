// Loads the 3D hero only where it can run and is wanted. Reduced-motion and
// data-saver visitors, and browsers without WebGL, keep the still image.
const stage = document.querySelector( '.stage' );
const still = matchMedia( '(prefers-reduced-motion: reduce)' ).matches
	|| ( navigator.connection && navigator.connection.saveData );
if ( stage && ! still ) {

	import( './hero.js' ).then( ( hero ) => hero.mount( stage ) ).catch( () => {} );

}
