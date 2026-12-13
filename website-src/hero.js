// Landing-page hero: a scan plane sweeps through a dense mesh. three-mesh-bvh
// finds the triangles the plane cuts each frame, so the cross-section, the
// index boxes it visited, and the flagged points are computed live.
import {
	AdditiveBlending,
	BufferAttribute,
	BufferGeometry,
	Color,
	DirectionalLight,
	DoubleSide,
	DynamicDrawUsage,
	Group,
	HemisphereLight,
	Line3,
	LineBasicMaterial,
	LineSegments,
	Matrix4,
	Mesh,
	MeshBasicMaterial,
	MeshStandardMaterial,
	PerspectiveCamera,
	Plane,
	PlaneGeometry,
	Points,
	Scene,
	ShaderMaterial,
	TorusKnotGeometry,
	Vector3,
	WebGLRenderer,
	WireframeGeometry,
} from 'three';
import { MeshBVH } from 'three-mesh-bvh';

const MINT = 0x42f2bd;
const AMBER = 0xffb65c;
const FOV = 30;
const CAMERA_Z = 8;
const MAX_SEGMENT_VERTS = 16000;
const MAX_BOXES = 192;
const BOX_DEPTH = 8;
const FINDINGS = 22;
// Unit box edges as index pairs into its eight corners.
const BOX_EDGES = [ 0, 1, 1, 3, 3, 2, 2, 0, 4, 5, 5, 7, 7, 6, 6, 4, 0, 4, 1, 5, 2, 6, 3, 7 ];

// Deterministic so the flagged points sit in the same places on every visit.
function prng( seed ) {

	return () => {

		seed = ( seed + 0x6d2b79f5 ) | 0;
		let t = Math.imul( seed ^ ( seed >>> 15 ), 1 | seed );
		t = ( t + Math.imul( t ^ ( t >>> 7 ), 61 | t ) ) ^ t;
		return ( ( t ^ ( t >>> 14 ) ) >>> 0 ) / 4294967296;

	};

}

export function mount( stage ) {

	const hero = stage.querySelector( '.hero' );
	const optics = stage.querySelector( '.optics' );
	const pause = stage.querySelector( '.pause' );
	const canvas = document.createElement( 'canvas' );
	canvas.className = 'scene';
	canvas.setAttribute( 'aria-hidden', 'true' );

	// Throws when WebGL is unavailable; the caller keeps the still image.
	const renderer = new WebGLRenderer( { canvas, antialias: true, alpha: true, powerPreference: 'low-power' } );
	renderer.localClippingEnabled = true;
	renderer.setClearColor( 0x000000, 0 );

	const scene = new Scene();
	const camera = new PerspectiveCamera( FOV, 1, 0.1, 50 );
	camera.position.set( 0, 0, CAMERA_Z );
	scene.add( new HemisphereLight( 0xcfe9e1, 0x020505, 0.55 ) );
	const key = new DirectionalLight( 0xffffff, 1.5 );
	key.position.set( - 3, 4, 5 );
	const rim = new DirectionalLight( MINT, 3.2 );
	rim.position.set( 4, - 1, - 3 );
	scene.add( key, rim );

	// Sweep direction. The z component turns the cut face toward the camera.
	const normal = new Vector3( Math.cos( 0.62 ), 0, Math.sin( 0.62 ) );
	const keepBehind = new Plane();
	const keepAhead = new Plane();
	const bandBack = new Plane();
	const bandFront = new Plane();

	const geometry = new TorusKnotGeometry( 1, 0.34, 360, 48, 2, 3 );
	geometry.computeBoundingSphere();
	const baseRadius = geometry.boundingSphere.radius;
	const bvh = new MeshBVH( geometry );

	const object = new Group();
	object.rotation.set( 0.5, 0, 0.18 );
	scene.add( object );

	const solid = new Mesh( geometry, new MeshStandardMaterial( {
		color: 0x0d1a17,
		roughness: 0.42,
		metalness: 0.35,
		side: DoubleSide,
		clippingPlanes: [ keepBehind ],
	} ) );
	const band = new Mesh( geometry, new MeshBasicMaterial( {
		color: MINT,
		clippingPlanes: [ bandBack, bandFront ],
		polygonOffset: true,
		polygonOffsetFactor: - 2,
		polygonOffsetUnits: - 2,
	} ) );
	const wire = new LineSegments(
		new WireframeGeometry( new TorusKnotGeometry( 1, 0.34, 150, 10, 2, 3 ) ),
		new LineBasicMaterial( { color: 0x5f8f82, transparent: true, opacity: 0.26, clippingPlanes: [ keepAhead ] } ),
	);

	const contourPositions = new BufferAttribute( new Float32Array( MAX_SEGMENT_VERTS * 3 ), 3 );
	contourPositions.setUsage( DynamicDrawUsage );
	const contourGeometry = new BufferGeometry();
	contourGeometry.setAttribute( 'position', contourPositions );
	const contour = new LineSegments( contourGeometry, new LineBasicMaterial( {
		color: 0xb9ffe9,
		transparent: true,
		depthTest: false,
	} ) );
	contour.frustumCulled = false;
	contour.renderOrder = 3;

	const boxPositions = new BufferAttribute( new Float32Array( MAX_BOXES * 24 * 3 ), 3 );
	boxPositions.setUsage( DynamicDrawUsage );
	const boxGeometry = new BufferGeometry();
	boxGeometry.setAttribute( 'position', boxPositions );
	const boxes = new LineSegments( boxGeometry, new LineBasicMaterial( {
		color: MINT,
		transparent: true,
		opacity: 0.2,
		depthWrite: false,
	} ) );
	boxes.frustumCulled = false;
	boxes.renderOrder = 2;

	// Flagged points: fixed surface samples that flare when the plane crosses them.
	const random = prng( 20261213 );
	const source = geometry.getAttribute( 'position' );
	const sourceNormal = geometry.getAttribute( 'normal' );
	const findingPositions = new Float32Array( FINDINGS * 3 );
	const heat = new BufferAttribute( new Float32Array( FINDINGS ), 1 );
	heat.setUsage( DynamicDrawUsage );
	const side = new Float32Array( FINDINGS );
	for ( let i = 0; i < FINDINGS; i ++ ) {

		const v = Math.floor( random() * source.count );
		findingPositions[ i * 3 ] = source.getX( v ) + sourceNormal.getX( v ) * 0.012;
		findingPositions[ i * 3 + 1 ] = source.getY( v ) + sourceNormal.getY( v ) * 0.012;
		findingPositions[ i * 3 + 2 ] = source.getZ( v ) + sourceNormal.getZ( v ) * 0.012;

	}

	const findingGeometry = new BufferGeometry();
	findingGeometry.setAttribute( 'position', new BufferAttribute( findingPositions, 3 ) );
	findingGeometry.setAttribute( 'heat', heat );
	const findingMaterial = new ShaderMaterial( {
		uniforms: {
			size: { value: 1 },
			cool: { value: new Color( MINT ) },
			hot: { value: new Color( AMBER ) },
		},
		vertexShader: `
			attribute float heat;
			uniform float size;
			varying float vHeat;
			void main() {
				vHeat = heat;
				vec4 mv = modelViewMatrix * vec4( position, 1.0 );
				gl_Position = projectionMatrix * mv;
				gl_PointSize = size * ( 0.35 + 1.25 * heat ) / - mv.z;
			}`,
		fragmentShader: `
			uniform vec3 cool;
			uniform vec3 hot;
			varying float vHeat;
			void main() {
				float d = length( gl_PointCoord - 0.5 ) * 2.0;
				float core = smoothstep( 0.42, 0.18, d );
				float halo = smoothstep( 1.0, 0.0, d );
				float alpha = core * ( 0.35 + 0.65 * vHeat ) + halo * halo * 0.55 * vHeat;
				gl_FragColor = vec4( mix( cool, hot, smoothstep( 0.0, 0.25, vHeat ) ), alpha );
			}`,
		transparent: true,
		depthWrite: false,
		blending: AdditiveBlending,
	} );
	const findings = new Points( findingGeometry, findingMaterial );
	findings.frustumCulled = false;
	findings.renderOrder = 4;

	object.add( solid, band, wire, contour, boxes, findings );

	// The visible sheet of the scan plane.
	const sheet = new Mesh( new PlaneGeometry( 1, 1 ), new ShaderMaterial( {
		uniforms: { tint: { value: new Color( MINT ) } },
		vertexShader: `
			varying vec2 vUv;
			void main() {
				vUv = uv;
				gl_Position = projectionMatrix * modelViewMatrix * vec4( position, 1.0 );
			}`,
		fragmentShader: `
			uniform vec3 tint;
			varying vec2 vUv;
			void main() {
				vec2 p = abs( vUv - 0.5 ) * 2.0;
				float edge = max( p.x, p.y );
				float frame = smoothstep( 0.965, 0.985, edge ) * 0.5;
				float fill = 0.05 * smoothstep( 1.0, 0.2, length( p ) );
				gl_FragColor = vec4( tint, ( frame + fill ) * smoothstep( 1.0, 0.99, edge ) );
			}`,
		transparent: true,
		depthWrite: false,
		side: DoubleSide,
		blending: AdditiveBlending,
	} ) );
	sheet.quaternion.setFromUnitVectors( new Vector3( 0, 0, 1 ), normal );
	sheet.renderOrder = 1;
	scene.add( sheet );

	// Scratch values for the per-frame slice.
	const inverse = new Matrix4();
	const worldPlane = new Plane();
	const localPlane = new Plane();
	const edge = new Line3();
	const hit = new Vector3();
	const point = new Vector3();
	let segmentVerts = 0;
	let boxCount = 0;

	const cutEdge = ( a, b ) => {

		edge.start.copy( a );
		edge.end.copy( b );
		if ( ! localPlane.intersectLine( edge, hit ) ) return 0;
		contourPositions.setXYZ( segmentVerts ++, hit.x, hit.y, hit.z );
		return 1;

	};

	const slice = {
		intersectsBounds: ( box, isLeaf, score, depth ) => {

			if ( ! localPlane.intersectsBox( box ) ) return false;
			if ( boxCount < MAX_BOXES && ( depth === BOX_DEPTH || ( isLeaf && depth < BOX_DEPTH ) ) ) {

				const { min, max } = box;
				const base = boxCount ++ * 24;
				for ( let e = 0; e < 24; e ++ ) {

					const corner = BOX_EDGES[ e ];
					boxPositions.setXYZ(
						base + e,
						corner & 1 ? max.x : min.x,
						corner & 2 ? max.y : min.y,
						corner & 4 ? max.z : min.z,
					);

				}

			}

			return true;

		},
		intersectsTriangle: ( tri ) => {

			if ( segmentVerts + 3 > MAX_SEGMENT_VERTS ) return true;
			// A plane cuts a triangle through exactly two edges; anything else is a
			// vertex or coplanar touch and contributes no segment.
			const count = cutEdge( tri.a, tri.b ) + cutEdge( tri.b, tri.c ) + cutEdge( tri.c, tri.a );
			if ( count !== 2 ) segmentVerts -= count;
			return false;

		},
	};

	// Layout: where the object sits and how large it is, in world units.
	const center = new Vector3();
	let width = 0;
	let height = 0;
	let radius = 1;
	let unitsPerPixel = 1;
	const narrow = matchMedia( '(max-width: 52rem)' );

	const layout = () => {

		const frame = stage.getBoundingClientRect();
		if ( frame.width === 0 || frame.height === 0 ) return;
		width = frame.width;
		height = frame.height;
		const ratio = Math.min( devicePixelRatio || 1, 2 );
		renderer.setPixelRatio( ratio );
		renderer.setSize( width, height, false );
		camera.aspect = width / height;
		camera.updateProjectionMatrix();
		unitsPerPixel = 2 * CAMERA_Z * Math.tan( FOV * Math.PI / 360 ) / height;

		let x, y, radiusPixels;
		if ( narrow.matches ) {

			// Below the copy, in the space the still image reserves.
			const slot = optics.getBoundingClientRect();
			x = width / 2;
			y = slot.top - frame.top + slot.height / 2;
			radiusPixels = Math.min( width * 0.4, slot.height * 0.44 );

		} else {

			const column = hero.getBoundingClientRect();
			x = column.left - frame.left + column.width * 0.75;
			y = height / 2;
			radiusPixels = Math.min( column.width * 0.3, height * 0.38 );

		}

		radius = radiusPixels * unitsPerPixel;
		center.set( ( x - width / 2 ) * unitsPerPixel, ( height / 2 - y ) * unitsPerPixel, 0 );
		object.position.copy( center );
		object.scale.setScalar( radius / baseRadius );
		sheet.scale.setScalar( radius * 1.8 );
		findingMaterial.uniforms.size.value = 0.2 * radius * height * ratio;

	};

	const pointer = { active: false, x: 0, y: 0 };
	stage.addEventListener( 'pointermove', ( event ) => {

		const frame = stage.getBoundingClientRect();
		pointer.x = ( event.clientX - frame.left - width / 2 ) * unitsPerPixel;
		pointer.y = ( height / 2 - ( event.clientY - frame.top ) ) * unitsPerPixel;
		pointer.active = event.pointerType !== 'touch';

	} );
	stage.addEventListener( 'pointerleave', () => {

		pointer.active = false;

	} );

	let offset = - radius;
	let clock = 0;
	let tiltX = 0;
	let tiltY = 0;

	const update = ( dt ) => {

		clock += dt;
		// Short of the silhouette, so the plane always cuts the object.
		const reach = radius * 0.8;
		let target = Math.sin( clock * 0.55 ) * reach;
		let aimX = 0;
		let aimY = 0;
		if ( pointer.active ) {

			const dx = pointer.x - center.x;
			const dy = pointer.y - center.y;
			if ( Math.hypot( dx, dy ) < radius * 1.7 ) {

				// The pointer drags the plane across the object.
				target = Math.max( - reach, Math.min( reach, dx * normal.x ) );
				aimX = - dy / radius * 0.12;
				aimY = dx / radius * 0.18;

			}

		}

		const ease = 1 - Math.exp( - dt * 5 );
		offset += ( target - offset ) * ease;
		tiltX += ( aimX - tiltX ) * ease;
		tiltY += ( aimY - tiltY ) * ease;
		object.rotation.x = 0.5 + tiltX;
		object.rotation.y = clock * 0.16 + tiltY;
		object.updateMatrixWorld( true );

		const constant = normal.dot( center ) + offset;
		const thickness = radius * 0.012;
		keepBehind.normal.copy( normal ).negate();
		keepBehind.constant = constant;
		keepAhead.normal.copy( normal );
		keepAhead.constant = - constant;
		bandBack.normal.copy( normal );
		bandBack.constant = - constant + thickness;
		bandFront.normal.copy( normal ).negate();
		bandFront.constant = constant + thickness;
		sheet.position.copy( center ).addScaledVector( normal, offset );

		worldPlane.normal.copy( normal );
		worldPlane.constant = - constant;
		inverse.copy( object.matrixWorld ).invert();
		localPlane.copy( worldPlane ).applyMatrix4( inverse );
		segmentVerts = 0;
		boxCount = 0;
		bvh.shapecast( slice );
		contourGeometry.setDrawRange( 0, segmentVerts );
		contourPositions.needsUpdate = true;
		boxGeometry.setDrawRange( 0, boxCount * 24 );
		boxPositions.needsUpdate = true;

		const fade = Math.exp( - dt * 1.1 );
		for ( let i = 0; i < FINDINGS; i ++ ) {

			point.fromArray( findingPositions, i * 3 );
			const now = Math.sign( localPlane.distanceToPoint( point ) );
			let value = heat.getX( i ) * fade;
			if ( side[ i ] !== 0 && now !== 0 && now !== side[ i ] ) value = 1;
			if ( now !== 0 ) side[ i ] = now;
			heat.setX( i, value );

		}

		heat.needsUpdate = true;

	};

	let frame = 0;
	let last = 0;
	let visible = true;
	let paused = false;

	const tick = ( time ) => {

		frame = requestAnimationFrame( tick );
		const dt = Math.min( ( time - last ) / 1000, 0.05 );
		last = time;
		update( dt );
		renderer.render( scene, camera );

	};

	const sync = () => {

		const run = visible && ! paused && ! document.hidden;
		if ( run && frame === 0 ) {

			last = performance.now();
			frame = requestAnimationFrame( tick );

		} else if ( ! run && frame !== 0 ) {

			cancelAnimationFrame( frame );
			frame = 0;

		}

	};

	new ResizeObserver( () => {

		layout();
		// A resize clears the drawing buffer, so repaint even while paused.
		update( 0 );
		renderer.render( scene, camera );

	} ).observe( stage );
	new IntersectionObserver( ( entries ) => {

		visible = entries[ 0 ].isIntersecting;
		sync();

	} ).observe( stage );
	document.addEventListener( 'visibilitychange', sync );
	if ( pause ) {

		pause.addEventListener( 'click', () => {

			paused = ! paused;
			pause.setAttribute( 'aria-pressed', String( paused ) );
			sync();

		} );

	}

	stage.prepend( canvas );
	layout();
	offset = - radius;
	update( 0 );
	renderer.render( scene, camera );
	stage.classList.add( 'live' );
	sync();

}
