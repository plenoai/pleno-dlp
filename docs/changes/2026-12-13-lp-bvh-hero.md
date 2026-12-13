Owners: architect, qa

Redesign the landing page hero as a live three-mesh-bvh scene: a scan plane
slices a dense mesh and draws the cross-section, the visited index boxes, and
flagged points each frame. The scene source and its pinned build inputs (`bun.lock`) live in
`website-src/`; the committed bundle `website/hero.js` carries a digest of them
that `tests/ci/website_hero_test.go` checks. Visitors with reduced motion, data
saver, or no WebGL keep the still image, and the page CSP gains only
`script-src 'self'`.
