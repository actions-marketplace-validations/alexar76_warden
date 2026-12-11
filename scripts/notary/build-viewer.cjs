// Bundle the same Three.js distribution that is installed for PingBlip's MemeForge.
const path = require('node:path');
const mods = path.resolve(__dirname, '../../../pingblip/memeforge/node_modules');
const { buildSync } = require(path.join(mods, 'esbuild'));
buildSync({
  entryPoints:[path.join(__dirname,'viewer.mjs')], nodePaths:[mods],
  outfile:path.resolve(__dirname,'../../../../PromoMaterials/warden/notary-2026-12-02/preview/notary/desk.js'),
  format:'esm', bundle:true, minify:true, legalComments:'inline',target:'es2022'
});
