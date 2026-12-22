// Prepara la carpeta www del iPhone a partir de la web, cambiando el puente web por el nativo
const fs = require('fs'), path = require('path'), { execSync } = require('child_process');
const web = fs.existsSync(path.join(__dirname, '..', 'web')) ? path.join(__dirname, '..', 'web') : path.join(__dirname, '..'), www = path.join(__dirname, 'www');
fs.rmSync(www, { recursive: true, force: true }); fs.mkdirSync(www, { recursive: true });
for (const f of fs.readdirSync(web)) if (!['descargas', 'nv-web.js', 'manifest.webmanifest', '.nojekyll', '.git', 'app-ios', 'README.md'].includes(f)) fs.cpSync(path.join(web, f), path.join(www, f), { recursive: true });
execSync(`npx esbuild ${path.join(__dirname, 'src/native.js')} --bundle --format=iife --minify --outfile=${path.join(www, 'native.js')} --log-level=warning`, { cwd: path.join(__dirname, '..'), stdio: 'inherit' });
let html = fs.readFileSync(path.join(www, 'index.html'), 'utf8');
html = html.replace('<script src="nv-web.js"></script>', '<script src="native.js"></script>').replace(/<link rel="manifest"[^>]*>\n?/, '');
if (!html.includes('native.js')) throw new Error('no se ha podido poner el puente nativo');
fs.writeFileSync(path.join(www, 'index.html'), html);
console.log('www listo');
