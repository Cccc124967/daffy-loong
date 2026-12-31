// Bundle real alpha PNGs for WebGL on file://, with no local server.
const fs = require('node:fs'), path = require('node:path');
const read = f => fs.readFileSync(path.join(__dirname, f));
const art = Object.fromEntries(['sky','cosmos','mist','loong','astra','tresses'].map(k =>
    [k, 'data:image/png;base64,'+read('art/'+k+'.png').toString('base64')]));
const source = ['eyes.js','stage.js','animation.js'].map(f=>read(f).toString()).join('\n;\n');
const out = path.resolve(__dirname,'../../build/astra_demo/index.html');
fs.mkdirSync(path.dirname(out), {recursive:true});
fs.writeFileSync(out, read('template.html').toString().replace('/* bundle */',
   () => 'const art = ' + JSON.stringify(art) + ';\n' + source));
console.log(out);
