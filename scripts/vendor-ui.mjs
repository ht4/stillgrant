import {cp, readFile, writeFile} from 'node:fs/promises';
const source='node_modules/@patternfly/patternfly';
await cp(source+'/assets','web/assets/vendor',{recursive:true});
const css=await readFile(source+'/patternfly.css','utf8');
await writeFile('web/assets/patternfly.css',css.replaceAll('./assets/','./vendor/').replaceAll('url(assets/','url(vendor/'));
