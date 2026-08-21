import fs from 'fs';
import path from 'path';

// Fix enrichers and intelligence.js
const files = [
  'server/lib/intelligence.js',
  'server/lib/enrichers/disposable.js',
  'server/lib/enrichers/dns.js',
  'server/lib/enrichers/emailrep.js',
  'server/lib/enrichers/leakcheck.js',
  'server/lib/enrichers/xposedornot.js'
];

for (const file of files) {
  const filePath = path.resolve(file);
  let content = fs.readFileSync(filePath, 'utf8');

  // const { A, B } = require('./foo'); -> import { A, B } from './foo.js';
  content = content.replace(/const\s+({[^}]+})\s*=\s*require\((['"])([^'"]+)\2\);/g, (m, imports, q, modulePath) => {
    let resolvedPath = modulePath;
    if (resolvedPath.startsWith('.') && !resolvedPath.endsWith('.js')) {
      resolvedPath += '.js';
    }
    return `import ${imports} from '${resolvedPath}';`;
  });

  // const foo = require('foo'); -> import foo from 'foo';
  content = content.replace(/const\s+([a-zA-Z0-9_]+)\s*=\s*require\((['"])([^'"]+)\2\);/g, (m, varName, q, modulePath) => {
    return `import ${varName} from '${modulePath}';`;
  });

  // module.exports = { A, B }; -> export { A, B };
  content = content.replace(/module\.exports\s*=\s*({[^}]+});?/g, 'export $1;');

  fs.writeFileSync(filePath, content);
}

// Fix index.js
let indexContent = fs.readFileSync('server/index.js', 'utf8');

indexContent = indexContent.replace(
  'import { getProviderManifest } from "./lib/intelligence.js";',
  'import { getProviderManifest, analyzeEmail, analyzeBulk, computeDashboardMetrics } from "./lib/intelligence.js";'
);

indexContent = indexContent.replace(/const intelligence = require\('\.\/lib\/intelligence'\);\s*const result = await intelligence\.analyzeEmail\(email\);/g, 'const result = await analyzeEmail(email);');
indexContent = indexContent.replace(/const intelligence = require\('\.\/lib\/intelligence'\);\s*const results = await intelligence\.analyzeBulk\(emails\);/g, 'const results = await analyzeBulk(emails);');
indexContent = indexContent.replace(/const intelligence = require\('\.\/lib\/intelligence'\);\s*const metrics = intelligence\.computeDashboardMetrics\(lookups\);/g, 'const metrics = computeDashboardMetrics(lookups);');

fs.writeFileSync('server/index.js', indexContent);

console.log("ESM transition complete.");
